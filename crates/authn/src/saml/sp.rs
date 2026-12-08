//! This service provider's own key pair: an RSA-2048 key, kept by the
//! caller as sealed PKCS#8, and a self-signed certificate for it that is
//! published in the SP metadata. The key signs HTTP-Redirect messages
//! (AuthnRequests, LogoutRequests, LogoutResponses) and decrypts the key
//! of encrypted assertions (see `xmlenc`).

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::rsa::{KeySize, OaepAlgorithm, OaepPrivateDecryptingKey, PrivateDecryptingKey};
use aws_lc_rs::signature::{KeyPair as _, RSA_PKCS1_SHA256, RsaKeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use time::OffsetDateTime;

use super::SamlError;

/// Maps a failed key operation (no randomness, say) to a configuration
/// error naming it.
fn failed(what: &'static str) -> impl FnOnce(aws_lc_rs::error::Unspecified) -> SamlError {
    move |_| SamlError::config(what)
}

/// Maps a stored key that does not load.
fn rejected(_: aws_lc_rs::error::KeyRejected) -> SamlError {
    SamlError::config("stored SP key is invalid")
}

/// How long a generated SP certificate is valid. SAML peers pin the
/// certificate rather than check its dates, so this is long.
pub const CERT_VALIDITY_DAYS: i64 = 3650;

/// The SP key pair and its certificate.
pub struct SpKey {
    sign: RsaKeyPair,
    decrypt: OaepPrivateDecryptingKey,
    certificate: Vec<u8>,
}

impl std::fmt::Debug for SpKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpKey").finish_non_exhaustive()
    }
}

/// A freshly generated key: PKCS#8 (to seal and store) and the DER
/// certificate (public).
pub struct Generated {
    pub pkcs8: Vec<u8>,
    pub certificate: Vec<u8>,
}

impl SpKey {
    /// Generates a key and a self-signed certificate whose subject CN is
    /// `common_name` (truncated to 64 characters).
    pub fn generate(common_name: &str, now: OffsetDateTime) -> Result<Generated, SamlError> {
        let pair = RsaKeyPair::generate(KeySize::Rsa2048).map_err(failed("could not generate the SP key"))?;
        let pkcs8 = pair.as_der().map_err(failed("could not encode the SP key"))?.as_ref().to_vec();
        let spki = pair.public_key().as_der().map_err(failed("could not encode the SP public key"))?.as_ref().to_vec();
        let cn: String = common_name.chars().take(64).collect();
        let certificate = self_signed(&pair, &spki, &cn, now)?;
        Ok(Generated { pkcs8, certificate })
    }

    /// Loads a stored key and its certificate.
    pub fn from_parts(pkcs8: &[u8], certificate: Vec<u8>) -> Result<Self, SamlError> {
        let sign = RsaKeyPair::from_pkcs8(pkcs8).map_err(rejected)?;
        let dk = PrivateDecryptingKey::from_pkcs8(pkcs8).map_err(rejected)?;
        let decrypt = OaepPrivateDecryptingKey::new(dk).map_err(failed("stored SP key is invalid"))?;
        Ok(Self { sign, decrypt, certificate })
    }

    /// The certificate, base64 DER (as in `ds:X509Certificate`).
    pub fn certificate_b64(&self) -> String {
        STANDARD.encode(&self.certificate)
    }

    /// RSA-SHA256 signature over `data`.
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, SamlError> {
        let mut sig = vec![0u8; self.sign.public_modulus_len()];
        self.sign.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), data, &mut sig).map_err(failed("signing failed"))?;
        Ok(sig)
    }

    /// RSA-OAEP decryption of a content-encryption key.
    pub(crate) fn unwrap_key(&self, alg: &'static OaepAlgorithm, ciphertext: &[u8]) -> Option<Vec<u8>> {
        let mut out = vec![0u8; self.decrypt.min_output_size()];
        let n = self.decrypt.decrypt(alg, ciphertext, &mut out, None).ok()?.len();
        out.truncate(n);
        Some(out)
    }
}

// --- Minimal DER for one self-signed certificate -----------------------------

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = body.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes: Vec<u8> = n.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(body);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// sha256WithRSAEncryption.
fn sig_alg() -> Vec<u8> {
    seq(&[tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]), tlv(0x05, &[])])
}

fn name(cn: &str) -> Vec<u8> {
    // SEQUENCE { SET { SEQUENCE { id-at-commonName, UTF8String } } }
    seq(&[tlv(0x31, &seq(&[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, cn.as_bytes())]))])
}

fn der_time(t: OffsetDateTime) -> Vec<u8> {
    let t = t.to_offset(time::UtcOffset::UTC);
    let (y, mo, d, h, mi, s) = (t.year(), u8::from(t.month()), t.day(), t.hour(), t.minute(), t.second());
    if (1950..2050).contains(&y) {
        tlv(0x17, format!("{:02}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z", y % 100).as_bytes())
    } else {
        tlv(0x18, format!("{y:04}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z").as_bytes())
    }
}

fn self_signed(pair: &RsaKeyPair, spki: &[u8], cn: &str, now: OffsetDateTime) -> Result<Vec<u8>, SamlError> {
    let mut serial = [0u8; 16];
    SystemRandom::new().fill(&mut serial).map_err(failed("no randomness"))?;
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    let start = now - time::Duration::minutes(5);
    let tbs = seq(&[
        tlv(0xa0, &tlv(0x02, &[0x02])),
        tlv(0x02, &serial),
        sig_alg(),
        name(cn),
        seq(&[der_time(start), der_time(start + time::Duration::days(CERT_VALIDITY_DAYS))]),
        name(cn),
        spki.to_vec(),
    ]);
    let mut sig = vec![0u8; pair.public_modulus_len()];
    pair.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), &tbs, &mut sig).map_err(failed("signing failed"))?;
    let mut bits = vec![0u8];
    bits.extend(sig);
    Ok(seq(&[tbs, sig_alg(), tlv(0x03, &bits)]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_certificate_parses_and_verifies() {
        let now = OffsetDateTime::now_utc();
        let g = SpKey::generate("oauthz test", now).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(&g.certificate).unwrap();
        assert_eq!(cert.subject().iter_common_name().next().unwrap().as_str().unwrap(), "oauthz test");
        assert!(cert.validity().is_valid());
        let spki = cert.public_key().subject_public_key.data.to_vec();
        aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256, spki)
            .verify(cert.tbs_certificate.as_ref(), &cert.signature_value.data)
            .unwrap();
        let key = SpKey::from_parts(&g.pkcs8, g.certificate.clone()).unwrap();
        let sig = key.sign(b"hello").unwrap();
        let pk = super::super::key_from_certificate(&key.certificate_b64()).unwrap();
        super::super::dsig::verify_raw(super::super::dsig::RSA_SHA256, b"hello", &sig, std::slice::from_ref(&pk)).unwrap();
        assert!(super::super::dsig::verify_raw(super::super::dsig::RSA_SHA256, b"hellO", &sig, &[pk]).is_err());
    }

    #[test]
    fn key_failures_are_configuration_errors() {
        assert_eq!(failed("no randomness")(aws_lc_rs::error::Unspecified), SamlError::config("no randomness"));
        let err = SpKey::from_parts(b"not a key", vec![]).unwrap_err();
        assert_eq!(err, SamlError::config("stored SP key is invalid"));
    }

    #[test]
    fn debug_hides_the_key() {
        let g = SpKey::generate("dbg", OffsetDateTime::now_utc()).unwrap();
        assert_eq!(format!("{:?}", SpKey::from_parts(&g.pkcs8, g.certificate).unwrap()), "SpKey { .. }");
    }

    #[test]
    fn times_from_2050_are_generalized() {
        let t = |s| OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).unwrap();
        assert_eq!(der_time(t("2049-12-31T23:59:59Z")), tlv(0x17, b"491231235959Z"));
        assert_eq!(der_time(t("2050-01-01T00:00:00Z")), tlv(0x18, b"20500101000000Z"));
        assert_eq!(der_time(t("1949-06-01T01:02:03+01:00")), tlv(0x18, b"19490601000203Z"));
        // A certificate made in 2045 is valid into 2055, and still parses.
        let g = SpKey::generate("late", t("2045-01-01T00:00:00Z")).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(&g.certificate).unwrap();
        assert_eq!(cert.validity().not_after.to_datetime().year(), 2054);
    }

    #[test]
    fn der_lengths() {
        assert_eq!(tlv(0x04, &[0; 5])[..2], [0x04, 5]);
        assert_eq!(tlv(0x04, &[0; 200])[..3], [0x04, 0x81, 200]);
        assert_eq!(tlv(0x04, &[0; 300])[..4], [0x04, 0x82, 0x01, 0x2c]);
    }
}
