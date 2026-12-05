//! Time-based one-time passwords (RFC 6238 / RFC 4226), compatible with
//! common authenticator apps (SHA-1, 6 digits, 30 s period by default).

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl Algorithm {
    fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Totp {
    pub secret: Vec<u8>,
    pub algorithm: Algorithm,
    pub digits: u32,
    pub period: u64,
    /// Accepted clock drift, in periods, on either side.
    pub skew: u64,
}

impl Totp {
    /// A new authenticator-app compatible secret (160 bits).
    pub fn generate() -> Self {
        let mut secret = vec![0u8; 20];
        rand::rng().fill_bytes(&mut secret);
        Self {
            secret,
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: 30,
            skew: 1,
        }
    }

    pub fn secret_base32(&self) -> String {
        BASE32_NOPAD.encode(&self.secret)
    }

    /// `otpauth://` URI for QR codes.
    pub fn provisioning_uri(&self, issuer: &str, account: &str) -> String {
        let label = format!("{issuer}:{account}");
        let mut u = url::Url::parse("otpauth://totp/").expect("static url");
        u.set_path(&format!(
            "/{}",
            url::form_urlencoded::byte_serialize(label.as_bytes()).collect::<String>()
        ));
        u.query_pairs_mut()
            .append_pair("secret", &self.secret_base32())
            .append_pair("issuer", issuer)
            .append_pair("algorithm", self.algorithm.name())
            .append_pair("digits", &self.digits.to_string())
            .append_pair("period", &self.period.to_string());
        u.to_string()
    }

    pub fn step(&self, unix_time: u64) -> u64 {
        unix_time / self.period
    }

    /// The code for a time step (HOTP over the step counter).
    pub fn code_at_step(&self, step: u64) -> String {
        let msg = step.to_be_bytes();
        let digest = match self.algorithm {
            Algorithm::Sha1 => hmac_digest::<sha1::Sha1>(&self.secret, &msg),
            Algorithm::Sha256 => hmac_digest::<sha2::Sha256>(&self.secret, &msg),
            Algorithm::Sha512 => hmac_digest::<sha2::Sha512>(&self.secret, &msg),
        };
        let offset = (digest[digest.len() - 1] & 0x0f) as usize;
        let bin = u32::from_be_bytes([
            digest[offset] & 0x7f,
            digest[offset + 1],
            digest[offset + 2],
            digest[offset + 3],
        ]);
        let modulo = 10u32.pow(self.digits);
        format!("{:0width$}", bin % modulo, width = self.digits as usize)
    }

    pub fn code_at(&self, unix_time: u64) -> String {
        self.code_at_step(self.step(unix_time))
    }

    /// Verifies a code. Returns the matched time step, which the caller must
    /// persist and pass as `last_used_step` next time (replay protection:
    /// a step can only be used once, and never an older one).
    pub fn verify(&self, code: &str, unix_time: u64, last_used_step: Option<u64>) -> Option<u64> {
        let code = code.trim();
        if code.len() != self.digits as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let now = self.step(unix_time);
        let mut matched = None;
        // Check every candidate (no early exit) to keep timing uniform.
        for step in now.saturating_sub(self.skew)..=now + self.skew {
            let ok: bool = self
                .code_at_step(step)
                .as_bytes()
                .ct_eq(code.as_bytes())
                .into();
            if ok && last_used_step.is_none_or(|last| step > last) {
                matched = Some(step);
            }
        }
        matched
    }
}

fn hmac_digest<D>(key: &[u8], msg: &[u8]) -> Vec<u8>
where
    D: hmac::digest::core_api::CoreProxy,
    D::Core: hmac::digest::HashMarker
        + hmac::digest::core_api::UpdateCore
        + hmac::digest::core_api::FixedOutputCore
        + hmac::digest::core_api::BufferKindUser<BufferKind = hmac::digest::block_buffer::Eager>
        + Default
        + Clone,
    <D::Core as hmac::digest::core_api::BlockSizeUser>::BlockSize:
        hmac::digest::typenum::IsLess<hmac::digest::typenum::U256>,
    hmac::digest::typenum::Le<
        <D::Core as hmac::digest::core_api::BlockSizeUser>::BlockSize,
        hmac::digest::typenum::U256,
    >: hmac::digest::typenum::NonZero,
{
    let mut m = Hmac::<D>::new_from_slice(key).expect("any key length");
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rfc(alg: Algorithm, secret: &[u8]) -> Totp {
        Totp {
            secret: secret.to_vec(),
            algorithm: alg,
            digits: 8,
            period: 30,
            skew: 1,
        }
    }

    /// RFC 6238 Appendix B test vectors.
    #[test]
    fn rfc6238_vectors() {
        let s1 = b"12345678901234567890";
        let s256 = b"12345678901234567890123456789012";
        let s512 = b"1234567890123456789012345678901234567890123456789012345678901234";
        let cases: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (t, c1, c256, c512) in cases {
            assert_eq!(rfc(Algorithm::Sha1, s1).code_at(t), c1, "sha1 t={t}");
            assert_eq!(
                rfc(Algorithm::Sha256, s256).code_at(t),
                c256,
                "sha256 t={t}"
            );
            assert_eq!(
                rfc(Algorithm::Sha512, s512).code_at(t),
                c512,
                "sha512 t={t}"
            );
        }
    }

    #[test]
    fn verify_with_skew_and_replay_protection() {
        let t = Totp::generate();
        let now = 1_800_000_000;
        let code = t.code_at(now);
        let step = t.verify(&code, now, None).expect("valid");
        assert_eq!(t.verify(&code, now, Some(step)), None, "replay rejected");
        assert!(
            t.verify(&t.code_at(now - 30), now, None).is_some(),
            "previous step within skew"
        );
        assert!(
            t.verify(&t.code_at(now - 90), now, None).is_none(),
            "outside skew"
        );
        assert!(t.verify("abcdef", now, None).is_none());
        assert!(t.verify("12345", now, None).is_none());
    }

    #[test]
    fn uri() {
        let t = Totp {
            secret: b"12345678901234567890".to_vec(),
            ..Totp::generate()
        };
        let u = t.provisioning_uri("Acme", "alice@acme.com");
        assert!(u.starts_with("otpauth://totp/Acme%3Aalice%40acme.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme"), "{u}");
    }
}
