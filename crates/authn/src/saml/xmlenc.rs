//! Decryption of `saml:EncryptedAssertion` (XML Encryption 1.1), narrowed to
//! what SAML IdPs send:
//! - the content key is carried in an `xenc:EncryptedKey`, inside the
//!   `EncryptedData`'s `KeyInfo` or as a sibling of the `EncryptedData`,
//!   and is wrapped with RSA-OAEP for this SP's key (`rsa-oaep-mgf1p`, or
//!   XML-Enc 1.1 `rsa-oaep` with matching SHA-1/256/512 digest and MGF1).
//!   RSA PKCS#1 v1.5 key transport is refused (Bleichenbacher);
//! - the assertion is encrypted with AES-GCM (128/256) or AES-CBC
//!   (128/192/256).
//!
//! Every failure after the key transport has been identified gives the
//! same error, so the decryptor is no padding or format oracle. A
//! decrypted assertion is trusted only through its signature, or the
//! signature of the response that carried it.

use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::cipher::{AES_128, AES_192, AES_256, DecryptingKey, DecryptionContext, UnboundCipherKey};
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::rsa::{OAEP_SHA1_MGF1SHA1, OAEP_SHA256_MGF1SHA256, OAEP_SHA512_MGF1SHA512, OaepAlgorithm};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use roxmltree::Node;

use super::dsig::DSIG_NS;
use super::sp::SpKey;
use super::{SamlError, child, children, is};

pub const XENC_NS: &str = "http://www.w3.org/2001/04/xmlenc#";
const XENC11_NS: &str = "http://www.w3.org/2009/xmlenc11#";

const RSA_OAEP_MGF1P: &str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
const RSA_OAEP: &str = "http://www.w3.org/2009/xmlenc11#rsa-oaep";
const RSA_1_5: &str = "http://www.w3.org/2001/04/xmlenc#rsa-1_5";
const SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";
const MGF1_SHA1: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha1";
const MGF1_SHA256: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha256";
const MGF1_SHA512: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha512";

const AES128_CBC: &str = "http://www.w3.org/2001/04/xmlenc#aes128-cbc";
const AES192_CBC: &str = "http://www.w3.org/2001/04/xmlenc#aes192-cbc";
const AES256_CBC: &str = "http://www.w3.org/2001/04/xmlenc#aes256-cbc";
const AES128_GCM: &str = "http://www.w3.org/2009/xmlenc11#aes128-gcm";
const AES256_GCM: &str = "http://www.w3.org/2009/xmlenc11#aes256-gcm";

const ENCRYPTED_KEY_TYPE: &str = "http://www.w3.org/2001/04/xmlenc#EncryptedKey";

fn failed() -> SamlError {
    SamlError::invalid("the encrypted assertion could not be decrypted with this service's key")
}

fn alg<'a>(n: Node<'a, '_>) -> Option<&'a str> {
    child(n, XENC_NS, "EncryptionMethod").and_then(|m| m.attribute("Algorithm"))
}

fn cipher_value(n: Node<'_, '_>) -> Result<Vec<u8>, SamlError> {
    let v = child(n, XENC_NS, "CipherData")
        .and_then(|c| child(c, XENC_NS, "CipherValue"))
        .ok_or_else(|| SamlError::malformed("encrypted data without CipherData/CipherValue (CipherReference is not supported)"))?;
    let text: String = v.descendants().filter(|d| d.is_text()).filter_map(|d| d.text()).flat_map(str::chars).filter(|c| !c.is_whitespace()).collect();
    STANDARD.decode(text).map_err(|_| SamlError::malformed("CipherValue is not base64"))
}

/// The OAEP variant an `EncryptedKey` names; v1.5 and odd combinations are
/// refused.
fn oaep(ek: Node<'_, '_>) -> Result<&'static OaepAlgorithm, SamlError> {
    let m = child(ek, XENC_NS, "EncryptionMethod").ok_or_else(|| SamlError::malformed("EncryptedKey without EncryptionMethod"))?;
    if child(m, XENC_NS, "OAEPparams").is_some() {
        return Err(SamlError::malformed("OAEPparams are not supported"));
    }
    let digest = child(m, DSIG_NS, "DigestMethod").and_then(|d| d.attribute("Algorithm")).unwrap_or(SHA1);
    match m.attribute("Algorithm") {
        Some(RSA_OAEP_MGF1P) if digest == SHA1 => Ok(&OAEP_SHA1_MGF1SHA1),
        Some(RSA_OAEP) => {
            let mgf = child(m, XENC11_NS, "MGF").and_then(|d| d.attribute("Algorithm")).unwrap_or(MGF1_SHA1);
            match (digest, mgf) {
                (SHA1, MGF1_SHA1) => Ok(&OAEP_SHA1_MGF1SHA1),
                (SHA256, MGF1_SHA256) => Ok(&OAEP_SHA256_MGF1SHA256),
                (SHA512, MGF1_SHA512) => Ok(&OAEP_SHA512_MGF1SHA512),
                _ => Err(SamlError::malformed("unsupported RSA-OAEP digest/MGF combination")),
            }
        }
        Some(RSA_1_5) => Err(SamlError::malformed("RSA PKCS#1 v1.5 key transport is refused; configure RSA-OAEP at the IdP")),
        _ => Err(SamlError::malformed("unsupported key transport algorithm")),
    }
}

/// The `EncryptedKey` elements that may hold the content key.
fn encrypted_keys<'a, 'i>(container: Node<'a, 'i>, data: Node<'a, 'i>) -> Vec<Node<'a, 'i>> {
    let mut keys = Vec::new();
    if let Some(ki) = child(data, DSIG_NS, "KeyInfo") {
        keys.extend(children(ki, XENC_NS, "EncryptedKey"));
        for rm in children(ki, DSIG_NS, "RetrievalMethod") {
            if rm.attribute("Type").is_some_and(|t| t != ENCRYPTED_KEY_TYPE) {
                continue;
            }
            if let Some(id) = rm.attribute("URI").and_then(|u| u.strip_prefix('#')) {
                keys.extend(children(container, XENC_NS, "EncryptedKey").filter(|k| k.attribute("Id") == Some(id)));
            }
        }
    }
    if keys.is_empty() {
        keys.extend(children(container, XENC_NS, "EncryptedKey"));
    }
    keys
}

fn decrypt_content(alg: &str, key: &[u8], mut data: Vec<u8>) -> Option<Vec<u8>> {
    match alg {
        AES128_GCM | AES256_GCM => {
            let a = if alg == AES128_GCM { &AES_128_GCM } else { &AES_256_GCM };
            if data.len() < 12 + 16 {
                return None;
            }
            let k = LessSafeKey::new(UnboundKey::new(a, key).ok()?);
            let nonce = Nonce::try_assume_unique_for_key(&data[..12]).ok()?;
            let mut body = data.split_off(12);
            let n = k.open_in_place(nonce, Aad::empty(), &mut body).ok()?.len();
            body.truncate(n);
            Some(body)
        }
        // The caller admits only the GCM and CBC algorithms.
        _ => {
            let a = match alg {
                AES128_CBC => &AES_128,
                AES192_CBC => &AES_192,
                _ => &AES_256,
            };
            if data.len() < 32 || !data.len().is_multiple_of(16) {
                return None;
            }
            let iv: [u8; 16] = data[..16].try_into().ok()?;
            let mut body = data.split_off(16);
            let k = DecryptingKey::cbc(UnboundCipherKey::new(a, key).ok()?).ok()?;
            let n = k.decrypt(&mut body, DecryptionContext::Iv128(FixedLength::from(iv))).ok()?.len();
            body.truncate(n);
            // XML Encryption padding (ISO 10126): the last byte is the pad
            // length, 1..=16; the other pad bytes are arbitrary.
            let pad = usize::from(*body.last()?);
            if pad == 0 || pad > 16 || pad > body.len() {
                return None;
            }
            body.truncate(body.len() - pad);
            Some(body)
        }
    }
}

/// Decrypts an `EncryptedAssertion` and returns the assertion's XML text.
/// `aes256_only`: refuse content keys shorter than 256 bits (the
/// post-quantum strict policy: AES-128 keeps only 64 bits against Grover).
pub fn decrypt_assertion(container: Node<'_, '_>, key: &SpKey, aes256_only: bool) -> Result<String, SamlError> {
    let mut datas = children(container, XENC_NS, "EncryptedData");
    let data = datas.next().ok_or_else(|| SamlError::malformed("EncryptedAssertion without EncryptedData"))?;
    if datas.next().is_some() {
        return Err(SamlError::malformed("EncryptedAssertion with more than one EncryptedData"));
    }
    if data.attribute("Type").is_some_and(|t| t != "http://www.w3.org/2001/04/xmlenc#Element") {
        return Err(SamlError::malformed("the encrypted data is not an element"));
    }
    let content_alg = alg(data).ok_or_else(|| SamlError::malformed("EncryptedData without EncryptionMethod"))?;
    let key_len = match content_alg {
        AES128_GCM | AES128_CBC => 16,
        AES192_CBC => 24,
        AES256_GCM | AES256_CBC => 32,
        _ => return Err(SamlError::malformed("unsupported content encryption algorithm (use AES-GCM or AES-CBC)")),
    };
    if aes256_only && key_len != 32 {
        return Err(SamlError::malformed("the post-quantum strict policy needs 256-bit content encryption (aes256-gcm or aes256-cbc)"));
    }
    let candidates = encrypted_keys(container, data);
    if candidates.is_empty() {
        return Err(SamlError::malformed("no EncryptedKey for the encrypted assertion"));
    }
    let ciphertext = cipher_value(data)?;
    // Algorithms are checked for every candidate first, so the error does
    // not depend on decryption results.
    let wrapped = candidates.iter().map(|ek| Ok((oaep(*ek)?, cipher_value(*ek)?))).collect::<Result<Vec<_>, SamlError>>()?;
    for (oaep_alg, wrapped_key) in wrapped {
        let Some(cek) = key.unwrap_key(oaep_alg, &wrapped_key) else { continue };
        if cek.len() != key_len {
            continue;
        }
        let plain = decrypt_content(content_alg, &cek, ciphertext.clone()).ok_or_else(failed)?;
        return String::from_utf8(plain).map_err(|_| failed());
    }
    Err(failed())
}

pub(crate) fn is_encrypted_assertion(n: &Node<'_, '_>) -> bool {
    is(n, super::ASSERTION_NS, "EncryptedAssertion")
}
