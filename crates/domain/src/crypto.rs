//! Envelope for secrets at rest (webhook signing keys, IdP client secrets,
//! TOTP seeds, private signing keys): AES-256-GCM under the deployment master
//! key (`OAUTHZ_MASTER_KEY`, 32 bytes, base64).
//!
//! Layout: `version (1) || nonce (12) || ciphertext+tag`. Every seal is bound
//! to a caller-chosen context string (e.g. `action_target:<zid>`) as
//! associated data, so a ciphertext copied to another row will not open.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rand::RngCore;

const VERSION: u8 = 1;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("master key must be 32 bytes, base64-encoded")]
    BadKey,
    #[error("ciphertext is malformed or was sealed for another context/key")]
    Open,
}

#[derive(Clone)]
pub struct Sealer {
    cipher: Aes256Gcm,
    /// Key for deriving purpose-specific keys (never used for encryption).
    kdf: [u8; 32],
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sealer(<redacted>)")
    }
}

impl Sealer {
    pub fn from_base64(key: &str) -> Result<Self, CryptoError> {
        let bytes = STANDARD
            .decode(key.trim())
            .map_err(|_| CryptoError::BadKey)?;
        Self::from_bytes(&bytes)
    }

    pub fn from_bytes(key: &[u8]) -> Result<Self, CryptoError> {
        if key.len() != 32 {
            return Err(CryptoError::BadKey);
        }
        let mut m = <hmac::Hmac<sha2::Sha256> as hmac::Mac>::new_from_slice(key).map_err(|_| CryptoError::BadKey)?;
        hmac::Mac::update(&mut m, b"oauthz/kdf/v1");
        Ok(Self {
            cipher: Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::BadKey)?,
            kdf: hmac::Mac::finalize(m).into_bytes().into(),
        })
    }

    /// A fresh random key, base64-encoded (for `oauthz` key generation / tests).
    pub fn generate_key() -> String {
        let mut k = [0u8; 32];
        rand::rng().fill_bytes(&mut k);
        STANDARD.encode(k)
    }

    /// A 32-byte key for `label` (e.g. `otp-codes`), derived from the master
    /// key with HMAC-SHA256. Stable across restarts; distinct per label.
    pub fn derive_key(&self, label: &str) -> [u8; 32] {
        let mut m = <hmac::Hmac<sha2::Sha256> as hmac::Mac>::new_from_slice(&self.kdf).expect("any key length");
        hmac::Mac::update(&mut m, label.as_bytes());
        hmac::Mac::finalize(m).into_bytes().into()
    }

    pub fn seal(&self, context: &str, plaintext: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; 12];
        rand::rng().fill_bytes(&mut nonce);
        let ct = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: context.as_bytes(),
                },
            )
            .expect("AES-GCM encryption cannot fail for in-memory buffers");
        let mut out = Vec::with_capacity(1 + 12 + ct.len());
        out.push(VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    pub fn open(&self, context: &str, sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if sealed.len() < 1 + 12 + 16 || sealed[0] != VERSION {
            return Err(CryptoError::Open);
        }
        let (nonce, ct) = sealed[1..].split_at(12);
        self.cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ct,
                    aad: context.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::Open)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open() {
        let s = Sealer::from_base64(&Sealer::generate_key()).unwrap();
        let sealed = s.seal("ctx:a", b"secret");
        assert_eq!(s.open("ctx:a", &sealed).unwrap(), b"secret");
        assert!(s.open("ctx:b", &sealed).is_err());
        let other = Sealer::from_base64(&Sealer::generate_key()).unwrap();
        assert!(other.open("ctx:a", &sealed).is_err());
        assert!(Sealer::from_base64("c2hvcnQ=").is_err());
        assert_eq!(s.derive_key("a"), s.derive_key("a"));
        assert_ne!(s.derive_key("a"), s.derive_key("b"));
        assert_ne!(s.derive_key("a"), other.derive_key("a"));
    }
}
