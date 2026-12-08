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

/// Sealed before key rotation existed: no key id; any key of the ring may open it.
const V1: u8 = 1;
/// `2 || key id (4) || nonce (12) || ciphertext+tag`.
const V2: u8 = 2;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("master key must be 32 bytes, base64-encoded")]
    BadKey,
    #[error("ciphertext is malformed or was sealed for another context/key")]
    Open,
}

#[derive(Clone)]
struct Key {
    id: [u8; 4],
    cipher: Aes256Gcm,
}

/// A keyring of master keys. The first (primary) key seals; every key opens
/// what it sealed, so keys can be rotated: put a new key first, run
/// `oauthz rekey` to re-seal everything under it, then drop the old key.
#[derive(Clone)]
pub struct Sealer {
    keys: Vec<Key>,
    /// Secret for deriving purpose-specific keys (never used for encryption).
    /// Independent of the master keys once loaded from the database (see
    /// [`Sealer::set_kdf`]), so rotating them does not invalidate the hashes
    /// derived keys protect.
    kdf: [u8; 32],
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sealer(<redacted>)")
    }
}

fn hmac(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut m = <hmac::Hmac<sha2::Sha256> as hmac::Mac>::new_from_slice(key).expect("any key length");
    hmac::Mac::update(&mut m, msg);
    hmac::Mac::finalize(m).into_bytes().into()
}

impl Sealer {
    /// One key, or a comma-separated keyring (newest first), base64.
    pub fn from_base64(keys: &str) -> Result<Self, CryptoError> {
        let bytes: Vec<Vec<u8>> =
            keys.split(',').map(str::trim).filter(|k| !k.is_empty()).map(|k| STANDARD.decode(k).map_err(|_| CryptoError::BadKey)).collect::<Result<_, _>>()?;
        Self::from_keys(&bytes.iter().map(Vec::as_slice).collect::<Vec<_>>())
    }

    /// A keyring, newest (primary) first.
    pub fn from_keys(keys: &[&[u8]]) -> Result<Self, CryptoError> {
        if keys.is_empty() {
            return Err(CryptoError::BadKey);
        }
        let mut ring = Vec::with_capacity(keys.len());
        for k in keys {
            if k.len() != 32 {
                return Err(CryptoError::BadKey);
            }
            let id: [u8; 4] = hmac(k, b"oauthz/key-id/v1")[..4].try_into().expect("4 bytes");
            if ring.iter().any(|r: &Key| r.id == id) {
                return Err(CryptoError::BadKey);
            }
            ring.push(Key { id, cipher: Aes256Gcm::new_from_slice(k).map_err(|_| CryptoError::BadKey)? });
        }
        // Until the database's derivation secret is loaded: the one the oldest
        // key would have given before rotation existed.
        let kdf = hmac(keys[keys.len() - 1], b"oauthz/kdf/v1");
        Ok(Self { keys: ring, kdf })
    }

    /// A fresh random key, base64-encoded (for `oauthz` key generation / tests).
    pub fn generate_key() -> String {
        let mut k = [0u8; 32];
        rand::rng().fill_bytes(&mut k);
        STANDARD.encode(k)
    }

    /// The derivation secret in use (to persist it, sealed).
    pub fn kdf_secret(&self) -> [u8; 32] {
        self.kdf
    }

    /// Uses a derivation secret loaded from storage.
    pub fn set_kdf(&mut self, secret: [u8; 32]) {
        self.kdf = secret;
    }

    /// A 32-byte key for `label` (e.g. `otp-codes`), derived from the
    /// derivation secret with HMAC-SHA256. Stable across restarts and master
    /// key rotation; distinct per label.
    pub fn derive_key(&self, label: &str) -> [u8; 32] {
        hmac(&self.kdf, label.as_bytes())
    }

    pub fn seal(&self, context: &str, plaintext: &[u8]) -> Vec<u8> {
        let key = &self.keys[0];
        let mut nonce = [0u8; 12];
        rand::rng().fill_bytes(&mut nonce);
        let ct = key
            .cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: context.as_bytes() })
            .expect("AES-GCM encryption cannot fail for in-memory buffers");
        let mut out = Vec::with_capacity(1 + 4 + 12 + ct.len());
        out.push(V2);
        out.extend_from_slice(&key.id);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    pub fn open(&self, context: &str, sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let decrypt = |k: &Key, body: &[u8]| {
            let (nonce, ct) = body.split_at(12);
            k.cipher.decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: context.as_bytes() }).map_err(|_| CryptoError::Open)
        };
        match sealed.first() {
            Some(&V1) if sealed.len() >= 1 + 12 + 16 => self.keys.iter().find_map(|k| decrypt(k, &sealed[1..]).ok()).ok_or(CryptoError::Open),
            Some(&V2) if sealed.len() >= 1 + 4 + 12 + 16 => {
                let k = self.keys.iter().find(|k| k.id == sealed[1..5]).ok_or(CryptoError::Open)?;
                decrypt(k, &sealed[5..])
            }
            _ => Err(CryptoError::Open),
        }
    }

    /// Whether `sealed` is not sealed under the primary key (and so should
    /// be re-sealed before an older key is removed).
    pub fn is_stale(&self, sealed: &[u8]) -> bool {
        !(sealed.first() == Some(&V2) && sealed.get(1..5) == Some(&self.keys[0].id[..]))
    }

    /// Opens `sealed` and, if it is stale, seals it again under the primary
    /// key. `None` when it is already current.
    pub fn reseal(&self, context: &str, sealed: &[u8]) -> Result<Option<Vec<u8>>, CryptoError> {
        if !self.is_stale(sealed) {
            return Ok(None);
        }
        Ok(Some(self.seal(context, &self.open(context, sealed)?)))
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
        assert!(s.open("ctx:a", &[]).is_err() && s.open("ctx:a", &[9; 40]).is_err(), "no known format");
        assert!(Sealer::from_base64("c2hvcnQ=").is_err());
        assert_eq!(s.derive_key("a"), s.derive_key("a"));
        assert_ne!(s.derive_key("a"), s.derive_key("b"));
        assert_ne!(s.derive_key("a"), other.derive_key("a"));
        assert!(Sealer::from_base64(" , ").is_err(), "an empty keyring");
        assert_eq!(format!("{s:?}"), "Sealer(<redacted>)");
    }

    #[test]
    fn rotation() {
        let (old, new) = (Sealer::generate_key(), Sealer::generate_key());
        let a = Sealer::from_base64(&old).unwrap();
        let sealed = a.seal("c", b"x");
        let ring = Sealer::from_base64(&format!("{new}, {old}")).unwrap();
        assert_eq!(ring.open("c", &sealed).unwrap(), b"x", "older keys still open");
        assert!(ring.is_stale(&sealed) && !a.is_stale(&sealed));
        assert_eq!(ring.derive_key("l"), a.derive_key("l"), "derived keys survive adding a key");
        let fresh = ring.reseal("c", &sealed).unwrap().unwrap();
        assert!(ring.reseal("c", &fresh).unwrap().is_none());
        let only_new = Sealer::from_base64(&new).unwrap();
        assert_eq!(only_new.open("c", &fresh).unwrap(), b"x");
        assert!(only_new.open("c", &sealed).is_err());
        assert!(Sealer::from_base64(&format!("{old},{old}")).is_err(), "duplicate keys");

        // Ciphertexts from before key ids existed.
        let legacy = {
            let k = STANDARD.decode(&old).unwrap();
            let c = Aes256Gcm::new_from_slice(&k).unwrap();
            let ct = c.encrypt(Nonce::from_slice(&[7; 12]), Payload { msg: b"legacy", aad: b"c" }).unwrap();
            [vec![1u8], vec![7; 12], ct].concat()
        };
        assert_eq!(ring.open("c", &legacy).unwrap(), b"legacy");
        assert!(ring.is_stale(&legacy));
    }
}
