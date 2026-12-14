//! ML-DSA (FIPS 204) keys: the only keys clients may sign their proofs
//! with (`private_key_jwt` assertions and DPoP proofs). Classical client
//! keys (RSA, EC, Ed25519) are refused at registration and at use, so a
//! proof never rests on a signature that a quantum computer could forge.
//!
//! JWKs use the "AKP" key type of draft-ietf-cose-dilithium:
//! `{"kty": "AKP", "alg": "ML-DSA-65", "pub": <base64url raw public key>}`;
//! the JWS `alg` is the same name.

use aws_lc_rs::signature::{
    KeyPair, ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, PqdsaSigningAlgorithm,
    PqdsaVerificationAlgorithm, UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::keys::KeyError;

/// The ML-DSA parameter sets (NIST security categories 2, 3 and 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PqAlg {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl PqAlg {
    pub const ALL: [PqAlg; 3] = [PqAlg::MlDsa44, PqAlg::MlDsa65, PqAlg::MlDsa87];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.as_str() == s)
    }

    /// Length of the raw public key (FIPS 204, table 2).
    pub fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    fn verification(self) -> &'static PqdsaVerificationAlgorithm {
        match self {
            Self::MlDsa44 => &ML_DSA_44,
            Self::MlDsa65 => &ML_DSA_65,
            Self::MlDsa87 => &ML_DSA_87,
        }
    }

    fn signing(self) -> &'static PqdsaSigningAlgorithm {
        match self {
            Self::MlDsa44 => &ML_DSA_44_SIGNING,
            Self::MlDsa65 => &ML_DSA_65_SIGNING,
            Self::MlDsa87 => &ML_DSA_87_SIGNING,
        }
    }
}

/// Why a JWK is not an acceptable client key.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum JwkError {
    #[error("only ML-DSA keys are accepted (kty \"AKP\"), not {0:?}")]
    KeyType(String),
    #[error("alg must be ML-DSA-44, ML-DSA-65 or ML-DSA-87")]
    Algorithm,
    #[error("pub must be the base64url raw ML-DSA public key ({0} bytes for this alg)")]
    PublicKey(usize),
    #[error("the key must be public: it holds private key material")]
    Private,
}

/// Members that only private keys carry, for every key type (AKP's `priv`
/// and the classical ones, so a pasted private key is named as such).
pub(crate) const PRIVATE_MEMBERS: [&str; 9] = ["priv", "d", "p", "q", "dp", "dq", "qi", "k", "oth"];

/// Checks that `jwk` is a public ML-DSA key and returns its parameter set
/// and raw public key.
pub fn check_public_jwk(jwk: &Value) -> Result<(PqAlg, Vec<u8>), JwkError> {
    if PRIVATE_MEMBERS.iter().any(|m| jwk.get(m).is_some()) {
        return Err(JwkError::Private);
    }
    let kty = jwk.get("kty").and_then(Value::as_str).unwrap_or_default();
    if kty != "AKP" {
        return Err(JwkError::KeyType(kty.to_owned()));
    }
    let alg = jwk.get("alg").and_then(Value::as_str).and_then(PqAlg::parse).ok_or(JwkError::Algorithm)?;
    let public = jwk.get("pub").and_then(Value::as_str).and_then(|p| B64.decode(p).ok()).filter(|p| p.len() == alg.public_key_len());
    Ok((alg, public.ok_or(JwkError::PublicKey(alg.public_key_len()))?))
}

/// RFC 7638 thumbprint of an AKP key: its required members `alg`, `kty`
/// and `pub`, in that (lexicographic) order.
pub fn thumbprint(jwk: &Value) -> String {
    let s = |k: &str| jwk.get(k).and_then(Value::as_str).unwrap_or_default();
    let canonical = format!(r#"{{"alg":"{}","kty":"AKP","pub":"{}"}}"#, s("alg"), s("pub"));
    B64.encode(Sha256::digest(canonical.as_bytes()))
}

/// Verifies `sig` over `msg` with a public ML-DSA JWK whose `alg` is
/// `alg`. False for any other key, a malformed key or a bad signature.
pub fn verify(jwk: &Value, alg: PqAlg, msg: &[u8], sig: &[u8]) -> bool {
    match check_public_jwk(jwk) {
        Ok((key_alg, public)) => key_alg == alg && UnparsedPublicKey::new(alg.verification(), public).verify(msg, sig).is_ok(),
        Err(_) => false,
    }
}

/// An ML-DSA private key, for clients and tests: oauthz itself never holds
/// one, it only verifies.
pub struct PqSigningKey {
    pub alg: PqAlg,
    pub kid: String,
    key: PqdsaKeyPair,
    public_jwk: Value,
}

impl std::fmt::Debug for PqSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqSigningKey").field("alg", &self.alg).field("kid", &self.kid).finish_non_exhaustive()
    }
}

impl PqSigningKey {
    pub fn generate(alg: PqAlg) -> Result<Self, KeyError> {
        let key = PqdsaKeyPair::generate(alg.signing()).map_err(|_| KeyError::Generate)?;
        let mut public_jwk = json!({"kty": "AKP", "alg": alg.as_str(), "pub": B64.encode(key.public_key().as_ref())});
        let kid = thumbprint(&public_jwk);
        public_jwk["kid"] = json!(kid);
        Ok(Self { alg, kid, key, public_jwk })
    }

    /// The public JWK (with `kid`).
    pub fn public_jwk(&self) -> &Value {
        &self.public_jwk
    }

    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, KeyError> {
        let mut sig = vec![0; self.alg.signing().signature_len()];
        let n = self.key.sign(msg, &mut sig).map_err(|_| KeyError::Sign)?;
        sig.truncate(n);
        Ok(sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_every_parameter_set() {
        for alg in PqAlg::ALL {
            assert_eq!(PqAlg::parse(alg.as_str()), Some(alg));
            let k = PqSigningKey::generate(alg).unwrap();
            let (checked, public) = check_public_jwk(k.public_jwk()).unwrap();
            assert_eq!((checked, public.len()), (alg, alg.public_key_len()));
            assert_eq!(k.kid, thumbprint(k.public_jwk()), "the kid is the thumbprint");
            let sig = k.sign(b"hello").unwrap();
            assert!(verify(k.public_jwk(), alg, b"hello", &sig), "{alg:?}");
            assert!(!verify(k.public_jwk(), alg, b"hellO", &sig), "{alg:?}: tampered message");
            // A JWK of one parameter set never verifies for another.
            for other in PqAlg::ALL.into_iter().filter(|a| *a != alg) {
                assert!(!verify(k.public_jwk(), other, b"hello", &sig), "{alg:?} as {other:?}");
            }
        }
        assert_eq!(PqAlg::parse("ES256"), None);
    }

    #[test]
    fn only_public_ml_dsa_keys_pass() {
        let k = PqSigningKey::generate(PqAlg::MlDsa65).unwrap();
        let with = |f: &dyn Fn(&mut Value)| {
            let mut j = k.public_jwk().clone();
            f(&mut j);
            check_public_jwk(&j)
        };
        assert_eq!(with(&|j| j["kty"] = json!("EC")), Err(JwkError::KeyType("EC".into())));
        assert_eq!(with(&|j| j["kty"] = json!("oct")), Err(JwkError::KeyType("oct".into())));
        assert_eq!(check_public_jwk(&json!({"kty": "RSA", "n": "AQ", "e": "AQAB"})), Err(JwkError::KeyType("RSA".into())));
        assert_eq!(check_public_jwk(&json!({})), Err(JwkError::KeyType(String::new())));
        assert_eq!(with(&|j| j["alg"] = json!("ES256")), Err(JwkError::Algorithm));
        assert_eq!(with(&|j| _ = j.as_object_mut().unwrap().remove("alg")), Err(JwkError::Algorithm));
        // The public key must have the length of the named parameter set.
        assert_eq!(with(&|j| j["alg"] = json!("ML-DSA-44")), Err(JwkError::PublicKey(1312)));
        assert_eq!(with(&|j| j["pub"] = json!("not base64!")), Err(JwkError::PublicKey(1952)));
        assert_eq!(with(&|j| _ = j.as_object_mut().unwrap().remove("pub")), Err(JwkError::PublicKey(1952)));
        for m in PRIVATE_MEMBERS {
            assert_eq!(with(&|j| j[m] = json!("AAAA")), Err(JwkError::Private), "{m}");
        }
        // The errors say what is accepted.
        assert!(JwkError::KeyType("EC".into()).to_string().contains("ML-DSA"));
    }

    #[test]
    fn invalid_keys_verify_nothing() {
        let k = PqSigningKey::generate(PqAlg::MlDsa44).unwrap();
        let sig = k.sign(b"m").unwrap();
        let mut ec = k.public_jwk().clone();
        ec["kty"] = json!("EC");
        assert!(!verify(&ec, PqAlg::MlDsa44, b"m", &sig));
        // A well-formed key of the right length that is not the signer's.
        let other = PqSigningKey::generate(PqAlg::MlDsa44).unwrap();
        assert!(!verify(other.public_jwk(), PqAlg::MlDsa44, b"m", &sig));
        // Debug output names the key, never its private part.
        let d = format!("{k:?}");
        assert!(d.contains(&k.kid) && !d.contains("key:"), "{d}");
    }
}
