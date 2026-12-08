//! Signing keys and JWKs (RS256, ES256, EdDSA) on top of aws-lc-rs.
//!
//! Private keys are handled as PKCS#8 DER (sealed at rest by the caller).
//! Key ids are RFC 7638 JWK thumbprints, so a kid is a stable function of
//! the public key.

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{self, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Alg {
    RS256,
    ES256,
    EdDSA,
}

impl Alg {
    pub const ALL: [Alg; 3] = [Alg::RS256, Alg::ES256, Alg::EdDSA];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::RS256 => "RS256",
            Self::ES256 => "ES256",
            Self::EdDSA => "EdDSA",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "RS256" => Some(Self::RS256),
            "ES256" => Some(Self::ES256),
            "EdDSA" => Some(Self::EdDSA),
            _ => None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("key generation failed")]
    Generate,
    #[error("invalid key material: {0}")]
    Invalid(String),
    #[error("signing failed")]
    Sign,
}

/// A private signing key.
pub struct SigningKey {
    pub alg: Alg,
    pub kid: String,
    pkcs8: Vec<u8>,
    public_jwk: Value,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey").field("alg", &self.alg).field("kid", &self.kid).finish_non_exhaustive()
    }
}

/// RFC 7638 thumbprint over the required members in lexicographic order.
pub fn thumbprint(jwk: &Value) -> String {
    let s = |k: &str| jwk.get(k).and_then(Value::as_str).unwrap_or_default().to_owned();
    let canonical = match s("kty").as_str() {
        "RSA" => format!(r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#, s("e"), s("n")),
        "EC" => format!(r#"{{"crv":"{}","kty":"EC","x":"{}","y":"{}"}}"#, s("crv"), s("x"), s("y")),
        "AKP" => return crate::pq::thumbprint(jwk),
        _ => format!(r#"{{"crv":"{}","kty":"OKP","x":"{}"}}"#, s("crv"), s("x")),
    };
    B64.encode(Sha256::digest(canonical.as_bytes()))
}

fn public_parts(alg: Alg, pkcs8: &[u8]) -> Result<Value, KeyError> {
    let inv = |e: &dyn std::fmt::Display| KeyError::Invalid(e.to_string());
    Ok(match alg {
        Alg::RS256 => {
            let kp = RsaKeyPair::from_pkcs8(pkcs8).map_err(|e| inv(&e))?;
            let pk = kp.public_key();
            json!({
                "kty": "RSA",
                "n": B64.encode(pk.modulus().big_endian_without_leading_zero()),
                "e": B64.encode(pk.exponent().big_endian_without_leading_zero()),
            })
        }
        Alg::ES256 => {
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8).map_err(|e| inv(&e))?;
            // ring encodes P-256 public keys uncompressed: 0x04 || x (32) || y (32).
            let (x, y) = kp.public_key().as_ref()[1..].split_at(32);
            json!({"kty": "EC", "crv": "P-256", "x": B64.encode(x), "y": B64.encode(y)})
        }
        Alg::EdDSA => {
            let kp = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|e| inv(&e))?;
            json!({"kty": "OKP", "crv": "Ed25519", "x": B64.encode(kp.public_key().as_ref())})
        }
    })
}

impl SigningKey {
    pub fn generate(alg: Alg) -> Result<Self, KeyError> {
        let rng = SystemRandom::new();
        let pkcs8 = match alg {
            Alg::RS256 => {
                let kp = RsaKeyPair::generate(KeySize::Rsa2048).map_err(|_| KeyError::Generate)?;
                AsDer::<aws_lc_rs::encoding::Pkcs8V1Der>::as_der(&kp).map_err(|_| KeyError::Generate)?.as_ref().to_vec()
            }
            Alg::ES256 => EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).map_err(|_| KeyError::Generate)?.as_ref().to_vec(),
            Alg::EdDSA => Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| KeyError::Generate)?.as_ref().to_vec(),
        };
        Self::from_pkcs8(alg, pkcs8)
    }

    pub fn from_pkcs8(alg: Alg, pkcs8: Vec<u8>) -> Result<Self, KeyError> {
        let mut public_jwk = public_parts(alg, &pkcs8)?;
        let kid = thumbprint(&public_jwk);
        public_jwk["kid"] = json!(kid);
        public_jwk["alg"] = json!(alg.as_str());
        public_jwk["use"] = json!("sig");
        Ok(Self { alg, kid, pkcs8, public_jwk })
    }

    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    /// The public JWK (with `kid`, `alg`, `use`).
    pub fn public_jwk(&self) -> &Value {
        &self.public_jwk
    }

    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, KeyError> {
        let rng = SystemRandom::new();
        match self.alg {
            Alg::RS256 => {
                let kp = RsaKeyPair::from_pkcs8(&self.pkcs8).map_err(|_| KeyError::Sign)?;
                let mut sig = vec![0u8; kp.public_modulus_len()];
                kp.sign(&signature::RSA_PKCS1_SHA256, &rng, msg, &mut sig).map_err(|_| KeyError::Sign)?;
                Ok(sig)
            }
            Alg::ES256 => {
                let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &self.pkcs8).map_err(|_| KeyError::Sign)?;
                Ok(kp.sign(&rng, msg).map_err(|_| KeyError::Sign)?.as_ref().to_vec())
            }
            Alg::EdDSA => {
                let kp = Ed25519KeyPair::from_pkcs8(&self.pkcs8).map_err(|_| KeyError::Sign)?;
                Ok(kp.sign(msg).as_ref().to_vec())
            }
        }
    }
}

/// Verifies `sig` over `msg` with a public JWK. Returns false on any
/// mismatch, malformed key or algorithm/key-type confusion.
pub fn verify_with_jwk(jwk: &Value, alg: Alg, msg: &[u8], sig: &[u8]) -> bool {
    let field = |k: &str| jwk.get(k).and_then(Value::as_str).and_then(|v| B64.decode(v).ok());
    let kty = jwk.get("kty").and_then(Value::as_str).unwrap_or_default();
    // The JWK's declared alg, if any, must match the token's.
    if jwk.get("alg").and_then(Value::as_str).is_some_and(|a| a != alg.as_str()) {
        return false;
    }
    match (alg, kty) {
        (Alg::RS256, "RSA") => {
            let (Some(n), Some(e)) = (field("n"), field("e")) else { return false };
            signature::RsaPublicKeyComponents { n: &n, e: &e }.verify(&signature::RSA_PKCS1_2048_8192_SHA256, msg, sig).is_ok()
        }
        (Alg::ES256, "EC") => {
            let (Some(x), Some(y)) = (field("x"), field("y")) else { return false };
            if x.len() != 32 || y.len() != 32 || jwk.get("crv").and_then(Value::as_str) != Some("P-256") {
                return false;
            }
            let mut point = Vec::with_capacity(65);
            point.push(4);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point).verify(msg, sig).is_ok()
        }
        (Alg::EdDSA, "OKP") => {
            let Some(x) = field("x") else { return false };
            jwk.get("crv").and_then(Value::as_str) == Some("Ed25519") && UnparsedPublicKey::new(&signature::ED25519, x).verify(msg, sig).is_ok()
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_sign_verify_all_algs() {
        for alg in Alg::ALL {
            let k = SigningKey::generate(alg).unwrap();
            let sig = k.sign(b"hello").unwrap();
            assert!(verify_with_jwk(k.public_jwk(), alg, b"hello", &sig), "{alg:?}");
            assert!(!verify_with_jwk(k.public_jwk(), alg, b"hellO", &sig), "{alg:?} tamper");
            // Round-trip through PKCS#8 keeps the kid.
            let k2 = SigningKey::from_pkcs8(alg, k.pkcs8().to_vec()).unwrap();
            assert_eq!(k2.kid, k.kid);
            // Algorithm confusion is rejected.
            for other in Alg::ALL.into_iter().filter(|a| *a != alg) {
                assert!(!verify_with_jwk(k.public_jwk(), other, b"hello", &sig));
            }
        }
    }

    #[test]
    fn malformed_pkcs8_is_invalid_for_every_alg() {
        for alg in Alg::ALL {
            assert!(matches!(SigningKey::from_pkcs8(alg, b"not a key".to_vec()), Err(KeyError::Invalid(_))), "{alg:?}");
        }
    }

    #[test]
    fn rfc7638_thumbprint_example() {
        // RFC 7638 §3.1.
        let jwk = json!({
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
            "alg": "RS256",
            "kid": "2011-04-29"
        });
        assert_eq!(thumbprint(&jwk), "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
    }

    #[test]
    fn alg_names_round_trip() {
        for alg in Alg::ALL {
            assert_eq!(Alg::parse(alg.as_str()), Some(alg));
        }
        // Names are case-sensitive, and ML-DSA is not a token signing alg.
        for name in ["rs256", "ML-DSA-65", "none", ""] {
            assert_eq!(Alg::parse(name), None, "{name}");
        }
    }

    #[test]
    fn ml_dsa_thumbprints_cover_alg_and_pub() {
        let k = crate::pq::PqSigningKey::generate(crate::pq::PqAlg::MlDsa44).unwrap();
        assert_eq!(thumbprint(k.public_jwk()), k.kid);
    }

    #[test]
    fn mismatched_jwks_verify_nothing() {
        let k = SigningKey::generate(Alg::ES256).unwrap();
        let sig = k.sign(b"m").unwrap();
        let bare = |f: &dyn Fn(&mut Value)| {
            let mut j = k.public_jwk().clone();
            j.as_object_mut().unwrap().remove("alg");
            f(&mut j);
            j
        };
        assert!(verify_with_jwk(&bare(&|_| {}), Alg::ES256, b"m", &sig), "a JWK without alg still verifies");
        assert!(!verify_with_jwk(&bare(&|j| j["crv"] = json!("P-384")), Alg::ES256, b"m", &sig), "another curve");
        assert!(!verify_with_jwk(&bare(&|j| j["x"] = json!("AQ")), Alg::ES256, b"m", &sig), "a short coordinate");
        assert!(!verify_with_jwk(&bare(&|_| {}), Alg::RS256, b"m", &sig), "an EC key for RS256");
        // Debug output names the key, never its secret.
        let d = format!("{k:?}");
        assert!(d.contains(&k.kid) && !d.contains("pkcs8"), "{d}");
    }
}
