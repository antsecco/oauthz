//! Compact JWS (JWT) encoding and verification.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::keys::{Alg, KeyError, SigningKey, verify_with_jwk};

/// Signs `claims` with `key`. `typ` is e.g. `JWT` or `at+jwt` (RFC 9068).
pub fn encode(key: &SigningKey, typ: &str, claims: &Value) -> Result<String, KeyError> {
    let header = json!({"alg": key.alg.as_str(), "kid": key.kid, "typ": typ});
    let signing_input = format!("{}.{}", B64.encode(serde_json::to_vec(&header).expect("json")), B64.encode(serde_json::to_vec(claims).expect("json")));
    let sig = key.sign(signing_input.as_bytes())?;
    Ok(format!("{signing_input}.{}", B64.encode(sig)))
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum JwtError {
    #[error("malformed token")]
    Malformed,
    #[error("unsupported algorithm")]
    Algorithm,
    #[error("unknown key id")]
    UnknownKey,
    #[error("bad signature")]
    Signature,
    #[error("unexpected token type")]
    Type,
    #[error("token expired")]
    Expired,
    #[error("token not yet valid")]
    NotYetValid,
    #[error("wrong issuer")]
    Issuer,
    /// The verification keys could not be loaded: says nothing about the
    /// token itself.
    #[error("verification keys unavailable")]
    KeysUnavailable,
}

pub struct Validation<'a> {
    pub issuer: &'a str,
    /// Expected `typ` header (case-insensitive), if any.
    pub typ: Option<&'a str>,
    pub now: i64,
    pub leeway: i64,
}

/// Verifies a compact JWS against a JWK set and validates `iss`, `exp`, `nbf`.
/// Returns the claims.
pub fn verify(token: &str, jwks: &[Value], v: &Validation<'_>) -> Result<Value, JwtError> {
    verify_by(token, v, &|header, signing_input, sig| {
        let alg = header.get("alg").and_then(Value::as_str).and_then(Alg::parse).ok_or(JwtError::Algorithm)?;
        let jwk = find_key(header, jwks)?;
        let sig = B64.decode(sig).map_err(|_| JwtError::Malformed)?;
        verify_with_jwk(jwk, alg, signing_input, &sig).then_some(()).ok_or(JwtError::Signature)
    })
}

/// The key of `jwks` that the header's `kid` names.
pub(crate) fn find_key<'k>(header: &Value, jwks: &'k [Value]) -> Result<&'k Value, JwtError> {
    let kid = header.get("kid").and_then(Value::as_str).ok_or(JwtError::UnknownKey)?;
    jwks.iter().find(|k| k.get("kid").and_then(Value::as_str) == Some(kid)).ok_or(JwtError::UnknownKey)
}

/// Checks a JWS signature, given the header, the signing input and the
/// base64url signature.
pub(crate) type SignatureCheck<'a> = &'a dyn Fn(&Value, &[u8], &str) -> Result<(), JwtError>;

/// Verifies a compact JWS whose signature `check` accepts (given the
/// header, the signing input and the base64url signature), then validates
/// `typ`, `iss`, `exp` and `nbf`. Returns the claims.
pub(crate) fn verify_by(token: &str, v: &Validation<'_>, check: SignatureCheck<'_>) -> Result<Value, JwtError> {
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(JwtError::Malformed);
    };
    let header: Value = B64.decode(h).ok().and_then(|b| serde_json::from_slice(&b).ok()).ok_or(JwtError::Malformed)?;
    check(&header, &token.as_bytes()[..h.len() + 1 + p.len()], s)?;
    if let Some(want) = v.typ {
        let typ = header.get("typ").and_then(Value::as_str).unwrap_or_default();
        if !typ.eq_ignore_ascii_case(want) {
            return Err(JwtError::Type);
        }
    }
    let claims: Value = B64.decode(p).ok().and_then(|b| serde_json::from_slice(&b).ok()).ok_or(JwtError::Malformed)?;
    if claims.get("iss").and_then(Value::as_str) != Some(v.issuer) {
        return Err(JwtError::Issuer);
    }
    let exp = claims.get("exp").and_then(Value::as_i64).ok_or(JwtError::Malformed)?;
    if !oauthz_logic::time_window::not_expired(v.now, exp, v.leeway) {
        return Err(JwtError::Expired);
    }
    if let Some(nbf) = claims.get("nbf").and_then(Value::as_i64)
        && !oauthz_logic::time_window::not_before_ok(v.now, nbf, v.leeway)
    {
        return Err(JwtError::NotYetValid);
    }
    Ok(claims)
}

/// OIDC `at_hash` / `c_hash` for SHA-256 based algorithms: left half of the
/// hash, base64url. (EdDSA uses SHA-512 per OIDC errata; we sign ID tokens
/// that carry `at_hash` with RS256/ES256 or compute SHA-512 for EdDSA.)
pub fn half_hash(alg: Alg, value: &str) -> String {
    match alg {
        Alg::RS256 | Alg::ES256 => {
            let d = Sha256::digest(value.as_bytes());
            B64.encode(&d[..16])
        }
        Alg::EdDSA => {
            let d = sha2::Sha512::digest(value.as_bytes());
            B64.encode(&d[..32])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_failures() {
        let k = SigningKey::generate(Alg::ES256).unwrap();
        let other = SigningKey::generate(Alg::ES256).unwrap();
        let jwks = vec![k.public_jwk().clone()];
        let claims = json!({"iss": "https://a", "sub": "u", "exp": 2000, "nbf": 1000});
        let t = encode(&k, "at+jwt", &claims).unwrap();
        let v = Validation { issuer: "https://a", typ: Some("at+jwt"), now: 1500, leeway: 0 };
        assert_eq!(verify(&t, &jwks, &v).unwrap()["sub"], "u");

        assert_eq!(verify(&t, &jwks, &Validation { issuer: "https://b", ..v }), Err(JwtError::Issuer));
        assert_eq!(verify(&t, &jwks, &Validation { now: 2001, ..v }), Err(JwtError::Expired));
        assert_eq!(verify(&t, &jwks, &Validation { now: 999, ..v }), Err(JwtError::NotYetValid));
        assert_eq!(verify(&t, &jwks, &Validation { typ: Some("JWT"), ..v }), Err(JwtError::Type));
        assert_eq!(verify(&t, &[other.public_jwk().clone()], &v), Err(JwtError::UnknownKey));

        // Signature from another key under our kid.
        let forged = encode(&other, "at+jwt", &claims).unwrap();
        let forged = forged.replacen(&other.kid, &k.kid, 1);
        assert!(verify(&forged, &jwks, &v).is_err());

        // Payload tampering.
        let mut parts: Vec<&str> = t.split('.').collect();
        let evil = B64.encode(serde_json::to_vec(&json!({"iss": "https://a", "sub": "admin", "exp": 2000})).unwrap());
        parts[1] = &evil;
        assert_eq!(verify(&parts.join("."), &jwks, &v), Err(JwtError::Signature));

        // alg=none and garbage.
        let none = format!("{}.{}.", B64.encode(br#"{"alg":"none"}"#), B64.encode(b"{}"));
        assert_eq!(verify(&none, &jwks, &v), Err(JwtError::Algorithm));
        assert_eq!(verify("a.b", &jwks, &v), Err(JwtError::Malformed));
    }

    #[test]
    fn half_hashes() {
        // The left half of the digest: 16 bytes for SHA-256, 32 for SHA-512 (EdDSA).
        assert_eq!(B64.decode(half_hash(Alg::ES256, "at")).unwrap().len(), 16);
        let ed = B64.decode(half_hash(Alg::EdDSA, "at")).unwrap();
        assert_eq!(ed, sha2::Sha512::digest(b"at")[..32]);
    }

    #[test]
    fn at_hash_matches_oidc_example() {
        // OIDC Core A.3: access token "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y" → at_hash "77QmUPtjPfzWtF2AnpK9RQ".
        assert_eq!(half_hash(Alg::RS256, "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y"), "77QmUPtjPfzWtF2AnpK9RQ");
    }
}
