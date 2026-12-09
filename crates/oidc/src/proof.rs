//! Signed JWTs from clients: `private_key_jwt` client assertions (RFC 7523
//! §2.2, OIDC Core §9), DPoP proofs (RFC 9449) and request objects (JAR,
//! RFC 9101). Replay of their `jti` is checked by the caller, which has
//! storage.
//!
//! All are signed with ML-DSA only ([`crate::pq`]): a classical signature
//! (`RS256`, `ES256`, `EdDSA`) is refused as an unsupported algorithm.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::jwt::{JwtError, Validation, find_key, verify_by};
use crate::keys::KeyError;
use crate::pq::{self, PqAlg, PqSigningKey};

pub const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// Longest accepted lifetime of a client assertion or age of a DPoP proof.
pub const MAX_PROOF_AGE_SECS: i64 = 300;
/// The `typ` of a request object (RFC 9101 §10.8).
pub const REQUEST_OBJECT_TYP: &str = "oauth-authz-req+jwt";
/// Longest accepted lifetime of a request object (FAPI 2.0 Message Signing
/// allows an hour).
pub const MAX_REQUEST_OBJECT_LIFETIME_SECS: i64 = 3600;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProofError {
    #[error("{0}")]
    Jwt(#[from] JwtError),
    #[error("{0} is missing or wrong")]
    Claim(&'static str),
    #[error("the proof lives too long or is too old")]
    Lifetime,
    #[error("the proof's key is not an acceptable public key: {0}")]
    Key(#[from] pq::JwkError),
}

fn aud_matches(aud: Option<&Value>, accepted: &[&str]) -> bool {
    match aud {
        Some(Value::String(a)) => accepted.contains(&a.as_str()),
        Some(Value::Array(a)) => a.iter().any(|v| v.as_str().is_some_and(|s| accepted.contains(&s))),
        _ => false,
    }
}

/// A verified client assertion: what the caller needs to stop replays.
#[derive(Debug)]
pub struct Assertion {
    pub jti: String,
    pub exp: i64,
}

/// Verifies a `private_key_jwt` client assertion against the client's
/// registered keys: `iss` = `sub` = `client_id`, `aud` one of `audiences`
/// (the token endpoint URL or the issuer), a `jti`, and a short lifetime.
pub fn verify_client_assertion(token: &str, jwks: &[Value], client_id: &str, audiences: &[&str], now: i64) -> Result<Assertion, ProofError> {
    let claims = verify_by(token, &Validation { issuer: client_id, typ: None, now, leeway: 30 }, &|header, signing_input, sig| {
        check_client_signature(jwks, header, signing_input, sig)
    })?;
    if claims.get("sub").and_then(Value::as_str) != Some(client_id) {
        return Err(ProofError::Claim("sub"));
    }
    if !aud_matches(claims.get("aud"), audiences) {
        return Err(ProofError::Claim("aud"));
    }
    let jti = claims.get("jti").and_then(Value::as_str).filter(|j| !j.is_empty() && j.len() <= 256).ok_or(ProofError::Claim("jti"))?;
    let exp = claims.get("exp").and_then(Value::as_i64).ok_or(ProofError::Claim("exp"))?;
    let start = claims.get("iat").and_then(Value::as_i64).unwrap_or(now);
    // The times are the client's: saturate rather than overflow.
    if exp.saturating_sub(start) > MAX_PROOF_AGE_SECS || exp.saturating_sub(now) > MAX_PROOF_AGE_SECS {
        return Err(ProofError::Lifetime);
    }
    Ok(Assertion { jti: jti.to_owned(), exp })
}

/// Checks a client's ML-DSA signature with the registered key the header's
/// `kid` names.
fn check_client_signature(jwks: &[Value], header: &Value, signing_input: &[u8], sig: &str) -> Result<(), JwtError> {
    let alg = pq_alg(header)?;
    let jwk = find_key(header, jwks)?;
    let sig = B64.decode(sig).map_err(|_| JwtError::Malformed)?;
    pq::verify(jwk, alg, signing_input, &sig).then_some(()).ok_or(JwtError::Signature)
}

/// Verifies a request object (RFC 9101) against the client's registered
/// keys and returns its claims: the authorization request's parameters.
///
/// It must be signed (never `alg: none`, never encrypted) with ML-DSA, have
/// `typ` `oauth-authz-req+jwt` if it has one (so a client assertion or a
/// DPoP proof cannot pass for one), `iss` and `client_id` = `client_id`,
/// the issuer among its audiences, and live at most an hour.
pub fn verify_request_object(token: &str, jwks: &[Value], client_id: &str, issuer: &str, now: i64) -> Result<Map<String, Value>, ProofError> {
    let claims = verify_by(token, &Validation { issuer: client_id, typ: None, now, leeway: 30 }, &|header, signing_input, sig| {
        if header.get("typ").is_some_and(|t| !t.as_str().is_some_and(|t| t.eq_ignore_ascii_case(REQUEST_OBJECT_TYP))) {
            return Err(JwtError::Type);
        }
        check_client_signature(jwks, header, signing_input, sig)
    })?;
    // verify_by found `iss` in the claims, so they are an object.
    let Value::Object(claims) = claims else { return Err(JwtError::Malformed.into()) };
    if claims.get("client_id").and_then(Value::as_str) != Some(client_id) {
        return Err(ProofError::Claim("client_id"));
    }
    if !aud_matches(claims.get("aud"), &[issuer]) {
        return Err(ProofError::Claim("aud"));
    }
    // verify_by required a numeric `exp`.
    let exp = claims.get("exp").and_then(Value::as_i64).unwrap_or_default();
    let start = claims.get("nbf").or_else(|| claims.get("iat")).and_then(Value::as_i64).unwrap_or(now);
    if exp.saturating_sub(start) > MAX_REQUEST_OBJECT_LIFETIME_SECS || exp.saturating_sub(now) > MAX_REQUEST_OBJECT_LIFETIME_SECS {
        return Err(ProofError::Lifetime);
    }
    Ok(claims)
}

/// The header's `alg`, which must name an ML-DSA parameter set.
fn pq_alg(header: &Value) -> Result<PqAlg, JwtError> {
    header.get("alg").and_then(Value::as_str).and_then(PqAlg::parse).ok_or(JwtError::Algorithm)
}

/// A verified DPoP proof.
#[derive(Debug)]
pub struct Dpop {
    /// RFC 7638 thumbprint of the proof key: the `cnf.jkt` of bound tokens.
    pub jkt: String,
    pub jti: String,
    pub iat: i64,
    /// The server-provided `nonce` claim, if any (RFC 9449 §8).
    pub nonce: Option<String>,
}

/// `htu` comparison ignores query and fragment (RFC 9449 §4.3).
fn same_htu(a: &str, b: &str) -> bool {
    let strip = |u: &str| u.split(['?', '#']).next().unwrap_or_default().trim_end_matches('/').to_ascii_lowercase();
    strip(a) == strip(b)
}

/// Base64url SHA-256 of an access token (the proof's `ath`).
pub fn ath(access_token: &str) -> String {
    B64.encode(Sha256::digest(access_token.as_bytes()))
}

/// Verifies a DPoP proof for a request to `method` `url`, made within
/// [`MAX_PROOF_AGE_SECS`] of `now`. With `access_token`, the proof must
/// carry its hash (`ath`).
pub fn verify_dpop(proof: &str, method: &str, url: &str, access_token: Option<&str>, now: i64) -> Result<Dpop, ProofError> {
    let mut parts = proof.split('.');
    let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(JwtError::Malformed.into());
    };
    let header: Value = B64.decode(h).ok().and_then(|b| serde_json::from_slice(&b).ok()).ok_or(JwtError::Malformed)?;
    if !header.get("typ").and_then(Value::as_str).is_some_and(|t| t.eq_ignore_ascii_case("dpop+jwt")) {
        return Err(JwtError::Type.into());
    }
    let alg = pq_alg(&header)?;
    let jwk = header.get("jwk").unwrap_or(&Value::Null);
    pq::check_public_jwk(jwk)?;
    let sig = B64.decode(s).map_err(|_| JwtError::Malformed)?;
    if !pq::verify(jwk, alg, &proof.as_bytes()[..h.len() + 1 + p.len()], &sig) {
        return Err(JwtError::Signature.into());
    }
    let claims: Value = B64.decode(p).ok().and_then(|b| serde_json::from_slice(&b).ok()).ok_or(JwtError::Malformed)?;
    let jti = claims.get("jti").and_then(Value::as_str).filter(|j| !j.is_empty() && j.len() <= 256).ok_or(ProofError::Claim("jti"))?;
    if !claims.get("htm").and_then(Value::as_str).is_some_and(|m| m.eq_ignore_ascii_case(method)) {
        return Err(ProofError::Claim("htm"));
    }
    if !claims.get("htu").and_then(Value::as_str).is_some_and(|u| same_htu(u, url)) {
        return Err(ProofError::Claim("htu"));
    }
    let iat = claims.get("iat").and_then(Value::as_i64).ok_or(ProofError::Claim("iat"))?;
    // `iat` is the client's: `abs_diff` cannot overflow, as `now - iat` can.
    if now.abs_diff(iat) > MAX_PROOF_AGE_SECS.unsigned_abs() {
        return Err(ProofError::Lifetime);
    }
    if let Some(at) = access_token
        && claims.get("ath").and_then(Value::as_str) != Some(ath(at).as_str())
    {
        return Err(ProofError::Claim("ath"));
    }
    let nonce = claims.get("nonce").and_then(Value::as_str).filter(|n| n.len() <= 256).map(str::to_owned);
    Ok(Dpop { jkt: pq::thumbprint(jwk), jti: jti.to_owned(), iat, nonce })
}

/// Signs a JWT with an explicit header (for clients and tests: assertions
/// and DPoP proofs).
pub fn sign_with_header(key: &PqSigningKey, header: &Value, claims: &Value) -> Result<String, KeyError> {
    let input = format!("{}.{}", B64.encode(serde_json::to_vec(header).expect("json")), B64.encode(serde_json::to_vec(claims).expect("json")));
    let sig = key.sign(input.as_bytes())?;
    Ok(format!("{input}.{}", B64.encode(sig)))
}

/// A DPoP proof (for clients and tests).
pub fn dpop_proof(key: &PqSigningKey, method: &str, url: &str, access_token: Option<&str>, iat: i64) -> Result<String, KeyError> {
    dpop_proof_with_nonce(key, method, url, access_token, iat, None)
}

/// A DPoP proof carrying a server-provided nonce (for clients and tests).
pub fn dpop_proof_with_nonce(
    key: &PqSigningKey,
    method: &str,
    url: &str,
    access_token: Option<&str>,
    iat: i64,
    nonce: Option<&str>,
) -> Result<String, KeyError> {
    // The proof carries the public JWK without its kid (an AKP key keeps its
    // alg, one of the members its thumbprint covers).
    let mut jwk = key.public_jwk().as_object().cloned().unwrap_or_default();
    jwk.remove("kid");
    let header = serde_json::json!({"typ": "dpop+jwt", "alg": key.alg.as_str(), "jwk": jwk});
    let mut claims = serde_json::json!({"jti": uuid_like(), "htm": method, "htu": url, "iat": iat});
    if let Some(at) = access_token {
        claims["ath"] = Value::String(ath(at));
    }
    if let Some(n) = nonce {
        claims["nonce"] = Value::String(n.to_owned());
    }
    sign_with_header(key, &header, &claims)
}

fn uuid_like() -> String {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::rng().fill_bytes(&mut b);
    B64.encode(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{Alg, SigningKey};
    use serde_json::json;

    /// A JWS over `header` and `claims` signed with a classical key.
    fn classical(key: &SigningKey, header: &Value, claims: &Value) -> String {
        let input = format!("{}.{}", B64.encode(serde_json::to_vec(header).unwrap()), B64.encode(serde_json::to_vec(claims).unwrap()));
        format!("{input}.{}", B64.encode(key.sign(input.as_bytes()).unwrap()))
    }

    #[test]
    fn client_assertions() {
        let k = PqSigningKey::generate(PqAlg::MlDsa65).unwrap();
        let jwks = vec![k.public_jwk().clone()];
        let aud = ["https://a/oauth/token", "https://a"];
        let mk = |claims: Value| sign_with_header(&k, &json!({"alg": "ML-DSA-65", "kid": k.kid}), &claims).unwrap();
        let ok = mk(json!({"iss": "c1", "sub": "c1", "aud": "https://a/oauth/token", "jti": "j", "iat": 1000, "exp": 1060}));
        assert_eq!(verify_client_assertion(&ok, &jwks, "c1", &aud, 1010).unwrap().jti, "j");
        assert!(verify_client_assertion(&ok, &jwks, "c2", &aud, 1010).is_err(), "another client");
        let arr = mk(json!({"iss": "c1", "sub": "c1", "aud": ["x", "https://a"], "jti": "j", "iat": 1000, "exp": 1060}));
        assert!(verify_client_assertion(&arr, &jwks, "c1", &aud, 1010).is_ok());
        let wrong_aud = mk(json!({"iss": "c1", "sub": "c1", "aud": "https://b", "jti": "j", "iat": 1000, "exp": 1060}));
        assert_eq!(verify_client_assertion(&wrong_aud, &jwks, "c1", &aud, 1010).unwrap_err(), ProofError::Claim("aud"));
        let no_jti = mk(json!({"iss": "c1", "sub": "c1", "aud": "https://a", "iat": 1000, "exp": 1060}));
        assert_eq!(verify_client_assertion(&no_jti, &jwks, "c1", &aud, 1010).unwrap_err(), ProofError::Claim("jti"));
        let long = mk(json!({"iss": "c1", "sub": "c1", "aud": "https://a", "jti": "j", "iat": 1000, "exp": 100_000}));
        assert_eq!(verify_client_assertion(&long, &jwks, "c1", &aud, 1010).unwrap_err(), ProofError::Lifetime);
        assert!(verify_client_assertion(&ok, &jwks, "c1", &aud, 2000).is_err(), "expired");
        // An extreme iat is refused, not an overflow.
        let ancient = mk(json!({"iss": "c1", "sub": "c1", "aud": "https://a", "jti": "j", "iat": i64::MIN, "exp": 1060}));
        assert_eq!(verify_client_assertion(&ancient, &jwks, "c1", &aud, 1010).unwrap_err(), ProofError::Lifetime);
        let other_sub = mk(json!({"iss": "c1", "sub": "c2", "aud": "https://a", "jti": "j", "iat": 1000, "exp": 1060}));
        assert_eq!(verify_client_assertion(&other_sub, &jwks, "c1", &aud, 1010).unwrap_err(), ProofError::Claim("sub"));
        let odd_aud = mk(json!({"iss": "c1", "sub": "c1", "aud": 7, "jti": "j", "iat": 1000, "exp": 1060}));
        assert_eq!(verify_client_assertion(&odd_aud, &jwks, "c1", &aud, 1010).unwrap_err(), ProofError::Claim("aud"));
        // The signature is checked.
        let mut tampered = ok.clone();
        tampered.push('!');
        assert_eq!(verify_client_assertion(&tampered, &jwks, "c1", &aud, 1010).unwrap_err(), ProofError::from(JwtError::Malformed));
        let other = PqSigningKey::generate(PqAlg::MlDsa65).unwrap();
        let forged = sign_with_header(
            &other,
            &json!({"alg": "ML-DSA-65", "kid": k.kid}),
            &json!({"iss": "c1", "sub": "c1", "aud": "https://a", "jti": "j", "iat": 1000, "exp": 1060}),
        )
        .unwrap();
        assert_eq!(verify_client_assertion(&forged, &jwks, "c1", &aud, 1010).unwrap_err(), ProofError::from(JwtError::Signature));
        let unknown = sign_with_header(&k, &json!({"alg": "ML-DSA-65", "kid": "x"}), &json!({"iss": "c1"})).unwrap();
        assert_eq!(verify_client_assertion(&unknown, &jwks, "c1", &aud, 1010).unwrap_err(), ProofError::from(JwtError::UnknownKey));
    }

    #[test]
    fn classical_client_assertions_are_refused() {
        let claims = json!({"iss": "c1", "sub": "c1", "aud": "https://a", "jti": "j", "iat": 1000, "exp": 1060});
        for alg in Alg::ALL {
            let k = SigningKey::generate(alg).unwrap();
            let t = classical(&k, &json!({"alg": alg.as_str(), "kid": k.kid}), &claims);
            let e = verify_client_assertion(&t, &[k.public_jwk().clone()], "c1", &["https://a"], 1010).unwrap_err();
            assert_eq!(e, ProofError::from(JwtError::Algorithm), "{alg:?}");
        }
        // An ML-DSA alg over a classical key verifies nothing.
        let ec = SigningKey::generate(Alg::ES256).unwrap();
        let t = classical(&ec, &json!({"alg": "ML-DSA-65", "kid": ec.kid}), &claims);
        let e = verify_client_assertion(&t, &[ec.public_jwk().clone()], "c1", &["https://a"], 1010).unwrap_err();
        assert_eq!(e, ProofError::from(JwtError::Signature));
    }

    #[test]
    fn request_objects() {
        let k = PqSigningKey::generate(PqAlg::MlDsa87).unwrap();
        let jwks = vec![k.public_jwk().clone()];
        let iss = "https://a";
        let header = json!({"alg": "ML-DSA-87", "kid": k.kid, "typ": REQUEST_OBJECT_TYP});
        let mk = |claims: Value| sign_with_header(&k, &header, &claims).unwrap();
        let base = json!({"iss": "c1", "client_id": "c1", "aud": iss, "iat": 1000, "exp": 1060, "response_type": "code", "max_age": 0});
        let with = |f: &dyn Fn(&mut Value)| {
            let mut c = base.clone();
            f(&mut c);
            mk(c)
        };
        let ok = verify_request_object(&mk(base.clone()), &jwks, "c1", iss, 1010).unwrap();
        assert_eq!((ok["response_type"].as_str(), ok["max_age"].as_i64()), (Some("code"), Some(0)), "the claims are the parameters");
        // typ is optional, in any case, and the audience may be one of several.
        let untyped = sign_with_header(&k, &json!({"alg": "ML-DSA-87", "kid": k.kid}), &base).unwrap();
        assert!(verify_request_object(&untyped, &jwks, "c1", iss, 1010).is_ok());
        let upper = sign_with_header(&k, &json!({"alg": "ML-DSA-87", "kid": k.kid, "typ": "OAUTH-AUTHZ-REQ+JWT"}), &base).unwrap();
        assert!(verify_request_object(&upper, &jwks, "c1", iss, 1010).is_ok());
        assert!(verify_request_object(&with(&|c| c["aud"] = json!(["x", iss])), &jwks, "c1", iss, 1010).is_ok());

        // Another JWT of the client's (an assertion, a DPoP proof) is no request object.
        for typ in [json!("JWT"), json!("dpop+jwt"), json!(7)] {
            let t = sign_with_header(&k, &json!({"alg": "ML-DSA-87", "kid": k.kid, "typ": typ}), &base).unwrap();
            assert_eq!(verify_request_object(&t, &jwks, "c1", iss, 1010).unwrap_err(), ProofError::from(JwtError::Type), "{typ}");
        }
        let e = |t: String| verify_request_object(&t, &jwks, "c1", iss, 1010).unwrap_err();
        assert_eq!(e(with(&|c| c["iss"] = json!("c2"))), ProofError::from(JwtError::Issuer));
        assert_eq!(verify_request_object(&mk(base.clone()), &jwks, "c2", iss, 1010).unwrap_err(), ProofError::from(JwtError::Issuer), "another client");
        assert_eq!(e(with(&|c| c["client_id"] = json!("c2"))), ProofError::Claim("client_id"));
        assert_eq!(e(with(&|c| _ = c.as_object_mut().unwrap().remove("client_id"))), ProofError::Claim("client_id"));
        assert_eq!(e(with(&|c| c["aud"] = json!("https://b"))), ProofError::Claim("aud"));
        assert_eq!(e(with(&|c| _ = c.as_object_mut().unwrap().remove("aud"))), ProofError::Claim("aud"));
        assert_eq!(e(with(&|c| _ = c.as_object_mut().unwrap().remove("exp"))), ProofError::from(JwtError::Malformed), "exp is required");
        assert_eq!(verify_request_object(&mk(base.clone()), &jwks, "c1", iss, 2000).unwrap_err(), ProofError::from(JwtError::Expired));
        assert_eq!(e(with(&|c| c["nbf"] = json!(1500))), ProofError::from(JwtError::NotYetValid));
        // At most an hour, counted from nbf, else iat, else now; extremes saturate.
        assert!(verify_request_object(&with(&|c| c["exp"] = json!(4600)), &jwks, "c1", iss, 1010).is_ok());
        assert_eq!(e(with(&|c| c["exp"] = json!(4601))), ProofError::Lifetime);
        assert_eq!(e(with(&|c| c["nbf"] = json!(i64::MIN))), ProofError::Lifetime);
        let no_start = |c: &mut Value| {
            _ = c.as_object_mut().unwrap().remove("iat");
            c["exp"] = json!(5000);
        };
        assert_eq!(e(with(&no_start)), ProofError::Lifetime);
        assert!(verify_request_object(&with(&|c| _ = c.as_object_mut().unwrap().remove("iat")), &jwks, "c1", iss, 1010).is_ok());

        // Unsigned, classical, forged, unknown-key and encrypted objects are refused.
        let none = format!("{}.{}.", B64.encode(br#"{"alg":"none"}"#), B64.encode(serde_json::to_vec(&base).unwrap()));
        assert_eq!(e(none), ProofError::from(JwtError::Algorithm));
        let ec = SigningKey::generate(Alg::ES256).unwrap();
        let t = classical(&ec, &json!({"alg": "ES256", "kid": k.kid}), &base);
        assert_eq!(e(t), ProofError::from(JwtError::Algorithm));
        let other = PqSigningKey::generate(PqAlg::MlDsa87).unwrap();
        assert_eq!(e(sign_with_header(&other, &header, &base).unwrap()), ProofError::from(JwtError::Signature));
        let unknown = sign_with_header(&k, &json!({"alg": "ML-DSA-87", "kid": "nope"}), &base).unwrap();
        assert_eq!(e(unknown), ProofError::from(JwtError::UnknownKey));
        assert_eq!(e("a.b.c.d.e".into()), ProofError::from(JwtError::Malformed), "a JWE");
        let mut bad_sig = mk(base.clone());
        bad_sig.push('!');
        assert_eq!(e(bad_sig), ProofError::from(JwtError::Malformed));
    }

    #[test]
    fn dpop_proofs() {
        let k = PqSigningKey::generate(PqAlg::MlDsa44).unwrap();
        let url = "https://a/oauth/token";
        let p = dpop_proof(&k, "POST", url, None, 1000).unwrap();
        let d = verify_dpop(&p, "POST", "https://a/oauth/token?x=1", None, 1010).unwrap();
        assert_eq!(d.jkt, k.kid, "the jkt is the key's thumbprint");
        assert_eq!(verify_dpop(&p, "GET", url, None, 1010).unwrap_err(), ProofError::Claim("htm"));
        assert_eq!(verify_dpop(&p, "POST", "https://b/oauth/token", None, 1010).unwrap_err(), ProofError::Claim("htu"));
        assert_eq!(verify_dpop(&p, "POST", url, None, 5000).unwrap_err(), ProofError::Lifetime);
        // Extreme times, whose difference from now does not fit an i64, are
        // refused rather than wrapping into the window.
        for (iat, now) in [(i64::MIN, 1010), (i64::MIN + 1010, 1010), (i64::MAX, -1010)] {
            let p = dpop_proof(&k, "POST", url, None, iat).unwrap();
            assert_eq!(verify_dpop(&p, "POST", url, None, now).unwrap_err(), ProofError::Lifetime, "iat {iat}");
        }
        assert_eq!(verify_dpop(&p, "POST", url, Some("at"), 1010).unwrap_err(), ProofError::Claim("ath"));
        let bound = dpop_proof(&k, "GET", "https://a/oauth/userinfo", Some("at"), 1000).unwrap();
        assert!(verify_dpop(&bound, "GET", "https://a/oauth/userinfo", Some("at"), 1000).is_ok());
        // A server nonce rides along in the proof; one past 256 bytes is ignored.
        assert_eq!(d.nonce, None);
        let p = dpop_proof_with_nonce(&k, "POST", url, None, 1000, Some("n-1")).unwrap();
        assert_eq!(verify_dpop(&p, "POST", url, None, 1000).unwrap().nonce.as_deref(), Some("n-1"));
        let long = "n".repeat(257);
        let p = dpop_proof_with_nonce(&k, "POST", url, None, 1000, Some(&long)).unwrap();
        assert_eq!(verify_dpop(&p, "POST", url, None, 1000).unwrap().nonce, None);
        // A private key in the header, a missing key, or a plain JWT, is refused.
        let claims = json!({"jti": "j", "htm": "POST", "htu": url, "iat": 1000});
        let mut jwk = k.public_jwk().clone();
        jwk["priv"] = json!("secret");
        let bad = sign_with_header(&k, &json!({"typ": "dpop+jwt", "alg": "ML-DSA-44", "jwk": jwk}), &claims).unwrap();
        assert_eq!(verify_dpop(&bad, "POST", url, None, 1000).unwrap_err(), ProofError::Key(pq::JwkError::Private));
        let keyless = sign_with_header(&k, &json!({"typ": "dpop+jwt", "alg": "ML-DSA-44"}), &claims).unwrap();
        assert_eq!(verify_dpop(&keyless, "POST", url, None, 1000).unwrap_err(), ProofError::Key(pq::JwkError::KeyType(String::new())));
        let other = PqSigningKey::generate(PqAlg::MlDsa44).unwrap();
        let swapped = sign_with_header(&other, &json!({"typ": "dpop+jwt", "alg": "ML-DSA-44", "jwk": k.public_jwk()}), &claims).unwrap();
        assert_eq!(
            verify_dpop(&swapped, "POST", url, None, 1000).unwrap_err(),
            ProofError::from(JwtError::Signature),
            "signed by another key than the header's"
        );
        let mut cut = p.clone();
        cut.push('!');
        assert_eq!(verify_dpop(&cut, "POST", url, None, 1010).unwrap_err(), ProofError::from(JwtError::Malformed));
        assert_eq!(verify_dpop("a.b", "POST", url, None, 1000).unwrap_err(), ProofError::from(JwtError::Malformed));
        let plain = sign_with_header(&k, &json!({"typ": "JWT", "alg": "ML-DSA-44", "jwk": k.public_jwk()}), &json!({"jti": "j"})).unwrap();
        assert_eq!(verify_dpop(&plain, "POST", url, None, 1000).unwrap_err(), ProofError::from(JwtError::Type));
        let key_error = ProofError::Key(pq::JwkError::Private).to_string();
        assert!(key_error.contains("private key material"), "{key_error}");
    }

    #[test]
    fn classical_dpop_proofs_are_refused() {
        let claims = json!({"jti": "j", "htm": "POST", "htu": "https://a/t", "iat": 1000});
        for alg in Alg::ALL {
            let k = SigningKey::generate(alg).unwrap();
            let p = classical(&k, &json!({"typ": "dpop+jwt", "alg": alg.as_str(), "jwk": k.public_jwk()}), &claims);
            assert_eq!(verify_dpop(&p, "POST", "https://a/t", None, 1000).unwrap_err(), ProofError::from(JwtError::Algorithm), "{alg:?}");
            // Claiming ML-DSA does not let a classical key through.
            let p = classical(&k, &json!({"typ": "dpop+jwt", "alg": "ML-DSA-65", "jwk": k.public_jwk()}), &claims);
            assert!(matches!(verify_dpop(&p, "POST", "https://a/t", None, 1000).unwrap_err(), ProofError::Key(pq::JwkError::KeyType(_))), "{alg:?}");
        }
    }
}
