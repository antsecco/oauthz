//! PKCE (RFC 7636). Only `S256` is accepted; `plain` is refused.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use oauthz_logic::pkce;
use sha2::{Digest, Sha256};

/// Validates an authorization request's PKCE parameters.
pub fn check_challenge(challenge: Option<&str>, method: Option<&str>) -> Result<String, &'static str> {
    let challenge = challenge.ok_or("code_challenge is required")?;
    if method.unwrap_or("plain") != "S256" {
        return Err("code_challenge_method must be S256");
    }
    if !pkce::s256_challenge_ok(challenge.as_bytes()) {
        return Err("malformed code_challenge");
    }
    Ok(challenge.to_owned())
}

pub fn s256(verifier: &str) -> String {
    B64.encode(Sha256::digest(verifier.as_bytes()))
}

/// Verifies a token request's `code_verifier` against the stored challenge.
pub fn verify(verifier: &str, challenge: &str) -> bool {
    pkce::verifier_ok(verifier.as_bytes()) && pkce::ct_eq(s256(verifier).as_bytes(), challenge.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7636_appendix_b() {
        let v = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let c = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(s256(v), c);
        assert!(verify(v, c));
        assert!(!verify("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXK", c));
        assert_eq!(check_challenge(Some(c), Some("S256")).unwrap(), c);
        assert!(check_challenge(Some(c), None).is_err());
        assert!(check_challenge(Some(c), Some("plain")).is_err());
        assert!(check_challenge(None, Some("S256")).is_err());
        assert_eq!(check_challenge(Some("too-short"), Some("S256")), Err("malformed code_challenge"));
    }
}
