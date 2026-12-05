//! PKCE (RFC 7636) syntax checks and constant-time comparison. [REQ-OAUTH-AUTHZ-004, REQ-OAUTH-CODE-005]

/// `code_verifier = 43*128unreserved` where
/// `unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~"`.
pub fn verifier_ok(v: &[u8]) -> bool {
    (43..=128).contains(&v.len()) && v.iter().all(|&b| is_unreserved(b))
}

/// An S256 `code_challenge` is base64url(SHA-256) without padding: exactly
/// 43 characters of the base64url alphabet.
pub fn s256_challenge_ok(c: &[u8]) -> bool {
    c.len() == 43 && c.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Constant-time equality for equal-length inputs (length is not secret).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7636_example() {
        assert!(verifier_ok(b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
        assert!(s256_challenge_ok(b"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
        assert!(!verifier_ok(b"short"));
        assert!(!verifier_ok(&[b'a'; 129]));
        assert!(!verifier_ok(&[b'+'; 43]));
        assert!(ct_eq(b"abc", b"abc") && !ct_eq(b"abc", b"abd") && !ct_eq(b"ab", b"abc"));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// ct_eq agrees with ordinary equality.
    #[kani::proof]
    #[kani::unwind(6)]
    fn ct_eq_is_equality() {
        let a: [u8; 4] = kani::any();
        let b: [u8; 4] = kani::any();
        let la: usize = kani::any();
        let lb: usize = kani::any();
        kani::assume(la <= 4 && lb <= 4);
        assert_eq!(ct_eq(&a[..la], &b[..lb]), a[..la] == b[..lb]);
    }

    /// Accepted verifiers are within the length bounds and contain only
    /// unreserved characters (no separators that could smuggle data).
    #[kani::proof]
    #[kani::unwind(130)]
    fn verifier_syntax() {
        let buf: [u8; 128] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 128);
        let v = &buf[..len];
        if verifier_ok(v) {
            assert!(len >= 43);
            let i: usize = kani::any();
            kani::assume(i < len);
            assert!(v[i] != b' ' && v[i] != b'&' && v[i] != b'=' && v[i] != b'+' && v[i] != b'%');
        } else {
            assert!(len < 43 || v.iter().any(|&b| !is_unreserved(b)));
        }
    }
}
