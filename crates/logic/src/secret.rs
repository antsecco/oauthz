//! Opaque secret format: `<prefix><43 base64url chars>` (256 bits). [REQ-PAT-002]

pub const BODY_LEN: usize = 43;

pub fn body_ok(rest: &[u8]) -> bool {
    rest.len() == BODY_LEN && rest.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Index of the first prefix that `s` carries with a well-formed body.
pub fn classify(s: &[u8], prefixes: &[&[u8]]) -> Option<usize> {
    prefixes.iter().position(|p| s.len() == p.len() + BODY_LEN && s.starts_with(p) && body_ok(&s[p.len()..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_prefixes() {
        let body = [b'A'; 43];
        let pat = [b"oaz_pat_".as_slice(), &body].concat();
        assert_eq!(classify(&pat, &[b"oaz_rt_", b"oaz_pat_"]), Some(1));
        assert_eq!(classify(&pat[..pat.len() - 1], &[b"oaz_pat_"]), None);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// A classified secret has exactly the expected length and a body made
    /// only of base64url characters; distinct, non-prefix-related prefixes
    /// never both classify the same string.
    #[kani::proof]
    #[kani::unwind(50)]
    fn classification_is_exact() {
        let s: [u8; 46] = kani::any(); // "ab_" + 43
        let prefixes: [&[u8]; 2] = [b"ab_", b"cd_"];
        if let Some(i) = classify(&s, &prefixes) {
            let p = prefixes[i];
            assert!(s.starts_with(p));
            let j: usize = kani::any();
            kani::assume(j >= p.len() && j < s.len());
            assert!(s[j].is_ascii_alphanumeric() || s[j] == b'-' || s[j] == b'_');
            let other = prefixes[1 - i];
            assert!(!s.starts_with(other));
        }
    }
}
