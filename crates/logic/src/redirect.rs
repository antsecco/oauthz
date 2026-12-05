//! Redirect URI matching. [REQ-OAUTH-AUTHZ-002, REQ-OAUTH-AUTHZ-003]
//!
//! Exact string comparison (OAuth 2.0 Security BCP §4.1.3), with the single
//! RFC 8252 §7.3 exception: for loopback IP redirect URIs of native apps the
//! port may vary. Fragments are never allowed.

/// Splits a loopback redirect URI into (host, path-and-query), dropping the
/// port. Returns `None` for anything that is not `http://127.0.0.1[:port]…`
/// or `http://[::1][:port]…`.
pub fn loopback_parts(uri: &str) -> Option<(&str, &str)> {
    let rest = uri.strip_prefix("http://")?;
    let (host, after) = match rest.strip_prefix("127.0.0.1") {
        Some(a) => ("127.0.0.1", a),
        None => ("[::1]", rest.strip_prefix("[::1]")?),
    };
    let path = match after.strip_prefix(':') {
        Some(p) => {
            let digits = p.bytes().take_while(u8::is_ascii_digit).count();
            if !(1..=5).contains(&digits) {
                return None;
            }
            &p[digits..]
        }
        None => after,
    };
    (path.is_empty() || path.starts_with('/') || path.starts_with('?')).then_some((host, path))
}

/// Does the `requested` redirect URI match the `registered` one?
pub fn matches(registered: &str, requested: &str) -> bool {
    if requested.contains('#') || registered.contains('#') {
        return false;
    }
    if registered == requested {
        return true;
    }
    match (loopback_parts(registered), loopback_parts(requested)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Matches against any of a client's registered URIs.
pub fn matches_any<'a>(registered: impl IntoIterator<Item = &'a str>, requested: &str) -> bool {
    registered.into_iter().any(|r| matches(r, requested))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_loopback() {
        assert!(matches("https://app/cb", "https://app/cb"));
        assert!(!matches("https://app/cb", "https://app/cb/"));
        assert!(!matches("https://app/cb", "https://app/cb?x=1"));
        assert!(!matches("https://app/cb", "https://app/cb#x"));
        assert!(matches("http://127.0.0.1/cb", "http://127.0.0.1:51234/cb"));
        assert!(matches("http://127.0.0.1:80/cb", "http://127.0.0.1:9/cb"));
        assert!(matches("http://[::1]/cb", "http://[::1]:8080/cb"));
        assert!(!matches("http://127.0.0.1/cb", "http://127.0.0.1:8080/other"));
        assert!(!matches("http://127.0.0.1/cb", "http://[::1]:8080/cb"));
        assert!(!matches("http://127.0.0.1/cb", "http://127.0.0.1.evil.com/cb"));
        assert!(!matches("http://127.0.0.1/cb", "http://127.0.0.1:80@evil.com/cb"));
        assert!(!matches("http://localhost/cb", "http://localhost:1/cb"));
        assert!(!matches("http://127.0.0.1/cb", "http://127.0.0.1:/cb"));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    const N: usize = 6;

    fn any_ascii(buf: &mut [u8; N]) -> &str {
        for b in buf.iter_mut() {
            *b = kani::any();
            kani::assume(b.is_ascii());
        }
        let len: usize = kani::any();
        kani::assume(len <= N);
        std::str::from_utf8(&buf[..len]).unwrap()
    }

    /// For a non-loopback registered URI, only the identical string matches,
    /// whatever is appended to the scheme+host prefix of the request.
    #[kani::proof]
    #[kani::unwind(24)]
    fn non_loopback_requires_exact_match() {
        let mut b1 = [0u8; N];
        let mut b2 = [0u8; N];
        let suffix_reg = any_ascii(&mut b1);
        let suffix_req = any_ascii(&mut b2);
        let reg = format!("https://a{suffix_reg}");
        let req = format!("https://a{suffix_req}");
        if matches(&reg, &req) {
            assert_eq!(reg, req);
            assert!(!req.contains('#'));
        }
    }

    /// For loopback URIs, a match implies the same host and the same
    /// path/query: only the port may differ, and the host cannot be
    /// extended (no `127.0.0.1.evil` or userinfo tricks).
    #[kani::proof]
    #[kani::unwind(24)]
    fn loopback_only_port_varies() {
        let mut b1 = [0u8; N];
        let mut b2 = [0u8; N];
        let tail_reg = any_ascii(&mut b1);
        let tail_req = any_ascii(&mut b2);
        let reg = format!("http://127.0.0.1{tail_reg}");
        let req = format!("http://127.0.0.1{tail_req}");
        if matches(&reg, &req) && reg != req {
            // A non-exact match only happens between two loopback URIs ...
            let (h1, p1) = loopback_parts(&reg).unwrap();
            let (h2, p2) = loopback_parts(&req).unwrap();
            // ... with the same host and the same path/query.
            assert_eq!(h1, h2);
            assert_eq!(p1, p2);
            // The request's authority ends at the port: only ':' digits may
            // follow the host, so it cannot be extended (127.0.0.1.evil,
            // userinfo tricks).
            let after = &req["http://127.0.0.1".len()..];
            let first = after.bytes().next();
            assert!(first.is_none() || matches!(first, Some(b':' | b'/' | b'?')));
            let port_len = after.len() - p2.len();
            assert!(after.as_bytes()[..port_len].iter().all(|&b| b == b':' || b.is_ascii_digit()));
        }
    }
}
