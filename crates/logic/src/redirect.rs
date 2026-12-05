//! Redirect URI matching. [REQ-OAUTH-AUTHZ-002, REQ-OAUTH-AUTHZ-003]
//!
//! Exact string comparison (OAuth 2.0 Security BCP §4.1.3), with the single
//! RFC 8252 §7.3 exception: for loopback IP redirect URIs of native apps the
//! port may vary. Fragments are never allowed.

/// Byte-level split of a loopback redirect URI into (host, path-and-query)
/// ranges, dropping the port. `None` for anything that is not
/// `http://127.0.0.1[:port]…` or `http://[::1][:port]…`.
pub fn loopback_spans(uri: &[u8]) -> Option<((usize, usize), usize)> {
    const SCHEME: &[u8] = b"http://";
    if !uri.starts_with(SCHEME) {
        return None;
    }
    let h = SCHEME.len();
    let host_len = if uri[h..].starts_with(b"127.0.0.1") {
        9
    } else if uri[h..].starts_with(b"[::1]") {
        5
    } else {
        return None;
    };
    let mut i = h + host_len;
    if i < uri.len() && uri[i] == b':' {
        let start = i + 1;
        let mut j = start;
        while j < uri.len() && uri[j].is_ascii_digit() {
            j += 1;
        }
        if !(1..=5).contains(&(j - start)) {
            return None;
        }
        i = j;
    }
    (i == uri.len() || uri[i] == b'/' || uri[i] == b'?').then_some(((h, h + host_len), i))
}

/// Splits a loopback redirect URI into (host, path-and-query).
pub fn loopback_parts(uri: &str) -> Option<(&str, &str)> {
    // Spans fall on ASCII bytes, hence on char boundaries.
    loopback_spans(uri.as_bytes()).map(|((a, b), p)| (&uri[a..b], &uri[p..]))
}

/// Byte-level [`matches`].
pub fn matches_bytes(registered: &[u8], requested: &[u8]) -> bool {
    if requested.contains(&b'#') || registered.contains(&b'#') {
        return false;
    }
    if registered == requested {
        return true;
    }
    match (loopback_spans(registered), loopback_spans(requested)) {
        (Some(((a, b), p)), Some(((c, d), q))) => registered[a..b] == requested[c..d] && registered[p..] == requested[q..],
        _ => false,
    }
}

/// Does the `requested` redirect URI match the `registered` one?
pub fn matches(registered: &str, requested: &str) -> bool {
    matches_bytes(registered.as_bytes(), requested.as_bytes())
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

    const TAIL: usize = 5;

    /// `prefix` followed by up to TAIL symbolic bytes.
    fn uri<const L: usize>(prefix: &[u8]) -> ([u8; L], usize) {
        let mut buf = [0u8; L];
        buf[..prefix.len()].copy_from_slice(prefix);
        let tail: usize = kani::any();
        kani::assume(tail <= TAIL);
        for i in 0..TAIL {
            buf[prefix.len() + i] = kani::any();
        }
        (buf, prefix.len() + tail)
    }

    /// For a non-loopback registered URI only the identical string matches,
    /// and fragments never match.
    #[kani::proof]
    #[kani::unwind(16)]
    fn non_loopback_requires_exact_match() {
        let (r, rl) = uri::<14>(b"https://a");
        let (q, ql) = uri::<14>(b"https://a");
        let (reg, req) = (&r[..rl], &q[..ql]);
        if matches_bytes(reg, req) {
            assert!(reg == req);
            assert!(!req.contains(&b'#'));
        }
    }

    /// For loopback URIs a non-exact match implies the same host and the
    /// same path/query; only `:digits` may differ and the authority cannot
    /// be extended (no `127.0.0.1.evil`, no userinfo).
    #[kani::proof]
    #[kani::unwind(24)]
    fn loopback_only_port_varies() {
        let (r, rl) = uri::<21>(b"http://127.0.0.1");
        let (q, ql) = uri::<21>(b"http://127.0.0.1");
        let (reg, req) = (&r[..rl], &q[..ql]);
        if matches_bytes(reg, req) && reg != req {
            let Some(((a, b), p)) = loopback_spans(reg) else { panic!() };
            let Some(((c, d), q2)) = loopback_spans(req) else { panic!() };
            assert!(reg[a..b] == req[c..d] && reg[p..] == req[q2..]);
            assert!(!req.contains(&b'#'));
            // Between host and path only ':' followed by 1-5 digits.
            let port = &req[d..q2];
            assert!(port.is_empty() || (port[0] == b':' && port.len() >= 2 && port[1..].iter().all(u8::is_ascii_digit)));
            // The authority ends right after the port.
            assert!(q2 == req.len() || req[q2] == b'/' || req[q2] == b'?');
        }
    }
}
