//! Host-name classification for tenant/org routing. [REQ-TEN-002..004]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostClass<'a> {
    /// The canonical base host itself.
    Base,
    /// `{tenant}.{base}`
    Tenant { tenant: &'a str },
    /// `{org}.{tenant}.{base}`
    Org { org: &'a str, tenant: &'a str },
    /// Anything else (custom domains are looked up separately).
    Other,
}

/// Classifies `host` relative to `base`. Labels must be non-empty and
/// contain no dots; deeper nesting is `Other`.
pub fn classify<'a>(host: &'a str, base: &str) -> HostClass<'a> {
    if base.is_empty() {
        return HostClass::Other;
    }
    if host == base {
        return HostClass::Base;
    }
    let Some(prefix) = host.strip_suffix(base).and_then(|p| p.strip_suffix('.')) else {
        return HostClass::Other;
    };
    let label_ok = |l: &str| !l.is_empty() && !l.contains('.');
    match prefix.split_once('.') {
        None if label_ok(prefix) => HostClass::Tenant { tenant: prefix },
        Some((org, tenant)) if label_ok(org) && label_ok(tenant) => HostClass::Org { org, tenant },
        _ => HostClass::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes() {
        let b = "auth.example.com";
        assert_eq!(classify(b, b), HostClass::Base);
        assert_eq!(classify("acme.auth.example.com", b), HostClass::Tenant { tenant: "acme" });
        assert_eq!(classify("eng.acme.auth.example.com", b), HostClass::Org { org: "eng", tenant: "acme" });
        assert_eq!(classify("x.eng.acme.auth.example.com", b), HostClass::Other);
        assert_eq!(classify(".auth.example.com", b), HostClass::Other);
        assert_eq!(classify("a..auth.example.com", b), HostClass::Other);
        assert_eq!(classify("evilauth.example.com", b), HostClass::Other);
        assert_eq!(classify("auth.example.com.evil", b), HostClass::Other);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    const N: usize = 5;

    /// A tenant/org classification is exact: reassembling the labels with
    /// the base yields the original host, labels are non-empty and dot-free.
    /// Hence a host that merely ends with the base string (e.g.
    /// `evilbase`) can never be attributed to a tenant.
    #[kani::proof]
    #[kani::unwind(12)]
    fn classification_reconstructs_host() {
        let mut buf = [0u8; N];
        for b in buf.iter_mut() {
            *b = kani::any();
            kani::assume(*b == b'.' || *b == b'a' || *b == b'b');
        }
        let len: usize = kani::any();
        kani::assume(len <= N);
        let host = std::str::from_utf8(&buf[..len]).unwrap();
        let base = "b";
        match classify(host, base) {
            HostClass::Base => assert_eq!(host, base),
            HostClass::Tenant { tenant } => {
                assert!(!tenant.is_empty() && !tenant.contains('.'));
                assert_eq!(format!("{tenant}.{base}"), host);
            }
            HostClass::Org { org, tenant } => {
                assert!(!org.is_empty() && !org.contains('.'));
                assert!(!tenant.is_empty() && !tenant.contains('.'));
                assert_eq!(format!("{org}.{tenant}.{base}"), host);
            }
            HostClass::Other => {}
        }
    }
}
