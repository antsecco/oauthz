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

/// Byte-level classification: returns label ranges into `host`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spans {
    Base,
    Tenant(usize, usize),
    Org((usize, usize), (usize, usize)),
    Other,
}

fn label_ok(l: &[u8]) -> bool {
    !l.is_empty() && !l.contains(&b'.')
}

/// Classifies `host` relative to `base` on raw bytes (see [`classify`]).
pub fn classify_bytes(host: &[u8], base: &[u8]) -> Spans {
    if base.is_empty() {
        return Spans::Other;
    }
    if host == base {
        return Spans::Base;
    }
    // host = prefix '.' base
    if host.len() < base.len() + 2 || !host.ends_with(base) || host[host.len() - base.len() - 1] != b'.' {
        return Spans::Other;
    }
    let plen = host.len() - base.len() - 1;
    let prefix = &host[..plen];
    match prefix.iter().position(|&b| b == b'.') {
        None if label_ok(prefix) => Spans::Tenant(0, plen),
        Some(i) if label_ok(&prefix[..i]) && label_ok(&prefix[i + 1..]) => Spans::Org((0, i), (i + 1, plen)),
        _ => Spans::Other,
    }
}

/// Classifies `host` relative to `base`. Labels must be non-empty and
/// contain no dots; deeper nesting is `Other`.
pub fn classify<'a>(host: &'a str, base: &str) -> HostClass<'a> {
    // Spans always fall on '.' boundaries (ASCII), hence on char boundaries.
    match classify_bytes(host.as_bytes(), base.as_bytes()) {
        Spans::Base => HostClass::Base,
        Spans::Tenant(a, b) => HostClass::Tenant { tenant: &host[a..b] },
        Spans::Org((a, b), (c, d)) => HostClass::Org { org: &host[a..b], tenant: &host[c..d] },
        Spans::Other => HostClass::Other,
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
        assert_eq!(classify("acme.auth.example.com", ""), HostClass::Other, "no base: nothing is a subdomain");
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    const N: usize = 7;

    /// Every tenant/org classification is exact: the labels are non-empty
    /// and dot-free and `host == labels ++ "." ++ base` byte for byte.
    /// Hence a host that merely ends with the base text (`evilbase`) or has
    /// empty/extra labels is never attributed to a tenant or org.
    #[kani::proof]
    #[kani::unwind(9)]
    fn classification_reconstructs_host() {
        let host: [u8; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= N);
        let host = &host[..len];
        let base: &[u8] = b"b.c";
        let label = |r: (usize, usize)| {
            let l = &host[r.0..r.1];
            assert!(!l.is_empty() && !l.contains(&b'.'));
        };
        let base_at = |start: usize| {
            assert!(host[start - 1] == b'.');
            assert!(&host[start..] == base);
        };
        match classify_bytes(host, base) {
            Spans::Base => assert!(host == base),
            Spans::Tenant(a, b) => {
                assert!(a == 0);
                label((a, b));
                base_at(b + 1);
            }
            Spans::Org((a, b), (c, d)) => {
                assert!(a == 0 && c == b + 1 && host[b] == b'.');
                label((a, b));
                label((c, d));
                base_at(d + 1);
            }
            Spans::Other => {}
        }
    }

    /// Completeness: well-formed `t.base` / `o.t.base` hosts are recognised.
    #[kani::proof]
    #[kani::unwind(9)]
    fn well_formed_hosts_are_recognised() {
        let t: u8 = kani::any();
        let o: u8 = kani::any();
        kani::assume(t != b'.' && o != b'.');
        let tenant_host = [t, b'.', b'b'];
        assert!(classify_bytes(&tenant_host, b"b") == Spans::Tenant(0, 1));
        let org_host = [o, b'.', t, b'.', b'b'];
        assert!(classify_bytes(&org_host, b"b") == Spans::Org((0, 1), (2, 3)));
    }
}
