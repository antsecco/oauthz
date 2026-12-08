//! Outbound HTTP safety (SSRF protection).
//!
//! Tenant administrators configure URLs the server calls (webhooks, IdPs,
//! HTTP delivery providers). Unless `OAUTHZ_ALLOW_PRIVATE_OUTBOUND=true`,
//! requests to loopback, private, link-local, CGNAT, unique-local and other
//! non-public addresses are refused, both when the URL names an IP and
//! when DNS resolves to one: the HTTP client uses [`PublicResolver`], so a
//! DNS answer that changes between check and connect (rebinding) is still
//! filtered at connect time.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::config::Config;
use crate::error::ApiError;

/// Is this a globally routable unicast address?
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (s[0] & 0xffc0) == 0xfe80 // link local fe80::/10
                || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
                || (s[0] == 0x0064 && s[1] == 0xff9b) // NAT64 (may reach v4 private)
                || v6 == Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1))
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF protocol assignments
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // benchmarking 198.18/15
        || o[0] >= 240)
}

/// Refuses non-http(s) URLs and, unless private targets are allowed, URLs
/// that name or resolve to a non-public address.
pub async fn check_url(config: &Config, url: &str) -> Result<(), ApiError> {
    let u = url::Url::parse(url).map_err(|_| ApiError::bad_request(format!("invalid URL {url:?}")))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(ApiError::bad_request("only http(s) URLs may be called"));
    }
    if config.allow_private_outbound {
        return Ok(());
    }
    // Secrets (client secrets, webhook signatures, tokens) travel in these
    // calls: plain http is for development deployments only.
    if u.scheme() != "https" {
        return Err(ApiError::bad_request("outbound calls must use https (OAUTHZ_ALLOW_PRIVATE_OUTBOUND=true also allows http, for development)"));
    }
    // An https URL always has a host: the parser refuses one without.
    let host = u.host_str().unwrap_or_default();
    let port = u.port_or_known_default().unwrap_or(443);
    check_host(config, host, port).await
}

/// Refuses a host that resolves to a non-public address, unless private
/// outbound targets are allowed.
pub async fn check_host(config: &Config, host: &str, port: u16) -> Result<(), ApiError> {
    if config.allow_private_outbound {
        return Ok(());
    }
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let addrs: Vec<IpAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| ApiError::new(axum::http::StatusCode::BAD_GATEWAY, "dns_error", format!("{host}: {e}")))?
            .map(|a| a.ip())
            .collect(),
    };
    if addrs.is_empty() || addrs.iter().any(|ip| !is_public(*ip)) {
        return Err(ApiError::bad_request(format!(
            "{host} resolves to a non-public address; set OAUTHZ_ALLOW_PRIVATE_OUTBOUND=true to allow internal targets"
        )));
    }
    Ok(())
}

/// DNS resolver for the outbound HTTP client that drops non-public
/// addresses (connect-time SSRF protection).
pub struct PublicResolver;

impl Resolve for PublicResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let host = name.as_str().to_owned();
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.filter(|a| is_public(a.ip())).collect();
            if addrs.is_empty() {
                return Err(format!("{host}: no public address (outbound requests to internal addresses are disabled)").into());
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        for ip in
            ["10.0.0.1", "127.0.0.1", "169.254.169.254", "192.168.1.1", "172.16.0.1", "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1"]
        {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn urls_and_hosts() {
        let mut c = Config::for_tests("postgres://unused", &oauthz_domain::crypto::Sealer::generate_key(), "https://auth.example.com");
        let detail = |r: Result<(), ApiError>| r.err().map(|e| e.detail).unwrap_or_default();
        // Development deployments may call anything over http(s).
        assert!(check_url(&c, "http://127.0.0.1:8080/hook").await.is_ok());
        assert!(detail(check_url(&c, "ftp://example.com/").await).contains("http(s)"));
        c.allow_private_outbound = false;
        assert!(detail(check_url(&c, "not a url").await).contains("invalid URL"));
        assert!(detail(check_url(&c, "http://1.1.1.1/").await).contains("must use https"));
        assert!(check_url(&c, "https://1.1.1.1/").await.is_ok());
        for private in ["https://10.0.0.1/", "https://[::1]:8443/", "https://localhost/"] {
            assert!(detail(check_url(&c, private).await).contains("non-public"), "{private}");
        }
        assert!(detail(check_host(&c, "no-such-host.invalid", 443).await).contains("no-such-host.invalid"));
        c.allow_private_outbound = true;
        assert!(check_host(&c, "10.0.0.1", 389).await.is_ok(), "private hosts are allowed when configured");
    }

    #[tokio::test]
    async fn resolver_drops_private_addresses() {
        let resolve = |n: &str| PublicResolver.resolve(n.parse().unwrap());
        let ok: Vec<SocketAddr> = resolve("1.1.1.1").await.unwrap().collect();
        assert_eq!(ok, vec!["1.1.1.1:0".parse().unwrap()]);
        let err = resolve("127.0.0.1").await.err().unwrap().to_string();
        assert!(err.contains("no public address"), "{err}");
    }
}
