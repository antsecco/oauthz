//! Public paths of the server's well-known routes.
//!
//! Every externally visible route has a stable name (`token`, `login`,
//! `api`, …) and an internal path, which is where the router serves it.
//! The public path of each route can be changed in the configuration
//! (`OAUTHZ_ROUTE_<NAME>=/path`, or `OAUTHZ_ROUTES` as a JSON object):
//!
//! - incoming requests to a public path are rewritten to the internal path
//!   before anything else sees them (rate limits, metrics, handlers), and
//!   the internal path keeps working as an alias;
//! - every URL the server hands out (discovery, redirects, links in emails,
//!   IdP callback and SAML URLs, DPoP `htu`, the flow cookie's path) uses
//!   the public path;
//! - the hosted UI receives the public paths in its HTML shell.
//!
//! The discovery document stays at `/.well-known/openid-configuration`,
//! where OpenID Connect requires it.

use std::collections::BTreeMap;

use anyhow::bail;

/// Whether a route is one path or a subtree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Exact,
    Prefix,
}

/// A well-known route.
#[derive(Debug, Clone, Copy)]
pub struct Route {
    pub name: &'static str,
    pub internal: &'static str,
    pub kind: Kind,
    pub description: &'static str,
}

/// Every route whose public path can be changed.
pub const ROUTES: &[Route] = &[
    Route { name: "authorize", internal: "/oauth/authorize", kind: Kind::Exact, description: "OAuth authorization endpoint" },
    Route { name: "token", internal: "/oauth/token", kind: Kind::Exact, description: "OAuth token endpoint" },
    Route { name: "par", internal: "/oauth/par", kind: Kind::Exact, description: "pushed authorization requests" },
    Route { name: "device_authorization", internal: "/oauth/device_authorization", kind: Kind::Exact, description: "device authorization endpoint" },
    Route { name: "device", internal: "/oauth/device", kind: Kind::Prefix, description: "device code lookup and decision (hosted UI)" },
    Route {
        name: "backchannel_authentication",
        internal: "/oauth/bc-authorize",
        kind: Kind::Exact,
        description: "backchannel authentication endpoint (OpenID CIBA)",
    },
    Route { name: "ciba", internal: "/oauth/ciba", kind: Kind::Prefix, description: "backchannel authentication lookup and decision (hosted UI)" },
    Route { name: "introspect", internal: "/oauth/introspect", kind: Kind::Exact, description: "token introspection" },
    Route { name: "revoke", internal: "/oauth/revoke", kind: Kind::Exact, description: "token revocation" },
    Route { name: "userinfo", internal: "/oauth/userinfo", kind: Kind::Exact, description: "OIDC userinfo" },
    Route { name: "end_session", internal: "/oauth/logout", kind: Kind::Exact, description: "RP-initiated logout" },
    Route { name: "jwks", internal: "/oauth/jwks", kind: Kind::Exact, description: "signing keys (JWKS)" },
    Route { name: "register", internal: "/oauth/register", kind: Kind::Prefix, description: "dynamic client registration (RFC 7591/7592)" },
    Route { name: "login", internal: "/login", kind: Kind::Prefix, description: "browser login flow, IdP callbacks, SAML" },
    Route { name: "api", internal: "/api/v1", kind: Kind::Prefix, description: "management API" },
    Route { name: "scim", internal: "/scim/v2", kind: Kind::Prefix, description: "SCIM 2.0" },
    Route { name: "setup", internal: "/setup", kind: Kind::Prefix, description: "self-service SSO and SCIM setup (setup links)" },
    Route { name: "ui", internal: "/ui", kind: Kind::Prefix, description: "hosted UI" },
    Route { name: "healthz", internal: "/healthz", kind: Kind::Exact, description: "liveness probe" },
    Route { name: "readyz", internal: "/readyz", kind: Kind::Exact, description: "readiness probe" },
    Route { name: "metrics", internal: "/metrics", kind: Kind::Exact, description: "Prometheus metrics" },
    Route { name: "tls_ask", internal: "/tls/ask", kind: Kind::Exact, description: "on-demand TLS check for proxies" },
];

/// Paths no route may take.
const RESERVED: &[&str] = &["/.well-known"];

fn route(name: &str) -> Option<&'static Route> {
    ROUTES.iter().find(|r| r.name == name)
}

/// Whether `path` is `base` or below it (for prefix routes).
fn under(path: &str, base: &str, kind: Kind) -> Option<usize> {
    match kind {
        Kind::Exact => (path == base).then_some(base.len()),
        Kind::Prefix => (path == base || path.strip_prefix(base).is_some_and(|r| r.starts_with('/'))).then_some(base.len()),
    }
}

/// The public paths in effect.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Routes {
    /// Only the routes whose public path differs from the internal one.
    overrides: BTreeMap<&'static str, String>,
}

impl Routes {
    /// Validates and applies `name → public path` overrides.
    pub fn new(overrides: impl IntoIterator<Item = (String, String)>) -> anyhow::Result<Self> {
        let mut out = BTreeMap::new();
        for (name, path) in overrides {
            let Some(r) = route(&name.to_ascii_lowercase()) else {
                let known: Vec<&str> = ROUTES.iter().map(|r| r.name).collect();
                bail!("unknown route {name:?} (known: {})", known.join(", "));
            };
            let p = path.trim().trim_end_matches('/').to_owned();
            let valid = p.starts_with('/')
                && p.len() <= 200
                && !p.contains("//")
                && !p.split('/').any(|s| s == "." || s == "..")
                && p.chars().all(|c| c.is_ascii_alphanumeric() || "/-._~".contains(c));
            if !valid {
                bail!("route {}: {path:?} is not a path like /token (letters, digits, - . _ ~ and /, not the root)", r.name);
            }
            if RESERVED.iter().any(|x| under(&p, x, Kind::Prefix).is_some() || under(x, &p, Kind::Prefix).is_some()) {
                bail!("route {}: {p} overlaps /.well-known, which OpenID Connect reserves", r.name);
            }
            if p != r.internal {
                out.insert(r.name, p);
            }
        }
        let routes = Self { overrides: out };
        routes.check_overlaps()?;
        Ok(routes)
    }

    /// Reads `OAUTHZ_ROUTES` (JSON object) and `OAUTHZ_ROUTE_<NAME>`
    /// (which win) through `var`.
    pub fn from_env(var: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let mut map: BTreeMap<String, String> = match var("OAUTHZ_ROUTES") {
            Some(j) => serde_json::from_str(&j).map_err(|e| anyhow::anyhow!("OAUTHZ_ROUTES must be a JSON object of route name to path: {e}"))?,
            None => BTreeMap::new(),
        };
        for r in ROUTES {
            if let Some(p) = var(&format!("OAUTHZ_ROUTE_{}", r.name.to_ascii_uppercase())) {
                map.insert(r.name.to_owned(), p);
            }
        }
        Self::new(map)
    }

    /// No public path may fall inside another route's public or internal
    /// path (or contain it), so every request maps to one route.
    fn check_overlaps(&self) -> anyhow::Result<()> {
        for (name, p) in &self.overrides {
            let r = route(name).expect("validated");
            for other in ROUTES.iter().filter(|o| o.name != r.name) {
                for theirs in [other.internal, self.get(other.name)] {
                    let clash = under(p, theirs, other.kind).is_some() || under(theirs, p, r.kind).is_some();
                    if clash {
                        bail!("route {name}: {p} overlaps {theirs} ({})", other.name);
                    }
                }
            }
        }
        Ok(())
    }

    /// The public path of route `name` (no trailing slash).
    pub fn get(&self, name: &str) -> &str {
        match self.overrides.get(name) {
            Some(p) => p,
            None => route(name).map(|r| r.internal).unwrap_or_else(|| panic!("unknown route {name}")),
        }
    }

    /// `base` + the public path of route `name`.
    pub fn url(&self, base: &str, name: &str) -> String {
        format!("{}{}", base.trim_end_matches('/'), self.get(name))
    }

    /// The public form of an internal path (with query), e.g.
    /// `/login/callback?x` → `/signin/callback?x`. Paths outside every
    /// route are returned as they are.
    pub fn public(&self, internal: &str) -> String {
        if self.overrides.is_empty() {
            return internal.to_owned();
        }
        let (path, query) = internal.split_once('?').map_or((internal, None), |(p, q)| (p, Some(q)));
        for r in ROUTES {
            if let Some(n) = under(path, r.internal, r.kind) {
                let q = query.map(|q| format!("?{q}")).unwrap_or_default();
                return format!("{}{}{q}", self.get(r.name), &path[n..]);
            }
        }
        internal.to_owned()
    }

    /// `base` + the public form of `internal`.
    pub fn public_url(&self, base: &str, internal: &str) -> String {
        format!("{}{}", base.trim_end_matches('/'), self.public(internal))
    }

    /// The internal path for an incoming public path; `None` when the path
    /// is not a remapped public path.
    pub fn rewrite(&self, path: &str) -> Option<String> {
        for (name, p) in &self.overrides {
            let r = route(name).expect("validated");
            if let Some(n) = under(path, p, r.kind) {
                return Some(format!("{}{}", r.internal, &path[n..]));
            }
        }
        None
    }

    /// Whether `path` (public or internal) is under route `name`.
    pub fn is_under(&self, path: &str, name: &str) -> bool {
        let r = route(name).expect("known route");
        under(path, r.internal, r.kind).is_some() || under(path, self.get(name), r.kind).is_some()
    }

    /// The public paths the hosted UI needs, as JSON.
    pub fn for_ui(&self) -> serde_json::Value {
        serde_json::json!({
            "ui": self.get("ui"), "api": self.get("api"), "login": self.get("login"), "device": self.get("device"), "ciba": self.get("ciba"), "setup": self.get("setup"),
        })
    }
}

/// Rewrites requests to remapped public paths to their internal paths,
/// keeping the original URI for handlers that need it.
pub async fn rewrite(
    axum::extract::State(s): axum::extract::State<crate::state::AppState>,
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if let Some(internal) = s.config.routes.rewrite(req.uri().path()) {
        let original = req.uri().clone();
        let pq = match original.query() {
            Some(q) => format!("{internal}?{q}"),
            None => internal,
        };
        // The query came from a valid URI and the path is a route, so this
        // only fails on a bug: pass the request on unchanged then.
        let Some(uri) = with_path(&original, &pq) else { return next.run(req).await };
        req.extensions_mut().insert(axum::extract::OriginalUri(original));
        *req.uri_mut() = uri;
    }
    next.run(req).await
}

/// `uri` with its path and query replaced; None if the result is no URI.
fn with_path(uri: &axum::http::Uri, path_and_query: &str) -> Option<axum::http::Uri> {
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(path_and_query.parse().ok()?);
    axum::http::Uri::from_parts(parts).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn routes(pairs: &[(&str, &str)]) -> anyhow::Result<Routes> {
        Routes::new(pairs.iter().map(|(a, b)| ((*a).to_owned(), (*b).to_owned())))
    }

    #[test]
    fn with_path_keeps_scheme_and_authority() {
        let u: axum::http::Uri = "https://auth.example.com/public/x?a=1".parse().unwrap();
        assert_eq!(with_path(&u, "/internal/x?a=1").unwrap().to_string(), "https://auth.example.com/internal/x?a=1");
        assert_eq!(with_path(&"/p".parse().unwrap(), "/q").unwrap().to_string(), "/q");
        assert!(with_path(&u, "/not a path").is_none());
    }

    #[test]
    #[should_panic(expected = "unknown route nope")]
    fn an_unknown_route_name_is_a_bug() {
        let _ = Routes::default().get("nope");
    }

    #[test]
    fn defaults_are_the_internal_paths() {
        let r = Routes::default();
        assert_eq!(r.get("token"), "/oauth/token");
        assert_eq!(r.public("/login/callback?x=1"), "/login/callback?x=1");
        assert_eq!(r.rewrite("/oauth/token"), None);
        assert_eq!(r.url("https://a.example/", "jwks"), "https://a.example/oauth/jwks");
    }

    #[test]
    fn remaps_both_ways() {
        let r = routes(&[("token", "/token"), ("login", "/signin/"), ("api", "/v1"), ("ui", "/console")]).unwrap();
        assert_eq!(r.get("login"), "/signin");
        assert_eq!(r.rewrite("/token"), Some("/oauth/token".into()));
        assert_eq!(r.rewrite("/tokens"), None, "exact routes match exactly");
        assert_eq!(r.rewrite("/signin/flows/x/password"), Some("/login/flows/x/password".into()));
        assert_eq!(r.rewrite("/signin"), Some("/login".into()));
        assert_eq!(r.rewrite("/signinx"), None, "prefixes end at a slash");
        assert_eq!(r.rewrite("/v1/users"), Some("/api/v1/users".into()));
        assert_eq!(r.rewrite("/oauth/token"), None, "internal paths are served as they are");
        assert_eq!(r.public("/login/callback?code=1"), "/signin/callback?code=1");
        assert_eq!(r.public("/ui/login?flow=f"), "/console/login?flow=f");
        assert_eq!(r.public("/oauth/token"), "/token");
        assert_eq!(r.public("/oauth/jwks"), "/oauth/jwks");
        assert_eq!(r.public("/other"), "/other");
        assert!(r.is_under("/signin/flows/x", "login") && r.is_under("/login/flows/x", "login"));
    }

    #[test]
    fn refuses_bad_and_overlapping_paths() {
        for (pairs, want) in [
            (vec![("tokn", "/t")], "unknown route"),
            (vec![("token", "token")], "not a path"),
            (vec![("token", "/")], "not a path"),
            (vec![("token", "/a/../b")], "not a path"),
            (vec![("token", "/a b")], "not a path"),
            (vec![("jwks", "/.well-known/jwks.json")], "/.well-known"),
            (vec![("token", "/login/token")], "overlaps /login"),
            (vec![("api", "/oauth")], "overlaps"),
            (vec![("token", "/t"), ("jwks", "/t")], "overlaps"),
            (vec![("login", "/x"), ("api", "/x/api")], "overlaps"),
        ] {
            let e = routes(&pairs).unwrap_err().to_string();
            assert!(e.contains(want), "{pairs:?}: {e}");
        }
        // The same path as the internal one is no override.
        assert_eq!(routes(&[("token", "/oauth/token")]).unwrap(), Routes::default());
    }

    #[test]
    fn reads_the_environment() {
        let from = |vars: &[(&str, &str)]| {
            let map: BTreeMap<String, String> = vars.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
            Routes::from_env(|k: &str| map.get(k).cloned())
        };
        let r = from(&[("OAUTHZ_ROUTES", r#"{"token": "/t", "jwks": "/keys"}"#), ("OAUTHZ_ROUTE_TOKEN", "/token")]).unwrap();
        assert_eq!((r.get("token"), r.get("jwks")), ("/token", "/keys"));
        assert_eq!(from(&[("OAUTHZ_ROUTE_JWKS", "/keys")]).unwrap().get("jwks"), "/keys", "OAUTHZ_ROUTE_<NAME> alone");
        assert!(from(&[("OAUTHZ_ROUTES", "[]")]).is_err());
    }
}
