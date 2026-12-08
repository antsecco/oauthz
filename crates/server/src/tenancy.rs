//! Resolves every request's `Host` to a tenant (and optionally an org).
//!
//! Order:
//! 1. verified custom domain → its tenant (and org, if bound to one);
//! 2. `{tenant}.{base}` / `{org}.{tenant}.{base}` → by slug (root orgs only);
//! 3. anything else → the default tenant at the canonical public URL.
//!
//! The issuer is derived from the *matched* host only. Unknown hosts get the
//! canonical issuer, never one built from the attacker-controlled header.

use axum::extract::FromRequestParts;
use axum::http::header::HOST;
use axum::http::request::Parts;
use oauthz_domain::normalize_hostname;
use oauthz_zid::{OrgId, TenantId};
use sqlx::PgPool;

use crate::error::ApiError;
use crate::state::AppState;

/// How a host relates to the base domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostPattern {
    /// Exactly the base domain.
    Base,
    Tenant {
        tenant: String,
    },
    Org {
        tenant: String,
        org: String,
    },
    /// Not under the base domain (possibly a custom domain).
    Other,
}

/// Classifies `host` (already normalized, no port) relative to `base`.
/// Proven in `oauthz_logic::host`.
pub fn classify_host(host: &str, base: &str) -> HostPattern {
    use oauthz_logic::host::{HostClass, classify};
    match classify(host, base) {
        HostClass::Base => HostPattern::Base,
        HostClass::Tenant { tenant } => HostPattern::Tenant { tenant: tenant.to_owned() },
        HostClass::Org { org, tenant } => HostPattern::Org { tenant: tenant.to_owned(), org: org.to_owned() },
        HostClass::Other => HostPattern::Other,
    }
}

/// The tenant context of a request.
#[derive(Debug, Clone)]
pub struct Tenancy {
    pub tenant_id: TenantId,
    pub tenant_slug: String,
    pub org_id: Option<OrgId>,
    /// The OIDC issuer for this request, e.g. `https://login.acme.com`.
    pub issuer: String,
}

#[derive(sqlx::FromRow)]
struct TenantRow {
    id: String,
    slug: String,
}

#[derive(sqlx::FromRow)]
struct DomainRow {
    tenant_id: String,
    tenant_slug: String,
    org_id: Option<String>,
}

fn parse_id<T: std::str::FromStr>(s: &str) -> Result<T, ApiError>
where
    T::Err: std::fmt::Display,
{
    s.parse().map_err(|e: T::Err| ApiError::internal(format!("corrupt id {s:?} in database: {e}")))
}

impl Tenancy {
    pub async fn resolve(state: &AppState, raw_host: Option<&str>) -> Result<Self, ApiError> {
        let key = raw_host.unwrap_or_default().to_ascii_lowercase();
        if let Some(t) = state.caches.tenancy.get(&key) {
            return Ok(t);
        }
        let t = Self::resolve_uncached(state, raw_host).await?;
        state.caches.tenancy.insert(key, t.clone());
        Ok(t)
    }

    async fn resolve_uncached(state: &AppState, raw_host: Option<&str>) -> Result<Self, ApiError> {
        let cfg = &state.config;
        let base = cfg.base_domain();
        let scheme = cfg.public_url.scheme();
        let port = port_suffix(&cfg.public_url);
        let host = raw_host.and_then(normalize_hostname);
        let db = &state.db;

        if let Some(host) = &host {
            // 1. Custom domain.
            let row: Option<DomainRow> = sqlx::query_as(
                "SELECT d.tenant_id, t.slug AS tenant_slug, d.org_id
                   FROM domains d JOIN tenants t ON t.id = d.tenant_id
                  WHERE d.hostname = $1 AND d.status = 'verified'",
            )
            .bind(host)
            .fetch_optional(db)
            .await?;
            if let Some(r) = row {
                return Ok(Self {
                    tenant_id: parse_id(&r.tenant_id)?,
                    tenant_slug: r.tenant_slug,
                    org_id: r.org_id.as_deref().map(parse_id).transpose()?,
                    // Custom domains are expected to be served over https on the default port.
                    issuer: format!("https://{host}"),
                });
            }

            // 2. Subdomains of the base domain.
            match classify_host(host, &base) {
                HostPattern::Tenant { tenant } => {
                    if let Some(t) = tenant_by_slug(db, &tenant).await? {
                        return Ok(Self { tenant_id: parse_id(&t.id)?, tenant_slug: t.slug, org_id: None, issuer: format!("{scheme}://{host}{port}") });
                    }
                }
                HostPattern::Org { tenant, org } => {
                    if let Some(t) = tenant_by_slug(db, &tenant).await? {
                        let org_id: Option<(String,)> = sqlx::query_as("SELECT id FROM orgs WHERE tenant_id = $1 AND parent_id IS NULL AND slug = $2")
                            .bind(&t.id)
                            .bind(&org)
                            .fetch_optional(db)
                            .await?;
                        if let Some((org_id,)) = org_id {
                            return Ok(Self {
                                tenant_id: parse_id(&t.id)?,
                                tenant_slug: t.slug,
                                org_id: Some(parse_id(&org_id)?),
                                issuer: format!("{scheme}://{host}{port}"),
                            });
                        }
                    }
                }
                HostPattern::Base | HostPattern::Other => {}
            }
        }

        // 3. Default tenant at the canonical URL.
        let t: TenantRow = sqlx::query_as("SELECT id, slug FROM tenants WHERE is_default")
            .fetch_optional(db)
            .await?
            .ok_or_else(|| ApiError::internal("no default tenant configured"))?;
        Ok(Self { tenant_id: parse_id(&t.id)?, tenant_slug: t.slug, org_id: None, issuer: cfg.public_url.as_str().trim_end_matches('/').to_owned() })
    }
}

/// The canonical base URL of a tenant: the public URL for the default
/// tenant, `{scheme}://{slug}.{base}{port}` for the others.
pub fn tenant_base_url(cfg: &crate::config::Config, slug: &str, is_default: bool) -> String {
    if is_default {
        return cfg.public_url.as_str().trim_end_matches('/').to_owned();
    }
    let port = port_suffix(&cfg.public_url);
    format!("{}://{slug}.{}{port}", cfg.public_url.scheme(), cfg.base_domain())
}

/// `:port` when the public URL names one, else nothing.
pub(crate) fn port_suffix(url: &url::Url) -> String {
    url.port().map(|p| format!(":{p}")).unwrap_or_default()
}

async fn tenant_by_slug(db: &PgPool, slug: &str) -> Result<Option<TenantRow>, sqlx::Error> {
    sqlx::query_as("SELECT id, slug FROM tenants WHERE slug = $1").bind(slug).fetch_optional(db).await
}

impl FromRequestParts<AppState> for Tenancy {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        if let Some(t) = parts.extensions.get::<Tenancy>() {
            return Ok(t.clone());
        }
        let host = parts.headers.get(HOST).and_then(|h| h.to_str().ok()).or_else(|| parts.uri.host());
        let t = Tenancy::resolve(state, host).await?;
        parts.extensions.insert(t.clone());
        Ok(t)
    }
}

/// Whether this server answers for `host` (the canonical host, a tenant or
/// root-org subdomain that exists, or a verified custom domain). Used by
/// reverse proxies that issue TLS certificates on demand.
pub async fn serves_host(state: &AppState, host: &str) -> Result<bool, ApiError> {
    let Some(host) = normalize_hostname(host) else { return Ok(false) };
    if host == state.config.base_domain() || Some(host.as_str()) == state.config.public_url.host_str() {
        return Ok(true);
    }
    let t = Tenancy::resolve(state, Some(&host)).await?;
    // Unknown hosts fall back to the default tenant at the canonical URL.
    Ok(t.issuer != state.config.public_url.as_str().trim_end_matches('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify() {
        let b = "auth.example.com";
        assert_eq!(classify_host("auth.example.com", b), HostPattern::Base);
        assert_eq!(classify_host("acme.auth.example.com", b), HostPattern::Tenant { tenant: "acme".into() });
        assert_eq!(classify_host("emea.acme.auth.example.com", b), HostPattern::Org { tenant: "acme".into(), org: "emea".into() });
        assert_eq!(classify_host("a.b.c.auth.example.com", b), HostPattern::Other);
        assert_eq!(classify_host("evilauth.example.com", b), HostPattern::Other);
        assert_eq!(classify_host("login.acme.io", b), HostPattern::Other);
    }
}
