//! Process configuration, read from environment variables.

use std::net::SocketAddr;

use anyhow::{Context, bail};
use url::Url;

#[derive(Debug, Clone)]
pub struct Config {
    /// `OAUTHZ_REGION` (required): region code embedded in every new zid.
    pub region: String,
    /// `DATABASE_URL` (required).
    pub database_url: String,
    /// `REDIS_URL` (optional): enables the shared cache / rate limiter.
    pub redis_url: Option<String>,
    /// `OAUTHZ_LISTEN` (default `0.0.0.0:8080`).
    pub listen: SocketAddr,
    /// `OAUTHZ_PUBLIC_URL` (default `http://localhost:8080`): canonical URL of
    /// the default tenant. Its host is the *base domain*: tenants are served
    /// at `{tenant}.{base}` and orgs at `{org}.{tenant}.{base}`.
    pub public_url: Url,
    /// `OAUTHZ_DEFAULT_TENANT_SLUG` (default `default`): slug used when
    /// bootstrapping the default tenant on first start.
    pub default_tenant_slug: String,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let public_url: Url = var("OAUTHZ_PUBLIC_URL")
            .unwrap_or_else(|| "http://localhost:8080".into())
            .parse()
            .context("OAUTHZ_PUBLIC_URL")?;
        Self::validate_public_url(&public_url)?;
        Ok(Self {
            region: var("OAUTHZ_REGION").context("OAUTHZ_REGION is required (e.g. eu1)")?,
            database_url: var("DATABASE_URL").context("DATABASE_URL is required")?,
            redis_url: var("REDIS_URL"),
            listen: var("OAUTHZ_LISTEN")
                .unwrap_or_else(|| "0.0.0.0:8080".into())
                .parse()
                .context("OAUTHZ_LISTEN")?,
            public_url,
            default_tenant_slug: var("OAUTHZ_DEFAULT_TENANT_SLUG")
                .unwrap_or_else(|| "default".into()),
        })
    }

    pub fn validate_public_url(u: &Url) -> anyhow::Result<()> {
        if !matches!(u.scheme(), "http" | "https") {
            bail!("OAUTHZ_PUBLIC_URL must be http(s)");
        }
        if u.host_str().is_none() || u.path() != "/" || u.query().is_some() {
            bail!(
                "OAUTHZ_PUBLIC_URL must be an origin without path or query, e.g. https://auth.example.com"
            );
        }
        Ok(())
    }

    /// The base domain, lowercased (e.g. `auth.example.com`).
    pub fn base_domain(&self) -> String {
        self.public_url
            .host_str()
            .unwrap_or_default()
            .to_ascii_lowercase()
    }
}
