//! Process configuration, read from environment variables and, when
//! `OAUTHZ_CONFIG_FILE` names one, a YAML file of the same settings
//! (`oauthz.yaml` at the repository root lists them all with defaults).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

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
    /// `OAUTHZ_MASTER_KEYS` or `OAUTHZ_MASTER_KEY` (required; or `_FILE`):
    /// 32-byte keys, base64, comma-separated, newest first. The first seals
    /// secrets at rest; all open them. Rotate by prepending a key, running
    /// `oauthz rekey`, then removing the old one.
    /// Generate one with `openssl rand -base64 32`.
    pub master_key: String,
    /// First-start platform administrator credentials, preferably mounted
    /// from a Kubernetes Secret. Both must be configured together.
    pub bootstrap_admin_email: Option<String>,
    pub bootstrap_admin_password: Option<String>,
    /// `OAUTHZ_BOOTSTRAP_PAT_FILE`: one-time bootstrap PAT output path.
    pub bootstrap_pat_file: std::path::PathBuf,
    /// `OAUTHZ_TRUST_PROXY_HEADERS` (default false): trust `X-Forwarded-For`
    /// for client IP and `X-Forwarded-Host` for the TLS authority and tenant
    /// routing (only behind a trusted reverse proxy).
    pub trust_proxy_headers: bool,
    /// `OAUTHZ_TRUSTED_PROXY_HOPS` (default 1): how many reverse proxies in
    /// front of oauthz append to `X-Forwarded-For`. The client IP is the
    /// entry this many places from the right; entries further left are
    /// client-supplied and ignored.
    pub trusted_proxy_hops: usize,
    /// `OAUTHZ_CACHE_TTL_SECS` (default 10): how long each instance caches
    /// host → tenant routing; 0 disables in-process caches.
    pub cache_ttl_secs: u64,
    /// `OAUTHZ_ALLOW_LOG_PROVIDER` (default false): permit the `log`
    /// email/SMS provider, which writes one-time codes to the log, on an
    /// https deployment. Always allowed on http (development).
    pub allow_log_provider: bool,
    /// `OAUTHZ_BREACH_RANGE_URL` (default the Have I Been Pwned range API):
    /// where breached-password range queries go (`{url}{prefix}`).
    pub breach_range_url: String,
    /// `OAUTHZ_RUN_WORKERS` (default true): run background workers (webhook
    /// deliveries, purge, audit retention) in this process.
    pub run_workers: bool,
    /// `OAUTHZ_EMAIL_PROVIDER` (optional JSON, e.g.
    /// `{"provider":"smtp","host":"smtp.example.com","port":587,"security":"start_tls","username":"…","password":"…","from":"Auth <no-reply@example.com>"}`):
    /// deployment-wide default for tenants without their own.
    pub email_provider: Option<oauthz_authn::sender::EmailProvider>,
    /// `OAUTHZ_SMS_PROVIDER` (optional JSON, e.g. `{"provider":"twilio",…}`).
    pub sms_provider: Option<oauthz_authn::sender::SmsProvider>,
    /// `OAUTHZ_CAPTCHA_VERIFY_URL` (optional): override the CAPTCHA
    /// verification endpoint (self-hosted / enterprise endpoints, tests).
    pub captcha_endpoint: Option<String>,
    /// `OAUTHZ_UI_DIR` (default `./ui/dist` if it exists): built hosted UI,
    /// served at `/ui/`.
    pub ui_dir: Option<std::path::PathBuf>,
    /// `OAUTHZ_LOG_FORMAT` (`text` or `json`, default `text`).
    pub log_json: bool,
    /// `OAUTHZ_DB_MAX_CONNECTIONS` (default 20).
    pub db_max_connections: u32,
    /// `OAUTHZ_REQUEST_TIMEOUT_SECS` (default 30).
    pub request_timeout_secs: u64,
    /// `OAUTHZ_MAX_BODY_BYTES` (default 1 MiB).
    pub max_body_bytes: usize,
    /// `OAUTHZ_DPOP_NONCE` (default false): require server-provided nonces in
    /// DPoP proofs (RFC 9449 §8, §9).
    pub dpop_nonce: bool,
    /// `OAUTHZ_RATE_LIMIT_PER_MINUTE` (default 300): API and token requests
    /// per client IP per minute; sign-in steps get half (0 disables). Shared
    /// across replicas when `REDIS_URL` is set.
    pub rate_limit_per_minute: u32,
    /// `OAUTHZ_ALLOW_PRIVATE_OUTBOUND` (default false): allow webhooks, IdPs
    /// and delivery providers on private / loopback addresses.
    pub allow_private_outbound: bool,
    /// `OAUTHZ_METRICS` (default true): expose Prometheus metrics at `/metrics`.
    pub metrics: bool,
    /// `OAUTHZ_METRICS_TOKEN` (optional): require `Authorization: Bearer <token>` on `/metrics`.
    pub metrics_token: Option<String>,
    /// Built-in HTTPS (`OAUTHZ_TLS_LISTEN`), with ACME or fixed certificates,
    /// and client certificates required (`OAUTHZ_MTLS=required`, the
    /// default), asked for (`optional`) or not (`disabled`).
    pub tls: Option<crate::tls::TlsSettings>,
    /// RFC 8705: client certificates forwarded by a trusted proxy, and the
    /// CAs `tls_client_auth` certificates must chain to.
    pub client_certs: ClientCertSettings,
    /// Extra trusted CAs and the client certificate for outbound TLS
    /// (`OAUTHZ_CLIENT_TLS_*`).
    pub client_tls: ClientTlsFiles,
    /// With built-in HTTPS: the plain listener redirects to it (except
    /// health and metrics). `OAUTHZ_HTTP_REDIRECT`, default on.
    pub http_redirect: bool,
    /// Public paths of the well-known routes (`OAUTHZ_ROUTE_<NAME>`,
    /// `OAUTHZ_ROUTES`); see `paths`.
    pub routes: crate::paths::Routes,
    /// `OAUTHZ_AUDIT_SINKS` (JSON array, or `_FILE`): where audit events are
    /// streamed as JSON Lines besides being stored; see `audit_stream`.
    pub audit_sinks: Vec<crate::audit_stream::Sink>,
    /// `OAUTHZ_PQC_ENABLED` (default true) and `OAUTHZ_PQC_MODE` (`strict`,
    /// the default, or `loose`): what every TLS connection, the database's
    /// included, may negotiate; always TLS 1.3. See `oauthz_tls`.
    pub tls_policy: oauthz_tls::Policy,
}

/// Files for outbound TLS: extra trusted CAs (added to the public roots)
/// and a client certificate presented to servers that ask for one.
#[derive(Debug, Clone, Default)]
pub struct ClientTlsFiles {
    pub ca_file: Option<PathBuf>,
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
}

impl ClientTlsFiles {
    fn from_env(var: &impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let files = Self {
            ca_file: var("OAUTHZ_CLIENT_TLS_CA_FILE").map(Into::into),
            cert_file: var("OAUTHZ_CLIENT_TLS_CERT_FILE").map(Into::into),
            key_file: var("OAUTHZ_CLIENT_TLS_KEY_FILE").map(Into::into),
        };
        if files.cert_file.is_some() != files.key_file.is_some() {
            bail!("set both OAUTHZ_CLIENT_TLS_CERT_FILE and OAUTHZ_CLIENT_TLS_KEY_FILE, or neither");
        }
        Ok(files)
    }
}

/// Where OAuth clients' certificates (RFC 8705) come from besides the
/// HTTPS listener, and whom `tls_client_auth` trusts.
#[derive(Debug, Clone, Default)]
pub struct ClientCertSettings {
    /// `OAUTHZ_CLIENT_CERT_CA_FILE` (default `OAUTHZ_TLS_CA_FILE`): the CAs
    /// (PEM) that `tls_client_auth` certificates must chain to. Without one,
    /// only `self_signed_tls_client_auth` is offered.
    pub ca_file: Option<PathBuf>,
    /// `OAUTHZ_CLIENT_CERT_HEADER`: the header in which a TLS-terminating
    /// proxy forwards the client's certificate (RFC 9440 `Client-Cert`,
    /// URL-encoded PEM, PEM or base64 DER).
    pub header: Option<axum::http::HeaderName>,
    /// `OAUTHZ_CLIENT_CERT_PROXIES`: the addresses (IPs or CIDR ranges) of
    /// the proxies whose header is believed; it is ignored on any other
    /// connection.
    pub proxies: Vec<ipnet::IpNet>,
}

impl Config {
    /// Whether OAuth clients' certificates can reach the server at all: from
    /// the built-in listener (unless it is configured without them) or from
    /// a trusted proxy. Discovery advertises RFC 8705 only then.
    pub fn client_certs_available(&self) -> bool {
        self.client_certs.header.is_some() || self.tls.as_ref().is_some_and(|t| t.client_certs != crate::tls::ClientCerts::None)
    }
}

impl ClientCertSettings {
    fn from_env(var: &impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let header = var("OAUTHZ_CLIENT_CERT_HEADER")
            .map(|h| axum::http::HeaderName::from_bytes(h.trim().to_ascii_lowercase().as_bytes()))
            .transpose()
            .context("OAUTHZ_CLIENT_CERT_HEADER must be a header name")?;
        let proxies = var("OAUTHZ_CLIENT_CERT_PROXIES")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|p| p.parse::<ipnet::IpNet>().or_else(|_| p.parse::<std::net::IpAddr>().map(ipnet::IpNet::from)))
            .collect::<Result<Vec<_>, _>>()
            .context("OAUTHZ_CLIENT_CERT_PROXIES must be IP addresses or CIDR ranges, separated by commas")?;
        match (&header, proxies.is_empty()) {
            (Some(_), true) => bail!("OAUTHZ_CLIENT_CERT_HEADER needs OAUTHZ_CLIENT_CERT_PROXIES: the addresses of the proxies allowed to set it"),
            (None, false) => bail!("OAUTHZ_CLIENT_CERT_PROXIES is set without OAUTHZ_CLIENT_CERT_HEADER"),
            _ => {}
        }
        Ok(Self { ca_file: var("OAUTHZ_CLIENT_CERT_CA_FILE").or_else(|| var("OAUTHZ_TLS_CA_FILE")).map(Into::into), header, proxies })
    }
}

/// Built-in TLS from the environment. Mutual TLS is the default: the server
/// refuses to start without a TLS listener, a certificate and the CA that
/// client certificates must chain to, unless `OAUTHZ_MTLS=disabled`.
fn tls_settings(var: &impl Fn(&str) -> Option<String>, public_url: &Url, http_redirect: bool) -> anyhow::Result<Option<crate::tls::TlsSettings>> {
    const HOW: &str = "set OAUTHZ_TLS_LISTEN, OAUTHZ_TLS_CERT_FILE, OAUTHZ_TLS_KEY_FILE and OAUTHZ_TLS_CA_FILE, or set OAUTHZ_MTLS=disabled";
    let (mtls, optional) = match var("OAUTHZ_MTLS").as_deref() {
        None | Some("required") => (true, false),
        Some("optional") => (false, true),
        Some("disabled") => (false, false),
        Some(v) => bail!("OAUTHZ_MTLS must be required, optional or disabled, not {v:?}"),
    };
    let client_ca: Option<PathBuf> = var("OAUTHZ_TLS_CA_FILE").map(Into::into);
    let Some(listen) = var("OAUTHZ_TLS_LISTEN") else {
        if mtls {
            bail!("mutual TLS is required: {HOW}");
        }
        if optional {
            bail!("OAUTHZ_MTLS=optional asks for client certificates on the built-in HTTPS listener: set OAUTHZ_TLS_LISTEN");
        }
        return Ok(None);
    };
    if public_url.scheme() != "https" {
        bail!("OAUTHZ_TLS_LISTEN needs an https OAUTHZ_PUBLIC_URL");
    }
    let source = match (var("OAUTHZ_TLS_CERT_FILE"), var("OAUTHZ_TLS_KEY_FILE")) {
        (Some(cert), Some(key)) => crate::tls::CertSource::Files { cert: cert.into(), key: key.into() },
        (None, None) => crate::tls::CertSource::Acme {
            directory: var("OAUTHZ_ACME_DIRECTORY").unwrap_or_else(|| crate::tls::LETS_ENCRYPT.into()),
            contact: var("OAUTHZ_ACME_EMAIL"),
            ca_file: var("OAUTHZ_ACME_CA_FILE").map(Into::into),
        },
        _ => bail!("set both OAUTHZ_TLS_CERT_FILE and OAUTHZ_TLS_KEY_FILE, or neither (ACME)"),
    };
    if mtls {
        if client_ca.is_none() {
            bail!("mutual TLS is required: {HOW}");
        }
        // Without the redirect the plain listener would serve the whole
        // application with no client certificate.
        if !http_redirect {
            bail!("OAUTHZ_HTTP_REDIRECT=false would serve the application over plain HTTP; it needs OAUTHZ_MTLS=disabled");
        }
    }
    let client_certs = match (client_ca.filter(|_| mtls), optional) {
        (Some(ca), _) => crate::tls::ClientCerts::Required(ca),
        (None, true) => crate::tls::ClientCerts::Optional,
        (None, false) => crate::tls::ClientCerts::None,
    };
    Ok(Some(crate::tls::TlsSettings { listen: listen.parse().context("OAUTHZ_TLS_LISTEN")?, source, client_certs }))
}

pub const DEFAULT_BREACH_RANGE_URL: &str = "https://api.pwnedpasswords.com/range/";

impl Config {
    /// Whether the `log` email/SMS provider may deliver codes.
    pub fn log_provider_allowed(&self) -> bool {
        self.allow_log_provider || self.public_url.scheme() != "https"
    }

    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_env_and_file(|k: &str| std::env::var(k).ok())
    }

    /// The configuration from the environment `env` over the settings of
    /// the file `OAUTHZ_CONFIG_FILE` names, if any: a variable that is set
    /// (and not empty) wins over the file. A secret set in the environment,
    /// as `<NAME>` or `<NAME>_FILE`, hides both forms in the file, so a
    /// file's `<NAME>_FILE` can't replace the environment's `<NAME>`.
    pub fn from_env_and_file(env: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let env = |k: &str| env(k).filter(|v| !v.is_empty());
        let file = env("OAUTHZ_CONFIG_FILE").map(|path| read_settings_file(&path)).transpose()?.unwrap_or_default();
        let in_env = |n: &str| env(n).or_else(|| env(&format!("{n}_FILE"))).is_some();
        let hidden = |k: &str| [k.strip_suffix("_FILE").unwrap_or(k)].iter().any(|n| FILE_SETTINGS.contains(n) && in_env(n));
        Self::from_vars(|k| env(k).or_else(|| file.get(k).filter(|_| !hidden(k)).cloned()))
    }

    /// The configuration from `var` (the environment, in production). Empty
    /// values count as unset.
    pub fn from_vars(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let var = |k: &str| get(k).filter(|v| !v.is_empty());
        // Secrets may also come from a file (`<NAME>_FILE`), e.g. a mounted
        // container secret, so they stay out of the process environment.
        let secret = |k: &str| -> anyhow::Result<Option<String>> {
            match var(&format!("{k}_FILE")) {
                Some(path) => {
                    let v = std::fs::read_to_string(&path).with_context(|| format!("{k}_FILE: cannot read {path}"))?;
                    Ok(Some(v.trim().to_owned()).filter(|v| !v.is_empty()))
                }
                None => Ok(var(k)),
            }
        };
        let public_url: Url = var("OAUTHZ_PUBLIC_URL").unwrap_or_else(|| "http://localhost:8080".into()).parse().context("OAUTHZ_PUBLIC_URL")?;
        Self::validate_public_url(&public_url)?;
        let http_redirect = var("OAUTHZ_HTTP_REDIRECT").is_none_or(|v| v == "true" || v == "1");
        let tls = tls_settings(&var, &public_url, http_redirect)?;
        let client_tls = ClientTlsFiles::from_env(&var)?;
        let client_certs = ClientCertSettings::from_env(&var)?;
        Ok(Self {
            region: var("OAUTHZ_REGION").context("OAUTHZ_REGION is required (e.g. eu1)")?,
            database_url: secret("DATABASE_URL")?.context("DATABASE_URL is required")?,
            redis_url: secret("REDIS_URL")?,
            listen: var("OAUTHZ_LISTEN").unwrap_or_else(|| "0.0.0.0:8080".into()).parse().context("OAUTHZ_LISTEN")?,
            public_url,
            default_tenant_slug: var("OAUTHZ_DEFAULT_TENANT_SLUG").unwrap_or_else(|| "default".into()),
            master_key: secret("OAUTHZ_MASTER_KEYS")?
                .or(secret("OAUTHZ_MASTER_KEY")?)
                .context("OAUTHZ_MASTER_KEY (or OAUTHZ_MASTER_KEYS) is required (generate with: openssl rand -base64 32)")?,
            bootstrap_admin_email: secret("OAUTHZ_BOOTSTRAP_ADMIN_EMAIL")?,
            bootstrap_admin_password: secret("OAUTHZ_BOOTSTRAP_ADMIN_PASSWORD")?,
            bootstrap_pat_file: var("OAUTHZ_BOOTSTRAP_PAT_FILE").unwrap_or_else(|| "./bootstrap-admin.pat".into()).into(),
            trust_proxy_headers: var("OAUTHZ_TRUST_PROXY_HEADERS").is_some_and(|v| v == "true" || v == "1"),
            trusted_proxy_hops: num(var("OAUTHZ_TRUSTED_PROXY_HOPS"), 1, "OAUTHZ_TRUSTED_PROXY_HOPS")?,
            cache_ttl_secs: num(var("OAUTHZ_CACHE_TTL_SECS"), 10, "OAUTHZ_CACHE_TTL_SECS")?,
            allow_log_provider: var("OAUTHZ_ALLOW_LOG_PROVIDER").is_some_and(|v| v == "true" || v == "1"),
            breach_range_url: var("OAUTHZ_BREACH_RANGE_URL").unwrap_or_else(|| DEFAULT_BREACH_RANGE_URL.into()),
            run_workers: var("OAUTHZ_RUN_WORKERS").is_none_or(|v| v == "true" || v == "1"),
            email_provider: secret("OAUTHZ_EMAIL_PROVIDER")?
                .map(|v| serde_json::from_str(&v))
                .transpose()
                .context("OAUTHZ_EMAIL_PROVIDER must be a provider JSON object")?,
            sms_provider: secret("OAUTHZ_SMS_PROVIDER")?
                .map(|v| serde_json::from_str(&v))
                .transpose()
                .context("OAUTHZ_SMS_PROVIDER must be a provider JSON object")?,
            captcha_endpoint: var("OAUTHZ_CAPTCHA_VERIFY_URL"),
            ui_dir: var("OAUTHZ_UI_DIR").map(Into::into).or_else(|| {
                let d = std::path::PathBuf::from("./ui/dist");
                d.join("index.html").exists().then_some(d)
            }),
            log_json: var("OAUTHZ_LOG_FORMAT").is_some_and(|v| v == "json"),
            db_max_connections: num(var("OAUTHZ_DB_MAX_CONNECTIONS"), 20, "OAUTHZ_DB_MAX_CONNECTIONS")?,
            request_timeout_secs: num(var("OAUTHZ_REQUEST_TIMEOUT_SECS"), 30, "OAUTHZ_REQUEST_TIMEOUT_SECS")?,
            max_body_bytes: num(var("OAUTHZ_MAX_BODY_BYTES"), 1 << 20, "OAUTHZ_MAX_BODY_BYTES")?,
            dpop_nonce: var("OAUTHZ_DPOP_NONCE").is_some_and(|v| v == "true" || v == "1"),
            rate_limit_per_minute: num(var("OAUTHZ_RATE_LIMIT_PER_MINUTE"), 300, "OAUTHZ_RATE_LIMIT_PER_MINUTE")?,
            allow_private_outbound: var("OAUTHZ_ALLOW_PRIVATE_OUTBOUND").is_some_and(|v| v == "true" || v == "1"),
            metrics: var("OAUTHZ_METRICS").is_none_or(|v| v == "true" || v == "1"),
            metrics_token: secret("OAUTHZ_METRICS_TOKEN")?,
            tls,
            http_redirect,
            client_tls,
            client_certs,
            routes: crate::paths::Routes::from_env(var)?,
            audit_sinks: match secret("OAUTHZ_AUDIT_SINKS")? {
                Some(j) => crate::audit_stream::parse(&j)?,
                None => Vec::new(),
            },
            tls_policy: oauthz_tls::Policy::from_vars(var)?,
        })
    }

    /// A configuration for tests and embedding: everything defaulted except
    /// the required values.
    pub fn for_tests(database_url: &str, master_key: &str, public_url: &str) -> Self {
        Self {
            region: "test".into(),
            database_url: database_url.into(),
            redis_url: None,
            listen: "127.0.0.1:0".parse().expect("valid"),
            public_url: public_url.parse().expect("valid public url"),
            default_tenant_slug: "default".into(),
            master_key: master_key.into(),
            bootstrap_admin_email: Some("admin@example.com".into()),
            bootstrap_admin_password: Some("test-password".into()),
            bootstrap_pat_file: std::env::temp_dir().join(format!("oauthz-test-{}.pat", uuid::Uuid::new_v4())),
            trust_proxy_headers: false,
            trusted_proxy_hops: 1,
            cache_ttl_secs: 0,
            allow_log_provider: true,
            breach_range_url: DEFAULT_BREACH_RANGE_URL.into(),
            run_workers: false,
            email_provider: None,
            sms_provider: None,
            captcha_endpoint: None,
            ui_dir: None,
            log_json: false,
            db_max_connections: 5,
            request_timeout_secs: 30,
            max_body_bytes: 1 << 20,
            dpop_nonce: false,
            rate_limit_per_minute: 0,
            allow_private_outbound: true,
            metrics: true,
            metrics_token: None,
            tls: None,
            http_redirect: true,
            client_tls: ClientTlsFiles::default(),
            client_certs: ClientCertSettings::default(),
            routes: crate::paths::Routes::default(),
            audit_sinks: Vec::new(),
            tls_policy: oauthz_tls::Policy::default(),
        }
    }

    pub fn validate_public_url(u: &Url) -> anyhow::Result<()> {
        if !matches!(u.scheme(), "http" | "https") {
            bail!("OAUTHZ_PUBLIC_URL must be http(s)");
        }
        if u.host_str().is_none() || u.path() != "/" || u.query().is_some() {
            bail!("OAUTHZ_PUBLIC_URL must be an origin without path or query, e.g. https://auth.example.com");
        }
        Ok(())
    }

    /// The base domain, lowercased (e.g. `auth.example.com`).
    pub fn base_domain(&self) -> String {
        self.public_url.host_str().unwrap_or_default().to_ascii_lowercase()
    }
}

/// Every setting `Config::from_vars` reads, besides `OAUTHZ_ROUTE_<NAME>`
/// and the `<NAME>_FILE` forms of [`FILE_SETTINGS`]. `oauthz.yaml` lists
/// each one (tests keep the three in step).
pub const SETTINGS: &[&str] = &[
    "OAUTHZ_REGION",
    "DATABASE_URL",
    "OAUTHZ_MASTER_KEY",
    "OAUTHZ_MASTER_KEYS",
    "OAUTHZ_LISTEN",
    "OAUTHZ_PUBLIC_URL",
    "OAUTHZ_DEFAULT_TENANT_SLUG",
    "OAUTHZ_BOOTSTRAP_ADMIN_EMAIL",
    "OAUTHZ_BOOTSTRAP_ADMIN_PASSWORD",
    "OAUTHZ_BOOTSTRAP_PAT_FILE",
    "OAUTHZ_UI_DIR",
    "OAUTHZ_REQUEST_TIMEOUT_SECS",
    "OAUTHZ_MAX_BODY_BYTES",
    "OAUTHZ_RUN_WORKERS",
    "OAUTHZ_MTLS",
    "OAUTHZ_TLS_LISTEN",
    "OAUTHZ_TLS_CERT_FILE",
    "OAUTHZ_TLS_KEY_FILE",
    "OAUTHZ_TLS_CA_FILE",
    "OAUTHZ_ACME_DIRECTORY",
    "OAUTHZ_ACME_EMAIL",
    "OAUTHZ_ACME_CA_FILE",
    "OAUTHZ_HTTP_REDIRECT",
    "OAUTHZ_PQC_ENABLED",
    "OAUTHZ_PQC_MODE",
    "OAUTHZ_CLIENT_TLS_CA_FILE",
    "OAUTHZ_CLIENT_TLS_CERT_FILE",
    "OAUTHZ_CLIENT_TLS_KEY_FILE",
    "OAUTHZ_CLIENT_CERT_CA_FILE",
    "OAUTHZ_CLIENT_CERT_HEADER",
    "OAUTHZ_CLIENT_CERT_PROXIES",
    "OAUTHZ_TRUST_PROXY_HEADERS",
    "OAUTHZ_TRUSTED_PROXY_HOPS",
    "OAUTHZ_ALLOW_PRIVATE_OUTBOUND",
    "OAUTHZ_DB_MAX_CONNECTIONS",
    "REDIS_URL",
    "OAUTHZ_CACHE_TTL_SECS",
    "OAUTHZ_RATE_LIMIT_PER_MINUTE",
    "OAUTHZ_DPOP_NONCE",
    "OAUTHZ_BREACH_RANGE_URL",
    "OAUTHZ_CAPTCHA_VERIFY_URL",
    "OAUTHZ_EMAIL_PROVIDER",
    "OAUTHZ_SMS_PROVIDER",
    "OAUTHZ_ALLOW_LOG_PROVIDER",
    "OAUTHZ_LOG_FORMAT",
    "OAUTHZ_METRICS",
    "OAUTHZ_METRICS_TOKEN",
    "OAUTHZ_AUDIT_SINKS",
    "OAUTHZ_ROUTES",
];

/// Settings that may also be read from a file named by `<NAME>_FILE`.
pub const FILE_SETTINGS: &[&str] = &[
    "DATABASE_URL",
    "REDIS_URL",
    "OAUTHZ_MASTER_KEY",
    "OAUTHZ_MASTER_KEYS",
    "OAUTHZ_EMAIL_PROVIDER",
    "OAUTHZ_SMS_PROVIDER",
    "OAUTHZ_METRICS_TOKEN",
    "OAUTHZ_AUDIT_SINKS",
    "OAUTHZ_BOOTSTRAP_ADMIN_EMAIL",
    "OAUTHZ_BOOTSTRAP_ADMIN_PASSWORD",
];

/// Is `name` a setting a configuration file may hold?
pub fn is_setting(name: &str) -> bool {
    SETTINGS.contains(&name)
        || name.strip_suffix("_FILE").is_some_and(|n| FILE_SETTINGS.contains(&n))
        || name.strip_prefix("OAUTHZ_ROUTE_").is_some_and(|r| crate::paths::ROUTES.iter().any(|route| route.name.to_ascii_uppercase() == r))
}

/// The settings of the YAML file at `path`.
pub fn read_settings_file(path: &str) -> anyhow::Result<BTreeMap<String, String>> {
    let text = std::fs::read_to_string(path).with_context(|| format!("OAUTHZ_CONFIG_FILE: cannot read {path}"))?;
    parse_settings(&text).with_context(|| format!("OAUTHZ_CONFIG_FILE {path}"))
}

/// A YAML map of setting names to values, as the environment would hold
/// them: strings as they are, booleans and numbers as written, maps and
/// lists as JSON. Null values are left out (unset); unknown names are
/// refused, so a misspelt setting does not go unnoticed.
pub fn parse_settings(yaml: &str) -> anyhow::Result<BTreeMap<String, String>> {
    let map: Option<BTreeMap<String, serde_json::Value>> = serde_saphyr::from_str(yaml).map_err(|e| anyhow::anyhow!("not a YAML map of settings: {e}"))?;
    let mut out = BTreeMap::new();
    for (name, value) in map.unwrap_or_default() {
        if !is_setting(&name) {
            bail!("{name} is not a setting (oauthz.yaml lists them all)");
        }
        let value = match value {
            serde_json::Value::Null => continue,
            serde_json::Value::String(s) => s,
            other => other.to_string(),
        };
        out.insert(name, value);
    }
    Ok(out)
}

fn num<T: std::str::FromStr>(v: Option<String>, default: T, name: &str) -> anyhow::Result<T> {
    match v {
        None => Ok(default),
        Some(v) => v.parse().map_err(|_| anyhow::anyhow!("{name} must be a number")),
    }
}

#[cfg(test)]
mod tls_tests {
    use super::*;

    fn settings(vars: &[(&str, &str)], public_url: &str, redirect: bool) -> anyhow::Result<Option<crate::tls::TlsSettings>> {
        let map: std::collections::HashMap<String, String> = vars.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        tls_settings(&|k: &str| map.get(k).cloned(), &public_url.parse().unwrap(), redirect)
    }

    const FULL: &[(&str, &str)] = &[
        ("OAUTHZ_TLS_LISTEN", "0.0.0.0:8443"),
        ("OAUTHZ_TLS_CERT_FILE", "/tls/tls.crt"),
        ("OAUTHZ_TLS_KEY_FILE", "/tls/tls.key"),
        ("OAUTHZ_TLS_CA_FILE", "/tls/ca.crt"),
    ];

    #[test]
    fn mtls_is_required_unless_disabled() {
        let e = settings(&[], "http://localhost:8080", true).unwrap_err().to_string();
        assert!(e.contains("mutual TLS is required") && e.contains("OAUTHZ_MTLS=disabled"), "{e}");
        // A listener and certificate without the client CA is not enough.
        let e = settings(&FULL[..3], "https://auth.example.com", true).unwrap_err().to_string();
        assert!(e.contains("OAUTHZ_TLS_CA_FILE"), "{e}");
        // Nor is turning off the redirect, which would serve plain HTTP.
        let e = settings(FULL, "https://auth.example.com", false).unwrap_err().to_string();
        assert!(e.contains("OAUTHZ_HTTP_REDIRECT"), "{e}");
        assert!(settings(&[("OAUTHZ_MTLS", "off")], "http://localhost:8080", true).is_err());

        let t = settings(FULL, "https://auth.example.com", true).unwrap().unwrap();
        assert_eq!(t.client_certs, crate::tls::ClientCerts::Required("/tls/ca.crt".into()));
        let t = settings(&[FULL, &[("OAUTHZ_MTLS", "required")]].concat(), "https://auth.example.com", true).unwrap().unwrap();
        assert!(matches!(t.client_certs, crate::tls::ClientCerts::Required(_)));
    }

    #[test]
    fn certificates_come_from_files_or_acme() {
        let listen = [("OAUTHZ_TLS_LISTEN", "0.0.0.0:8443"), ("OAUTHZ_MTLS", "disabled")];
        let e = settings(&listen, "http://localhost:8080", true).unwrap_err().to_string();
        assert!(e.contains("needs an https OAUTHZ_PUBLIC_URL"), "{e}");
        let t = settings(&listen, "https://auth.example.com", true).unwrap().unwrap();
        assert!(matches!(t.source, crate::tls::CertSource::Acme { ref directory, .. } if directory == crate::tls::LETS_ENCRYPT));
        let e = settings(&[&listen[..], &[("OAUTHZ_TLS_CERT_FILE", "/tls/tls.crt")]].concat(), "https://auth.example.com", true).unwrap_err().to_string();
        assert!(e.contains("or neither (ACME)"), "{e}");
    }

    #[test]
    fn mtls_can_be_disabled_explicitly() {
        assert!(settings(&[("OAUTHZ_MTLS", "disabled")], "http://localhost:8080", true).unwrap().is_none());
        let t = settings(&[FULL, &[("OAUTHZ_MTLS", "disabled")]].concat(), "https://auth.example.com", false).unwrap().unwrap();
        assert_eq!(t.client_certs, crate::tls::ClientCerts::None, "no client certificates are asked for when disabled");
    }

    #[test]
    fn mtls_can_ask_for_certificates_without_requiring_them() {
        let e = settings(&[("OAUTHZ_MTLS", "optional")], "http://localhost:8080", true).unwrap_err().to_string();
        assert!(e.contains("OAUTHZ_TLS_LISTEN"), "{e}");
        // The CA does not matter: any certificate is accepted in the handshake.
        let t = settings(&[FULL, &[("OAUTHZ_MTLS", "optional")]].concat(), "https://auth.example.com", true).unwrap().unwrap();
        assert_eq!(t.client_certs, crate::tls::ClientCerts::Optional);
        let e = settings(&[("OAUTHZ_MTLS", "off")], "http://localhost:8080", true).unwrap_err().to_string();
        assert!(e.contains("required, optional or disabled"), "{e}");
    }

    #[test]
    fn forwarded_client_certificates_need_trusted_proxies() {
        let load = |vars: &[(&str, &str)]| {
            let map: std::collections::HashMap<String, String> = vars.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
            ClientCertSettings::from_env(&|k: &str| map.get(k).cloned()).map_err(|e| format!("{e:#}"))
        };
        let none = load(&[]).unwrap();
        assert!(none.header.is_none() && none.proxies.is_empty() && none.ca_file.is_none());
        assert!(load(&[("OAUTHZ_CLIENT_CERT_HEADER", "Client-Cert")]).unwrap_err().contains("OAUTHZ_CLIENT_CERT_PROXIES"));
        assert!(load(&[("OAUTHZ_CLIENT_CERT_PROXIES", "10.0.0.1")]).unwrap_err().contains("without OAUTHZ_CLIENT_CERT_HEADER"));
        assert!(load(&[("OAUTHZ_CLIENT_CERT_HEADER", "bad header"), ("OAUTHZ_CLIENT_CERT_PROXIES", "10.0.0.1")]).unwrap_err().contains("header name"));
        assert!(load(&[("OAUTHZ_CLIENT_CERT_HEADER", "x"), ("OAUTHZ_CLIENT_CERT_PROXIES", "10.0.0.1, proxy")]).unwrap_err().contains("CIDR"));
        let c = load(&[
            ("OAUTHZ_CLIENT_CERT_HEADER", " Client-Cert "),
            ("OAUTHZ_CLIENT_CERT_PROXIES", "10.0.0.1, ,192.168.0.0/16,::1"),
            ("OAUTHZ_TLS_CA_FILE", "/tls/ca.crt"),
        ])
        .unwrap();
        assert_eq!(c.header.unwrap().as_str(), "client-cert");
        assert_eq!(c.proxies.iter().map(ToString::to_string).collect::<Vec<_>>(), ["10.0.0.1/32", "192.168.0.0/16", "::1/128"]);
        assert_eq!(c.ca_file.as_deref(), Some(std::path::Path::new("/tls/ca.crt")), "the TLS CA by default");
        let c = load(&[("OAUTHZ_CLIENT_CERT_CA_FILE", "/pki/clients.crt"), ("OAUTHZ_TLS_CA_FILE", "/tls/ca.crt")]).unwrap();
        assert_eq!(c.ca_file.as_deref(), Some(std::path::Path::new("/pki/clients.crt")));
    }

    #[test]
    fn client_tls_needs_cert_and_key_together() {
        let files = |vars: &[&str]| {
            let set: Vec<String> = vars.iter().map(|v| (*v).to_owned()).collect();
            ClientTlsFiles::from_env(&|k: &str| set.iter().any(|v| v == k).then(|| "/f".to_owned()))
        };
        assert!(files(&["OAUTHZ_CLIENT_TLS_CERT_FILE"]).is_err());
        assert!(files(&["OAUTHZ_CLIENT_TLS_CERT_FILE", "OAUTHZ_CLIENT_TLS_KEY_FILE"]).unwrap().cert_file.is_some());
    }
}

#[cfg(test)]
mod env_tests {
    use super::*;

    fn load(vars: &[(&str, &str)]) -> anyhow::Result<Config> {
        let map: std::collections::HashMap<String, String> = vars.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        Config::from_vars(|k| map.get(k).cloned())
    }

    const REQUIRED: &[(&str, &str)] =
        &[("OAUTHZ_REGION", "eu1"), ("DATABASE_URL", "postgres://db/oauthz"), ("OAUTHZ_MASTER_KEY", "a2V5"), ("OAUTHZ_MTLS", "disabled")];

    fn err(vars: &[(&str, &str)]) -> String {
        format!("{:#}", load(&[REQUIRED, vars].concat()).unwrap_err())
    }

    #[test]
    fn defaults_and_every_setting() {
        let c = load(REQUIRED).unwrap();
        assert_eq!(c.public_url.as_str(), "http://localhost:8080/");
        assert_eq!((c.listen.port(), c.trusted_proxy_hops, c.cache_ttl_secs, c.rate_limit_per_minute), (8080, 1, 10, 300));
        assert!(c.run_workers && c.metrics && c.http_redirect && !c.trust_proxy_headers && c.tls.is_none());
        assert!(c.audit_sinks.is_empty() && c.email_provider.is_none() && c.redis_url.is_none());
        assert!(c.tls_policy.strict(), "post-quantum strict by default");

        let dir = std::env::temp_dir().join(format!("oauthz-config-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = |name: &str, v: &str| {
            let p = dir.join(name);
            std::fs::write(&p, v).unwrap();
            p.to_string_lossy().into_owned()
        };
        let (db, key, sinks) = (file("db", "postgres://file/db\n"), file("key", "  \n"), file("sinks", r#"[{"name": "out", "type": "stdout"}]"#));
        let c = load(&[
            ("OAUTHZ_REGION", "us1"),
            ("DATABASE_URL_FILE", &db),
            ("OAUTHZ_MASTER_KEY_FILE", &key),
            ("OAUTHZ_MASTER_KEYS", "a2V5"),
            ("REDIS_URL", "redis://cache"),
            ("OAUTHZ_PUBLIC_URL", "https://auth.example.com"),
            ("OAUTHZ_LISTEN", "127.0.0.1:9000"),
            ("OAUTHZ_DEFAULT_TENANT_SLUG", "main"),
            ("OAUTHZ_BOOTSTRAP_PAT_FILE", "/run/pat"),
            ("OAUTHZ_TRUST_PROXY_HEADERS", "1"),
            ("OAUTHZ_TRUSTED_PROXY_HOPS", "2"),
            ("OAUTHZ_ALLOW_LOG_PROVIDER", "true"),
            ("OAUTHZ_BREACH_RANGE_URL", "https://breach.test/range/"),
            ("OAUTHZ_RUN_WORKERS", "false"),
            ("OAUTHZ_EMAIL_PROVIDER", r#"{"provider": "log"}"#),
            ("OAUTHZ_SMS_PROVIDER", r#"{"provider": "log"}"#),
            ("OAUTHZ_CAPTCHA_VERIFY_URL", "https://captcha.test/verify"),
            ("OAUTHZ_UI_DIR", "/srv/ui"),
            ("OAUTHZ_LOG_FORMAT", "json"),
            ("OAUTHZ_DPOP_NONCE", "true"),
            ("OAUTHZ_ALLOW_PRIVATE_OUTBOUND", "1"),
            ("OAUTHZ_METRICS", "false"),
            ("OAUTHZ_METRICS_TOKEN", "scrape"),
            ("OAUTHZ_AUDIT_SINKS_FILE", &sinks),
            ("OAUTHZ_MTLS", "disabled"),
            ("OAUTHZ_TLS_LISTEN", "0.0.0.0:8443"),
            ("OAUTHZ_ACME_EMAIL", "ops@example.com"),
            ("OAUTHZ_ACME_CA_FILE", "/acme/ca.pem"),
            ("OAUTHZ_HTTP_REDIRECT", "true"),
            ("OAUTHZ_PQC_ENABLED", "true"),
            ("OAUTHZ_PQC_MODE", "loose"),
        ])
        .unwrap();
        assert_eq!(c.database_url, "postgres://file/db", "a _FILE secret is read and trimmed");
        assert_eq!(c.master_key, "a2V5", "an empty secret file counts as unset");
        assert_eq!((c.region.as_str(), c.default_tenant_slug.as_str(), c.listen.port(), c.trusted_proxy_hops), ("us1", "main", 9000, 2));
        assert!(c.trust_proxy_headers && c.allow_log_provider && !c.run_workers && c.log_json && c.dpop_nonce && !c.metrics);
        assert!(c.email_provider.is_some() && c.sms_provider.is_some() && c.ui_dir.is_some() && c.metrics_token.is_some());
        assert_eq!(c.audit_sinks.len(), 1);
        assert_eq!(c.tls_policy, oauthz_tls::Policy { pqc: true, mode: oauthz_tls::Mode::Loose });
        let Some(crate::tls::CertSource::Acme { directory, contact, ca_file }) = c.tls.map(|t| t.source) else { panic!("ACME expected") };
        assert_eq!(directory, crate::tls::LETS_ENCRYPT);
        assert_eq!(contact.as_deref(), Some("ops@example.com"));
        assert!(ca_file.is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refusals() {
        assert!(format!("{:#}", load(&REQUIRED[1..]).unwrap_err()).contains("OAUTHZ_REGION"));
        assert!(err(&[("DATABASE_URL_FILE", "/nonexistent/db")]).contains("DATABASE_URL_FILE: cannot read"));
        assert!(err(&[("OAUTHZ_PUBLIC_URL", "ftp://auth.example.com")]).contains("must be http(s)"));
        assert!(err(&[("OAUTHZ_PUBLIC_URL", "https://auth.example.com/login")]).contains("origin without path"));
        assert!(err(&[("OAUTHZ_TRUSTED_PROXY_HOPS", "two")]).contains("must be a number"));
        assert!(err(&[("OAUTHZ_EMAIL_PROVIDER", "smtp")]).contains("provider JSON object"));
        assert!(err(&[("OAUTHZ_AUDIT_SINKS", "{")]).contains("OAUTHZ_AUDIT_SINKS"), "{}", err(&[("OAUTHZ_AUDIT_SINKS", "{")]));
        assert!(err(&[("OAUTHZ_TLS_LISTEN", "0.0.0.0:8443")]).contains("needs an https OAUTHZ_PUBLIC_URL"));
        let half = [("OAUTHZ_PUBLIC_URL", "https://auth.example.com"), ("OAUTHZ_TLS_LISTEN", "0.0.0.0:8443"), ("OAUTHZ_TLS_CERT_FILE", "/tls.crt")];
        assert!(err(&half).contains("or neither (ACME)"));
        assert!(err(&[("OAUTHZ_PQC_ENABLED", "maybe")]).contains("OAUTHZ_PQC_ENABLED must be true or false"));
        assert!(err(&[("OAUTHZ_PQC_MODE", "off")]).contains("OAUTHZ_PQC_MODE must be strict or loose"));
    }
}

#[cfg(test)]
mod file_tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::{BTreeSet, HashMap};

    const REFERENCE: &str = include_str!("../../../oauthz.yaml");
    const REQUIRED: &[(&str, &str)] = &[("OAUTHZ_REGION", "eu1"), ("DATABASE_URL", "postgres://db/oauthz"), ("OAUTHZ_MASTER_KEY", "a2V5")];

    fn env(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let map: HashMap<String, String> = vars.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        move |k: &str| map.get(k).cloned()
    }

    fn temp_file(contents: &str) -> String {
        let p = std::env::temp_dir().join(format!("oauthz-{}.yaml", uuid::Uuid::new_v4()));
        std::fs::write(&p, contents).unwrap();
        p.to_string_lossy().into_owned()
    }

    #[test]
    fn the_reference_file_holds_the_defaults() {
        let file = parse_settings(REFERENCE).unwrap();
        let with_file = |extra: &[(&str, &str)]| {
            let get = env(&[REQUIRED, extra].concat());
            Config::from_vars(|k| get(k).or_else(|| file.get(k).cloned()))
        };
        let without = |extra: &[(&str, &str)]| Config::from_vars(env(&[REQUIRED, extra].concat()));
        // Mutual TLS is required by default: both refuse to start alike.
        assert_eq!(format!("{:#}", with_file(&[]).unwrap_err()), format!("{:#}", without(&[]).unwrap_err()));
        // With it disabled they are the same configuration.
        let off = [("OAUTHZ_MTLS", "disabled"), ("OAUTHZ_BOOTSTRAP_PAT_FILE", "/pat")];
        assert_eq!(format!("{:?}", with_file(&off).unwrap()), format!("{:?}", without(&off).unwrap()));
        // Its route entries leave OAUTHZ_ROUTES in charge.
        let c = with_file(&[off[0], ("OAUTHZ_ROUTES", r#"{"token":"/custom/token"}"#)]).unwrap();
        assert_eq!(c.routes.public("/oauth/token"), "/custom/token");
    }

    #[test]
    fn the_reference_file_lists_every_setting_the_server_reads() {
        // Every key in the file is a setting, and every setting is in it.
        let keys: BTreeMap<String, serde_json::Value> = serde_saphyr::from_str(REFERENCE).unwrap();
        assert!(keys.keys().all(|k| is_setting(k)), "{keys:?}");
        for s in SETTINGS {
            assert!(keys.contains_key(*s), "{s} is missing from oauthz.yaml");
        }
        for r in crate::paths::ROUTES {
            let k = format!("OAUTHZ_ROUTE_{}", r.name.to_ascii_uppercase());
            // Unset, so OAUTHZ_ROUTES isn't overridden; the comment gives the default.
            assert_eq!(keys.get(&k), Some(&serde_json::Value::Null), "{k}");
            assert!(REFERENCE.lines().any(|l| l == format!("{k}: null  # {}", r.internal)), "{k}");
        }
        // Every name the server asks for, on every path through the
        // configuration, is a known setting, and each setting is asked for.
        let asked = RefCell::new(BTreeSet::new());
        let run = |vars: &[(&str, &str)]| {
            let get = env(vars);
            let _ = Config::from_vars(|k| {
                asked.borrow_mut().insert(k.to_owned());
                get(k)
            });
        };
        run(&[REQUIRED, &[("OAUTHZ_MTLS", "disabled")]].concat());
        run(&[REQUIRED, &[("OAUTHZ_MTLS", "disabled"), ("OAUTHZ_PUBLIC_URL", "https://a.example"), ("OAUTHZ_TLS_LISTEN", "0.0.0.0:8443")]].concat());
        let asked = asked.into_inner();
        for k in &asked {
            assert!(is_setting(k), "{k} is read but is not in SETTINGS");
        }
        for s in SETTINGS {
            assert!(asked.contains(*s), "{s} is in SETTINGS but never read");
        }
    }

    #[test]
    fn settings_files_are_checked() {
        let p = |y: &str| parse_settings(y).map_err(|e| format!("{e:#}"));
        // Comments only, or nothing: no settings.
        assert!(p("# nothing yet\n").unwrap().is_empty());
        assert!(p("").unwrap().is_empty());
        // Values as the environment would hold them.
        let s = p("OAUTHZ_LISTEN: 127.0.0.1:9000\nOAUTHZ_METRICS: false\nOAUTHZ_CACHE_TTL_SECS: 0\nREDIS_URL: null\n\
                   OAUTHZ_ROUTE_TOKEN: /token\nOAUTHZ_MASTER_KEY_FILE: /run/key\n\
                   OAUTHZ_AUDIT_SINKS:\n  - {name: out, type: stdout}\nOAUTHZ_ROUTES: {jwks: /keys}\n")
        .unwrap();
        assert_eq!(s["OAUTHZ_LISTEN"], "127.0.0.1:9000");
        assert_eq!((s["OAUTHZ_METRICS"].as_str(), s["OAUTHZ_CACHE_TTL_SECS"].as_str()), ("false", "0"));
        assert!(!s.contains_key("REDIS_URL"), "null is unset");
        assert_eq!((s["OAUTHZ_ROUTE_TOKEN"].as_str(), s["OAUTHZ_MASTER_KEY_FILE"].as_str()), ("/token", "/run/key"));
        assert_eq!(serde_json::from_str::<serde_json::Value>(&s["OAUTHZ_AUDIT_SINKS"]).unwrap(), serde_json::json!([{"name": "out", "type": "stdout"}]));
        assert_eq!(s["OAUTHZ_ROUTES"], r#"{"jwks":"/keys"}"#);
        // Misspelt, unknown, or not a map of settings.
        assert!(p("OAUTHZ_LISTN: 0.0.0.0:1\n").unwrap_err().contains("OAUTHZ_LISTN is not a setting"));
        assert!(p("OAUTHZ_ROUTE_NOPE: /x\n").unwrap_err().contains("is not a setting"));
        // Routes are read as OAUTHZ_ROUTE_<NAME> in upper case only.
        assert!(p("OAUTHZ_ROUTE_token: /x\n").unwrap_err().contains("OAUTHZ_ROUTE_token is not a setting"));
        assert!(p("OAUTHZ_LISTEN_FILE: /x\n").unwrap_err().contains("is not a setting"), "only secrets come from files");
        assert!(p("RUST_LOG: debug\n").unwrap_err().contains("is not a setting"));
        assert!(p("- OAUTHZ_LISTEN\n").unwrap_err().contains("not a YAML map of settings"));
        assert!(p("OAUTHZ_LISTEN: [unclosed\n").unwrap_err().contains("not a YAML map of settings"));
    }

    #[test]
    fn the_environment_wins_over_the_file() {
        let path = temp_file("OAUTHZ_REGION: file1\nOAUTHZ_LISTEN: 127.0.0.1:9000\nOAUTHZ_MTLS: disabled\nOAUTHZ_DEFAULT_TENANT_SLUG: acme\n");
        let c = Config::from_env_and_file(env(&[
            ("OAUTHZ_CONFIG_FILE", &path),
            ("OAUTHZ_REGION", "env1"),
            ("OAUTHZ_DEFAULT_TENANT_SLUG", ""),
            ("DATABASE_URL", "postgres://db/x"),
            ("OAUTHZ_MASTER_KEY", "a2V5"),
        ]))
        .unwrap();
        assert_eq!(c.region, "env1", "the environment wins");
        assert_eq!(c.listen.to_string(), "127.0.0.1:9000", "the file fills in");
        assert_eq!(c.default_tenant_slug, "acme", "an empty variable is unset");
        // Without a file, the environment alone.
        let c = Config::from_env_and_file(env(&[REQUIRED, &[("OAUTHZ_MTLS", "disabled"), ("OAUTHZ_CONFIG_FILE", "")]].concat())).unwrap();
        assert_eq!(c.listen.port(), 8080);
        // A file that cannot be read, or is not settings, stops the start.
        let e = format!("{:#}", Config::from_env_and_file(env(&[("OAUTHZ_CONFIG_FILE", "/nonexistent/oauthz.yaml")])).unwrap_err());
        assert!(e.contains("cannot read /nonexistent/oauthz.yaml"), "{e}");
        let bad = temp_file("OAUTHZ_LISTN: x\n");
        let e = format!("{:#}", Config::from_env_and_file(env(&[("OAUTHZ_CONFIG_FILE", &bad)])).unwrap_err());
        assert!(e.contains(&bad) && e.contains("OAUTHZ_LISTN is not a setting"), "{e}");
    }

    #[test]
    fn a_secret_in_the_environment_hides_both_forms_in_the_file() {
        let (env_db, file_db, file_redis) = (temp_file("postgres://env-file/x\n"), temp_file("postgres://file-file/x\n"), temp_file("redis://file-file\n"));
        let path = temp_file(&format!(
            "OAUTHZ_REGION: eu1\nOAUTHZ_MTLS: disabled\nOAUTHZ_MASTER_KEY: a2V5\nDATABASE_URL_FILE: {file_db}\nDATABASE_URL: postgres://file/x\nREDIS_URL_FILE: {file_redis}\n"
        ));
        let load = |vars: &[(&str, &str)]| Config::from_env_and_file(env(&[&[("OAUTHZ_CONFIG_FILE", path.as_str())], vars].concat())).unwrap();
        // The environment's value beats the file's, in either form.
        assert_eq!(load(&[("DATABASE_URL", "postgres://env/x")]).database_url, "postgres://env/x");
        assert_eq!(load(&[("DATABASE_URL_FILE", &env_db)]).database_url, "postgres://env-file/x");
        // Within the environment, <NAME>_FILE still wins over <NAME>.
        assert_eq!(load(&[("DATABASE_URL", "postgres://env/x"), ("DATABASE_URL_FILE", &env_db)]).database_url, "postgres://env-file/x");
        // With neither in the environment, the file's <NAME>_FILE wins over its <NAME>.
        let c = load(&[]);
        assert_eq!((c.database_url.as_str(), c.redis_url.as_deref()), ("postgres://file-file/x", Some("redis://file-file")));
        // A setting that isn't a secret is unaffected by <NAME>_FILE logic.
        assert_eq!(load(&[("OAUTHZ_LISTEN", "127.0.0.1:9001")]).listen.port(), 9001);
    }
}
