//! oauthz server library: exposed so integration tests can build the app.

pub mod actions_runtime;
pub mod api;
pub mod audit_stream;
pub mod auth;
pub mod bootstrap;
pub mod cache;
pub mod cli;
pub mod client_cert;
pub mod client_tls;
pub mod config;
pub mod confine;
pub mod credentials;
pub mod dns;
pub mod dpop;
pub mod error;
pub mod hardening;
pub mod housekeeping;
pub mod impersonation;
pub mod login;
pub mod oauth;
pub mod outbound;
pub mod passwords;
pub mod paths;
pub mod providers;
pub mod routes;
pub mod scim;
pub mod setup;
pub mod shutdown;
pub mod signing;
pub mod state;
pub mod telemetry;
pub mod tenancy;
pub mod tls;

use std::sync::Arc;

use oauthz_domain::crypto::Sealer;
use sqlx::postgres::PgPoolOptions;

pub use config::Config;
pub use state::AppState;

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// Connects, migrates and bootstraps; returns the ready-to-serve state.
/// `dns` overrides the TXT resolver (tests); defaults to the system resolver.
pub async fn init(config: Config, dns: Option<Arc<dyn dns::TxtResolver>>) -> anyhow::Result<AppState> {
    oauthz_zid::init_region(&config.region)?;
    {
        use oauthz_authn::sender::{EmailProvider, SmsProvider};
        if matches!(config.email_provider, Some(EmailProvider::Log)) || matches!(config.sms_provider, Some(SmsProvider::Log)) {
            anyhow::ensure!(
                config.log_provider_allowed(),
                "the `log` email/SMS provider writes one-time codes to the log; configure a real provider, or set OAUTHZ_ALLOW_LOG_PROVIDER=true for a test deployment"
            );
            tracing::warn!("the `log` email/SMS provider writes one-time codes to the log: development only");
        }
    }
    let mut sealer = Sealer::from_base64(&config.master_key)?;
    // sqlx never negotiates TLS itself: off this host the connection goes
    // through the policy's relay (`oauthz_tls::postgres`).
    let (db_options, db_relay) = oauthz_tls::postgres::connect_options(&config.database_url, &config.tls_policy).await?;
    let db =
        PgPoolOptions::new().max_connections(config.db_max_connections).acquire_timeout(std::time::Duration::from_secs(10)).connect_with(db_options).await?;
    MIGRATOR.run(&db).await?;
    oauthz_store::deployment::load_kdf(&db, &mut sealer).await?;
    // Queue audit events for the configured sinks from here on, first-start
    // events included (also on instances that do not run the workers).
    let sink_names: Vec<String> = config.audit_sinks.iter().map(|k| k.name.clone()).collect();
    oauthz_store::audit::stream::register(&db, &sink_names).await?;
    let default_tenant = bootstrap::ensure_default_tenant(&db, &config).await?;
    bootstrap::ensure_super_admin(&db, &config, default_tenant).await?;
    let limiter = hardening::Limiter::new(config.redis_url.as_deref()).await?;
    if limiter.has_redis() {
        tracing::info!("rate limits are shared through Redis");
    }
    let metrics = hardening::Metrics::default();
    metrics.start();
    let dns = match dns {
        Some(d) => d,
        None => Arc::new(dns::HickoryResolver::from_system()?),
    };
    let client_tls = Arc::new(client_tls::ClientTls::load(&config.client_tls, config.tls_policy)?);
    let mut http = reqwest::Client::builder()
        .use_preconfigured_tls(client_tls.config(None)?)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("oauthz/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(std::time::Duration::from_secs(5));
    if !config.allow_private_outbound {
        http = http.dns_resolver(Arc::new(outbound::PublicResolver));
    }
    let http = http.build()?;
    let client_cert_verifier = match &config.client_certs.ca_file {
        Some(path) => Some(tls::client_verifier(&config.tls_policy, path)?),
        None => None,
    };
    let config_cache_ttl = config.cache_ttl_secs;
    let state = AppState {
        config: Arc::new(config),
        db,
        sealer,
        http,
        client_tls,
        client_cert_verifier,
        db_relay: db_relay.map(Arc::new),
        schema: Arc::new(oauthz_authz::platform_schema()),
        dns,
        outbox: Default::default(),
        limiter: Arc::new(limiter),
        metrics: Arc::new(metrics),
        caches: Arc::new(cache::Caches::new(config_cache_ttl)),
        hash_permits: Arc::new(tokio::sync::Semaphore::new(std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).max(2))),
    };
    Ok(state)
}

/// `oauthz rekey`: re-seals every secret at rest under the primary master
/// key, so older keys can then be removed from `OAUTHZ_MASTER_KEYS`.
pub async fn rekey(config: &Config) -> anyhow::Result<oauthz_store::deployment::RekeyReport> {
    let mut sealer = Sealer::from_base64(&config.master_key)?;
    let (db_options, db_relay) = oauthz_tls::postgres::connect_options(&config.database_url, &config.tls_policy).await?;
    let db = PgPoolOptions::new().max_connections(2).connect_with(db_options).await?;
    MIGRATOR.run(&db).await?;
    oauthz_store::deployment::load_kdf(&db, &mut sealer).await?;
    let report = oauthz_store::deployment::rekey(&db, &sealer).await?;
    db.close().await;
    drop(db_relay);
    Ok(report)
}

pub fn app(state: AppState) -> axum::Router {
    use axum::middleware::from_fn_with_state;
    let c = state.config.clone();
    // Outermost first: trace, metrics, headers, limits, CORS, rate limit.
    let inner = routes::router(state.clone())
        .layer(from_fn_with_state(state.clone(), hardening::rate_limit))
        .layer(from_fn_with_state(state.clone(), dpop::nonce_header))
        .layer(from_fn_with_state(state.clone(), hardening::cors))
        .layer(tower_http::limit::RequestBodyLimitLayer::new(c.max_body_bytes))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            axum::http::StatusCode::REQUEST_TIMEOUT,
            std::time::Duration::from_secs(c.request_timeout_secs),
        ))
        .layer(from_fn_with_state(state.clone(), hardening::security_headers))
        .layer(from_fn_with_state(state.clone(), hardening::track))
        .layer(from_fn_with_state(state.clone(), client_cert::from_proxy));
    // Remapped public paths become internal ones before routing (a layer
    // on a router runs after its routing, so wrap the whole router).
    let inner = tower::Layer::layer(&from_fn_with_state(state, paths::rewrite), inner);
    axum::Router::new().fallback_service(inner).layer(tower_http::trace::TraceLayer::new_for_http().make_span_with(telemetry::request_span))
}
