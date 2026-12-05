//! oauthz server library: exposed so integration tests can build the app.

pub mod actions_runtime;
pub mod api;
pub mod auth;
pub mod bootstrap;
pub mod config;
pub mod credentials;
pub mod dns;
pub mod error;
pub mod login;
pub mod oauth;
pub mod outbound;
pub mod providers;
pub mod routes;
pub mod scim;
pub mod signing;
pub mod state;
pub mod tenancy;

use std::sync::Arc;

use oauthz_domain::crypto::Sealer;
use sqlx::postgres::PgPoolOptions;

pub use config::Config;
pub use state::AppState;

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// Connects, migrates and bootstraps; returns the ready-to-serve state.
/// `dns` overrides the TXT resolver (tests); defaults to the system resolver.
pub async fn init(
    config: Config,
    dns: Option<Arc<dyn dns::TxtResolver>>,
) -> anyhow::Result<AppState> {
    oauthz_zid::init_region(&config.region)?;
    let sealer = Sealer::from_base64(&config.master_key)?;
    let db = PgPoolOptions::new()
        .max_connections(config.db_max_connections)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect(&config.database_url)
        .await?;
    MIGRATOR.run(&db).await?;
    let default_tenant = bootstrap::ensure_default_tenant(&db, &config).await?;
    bootstrap::ensure_super_admin(&db, &config, default_tenant).await?;
    if config.redis_url.is_some() {
        tracing::warn!(
            "REDIS_URL is set but the Redis integration is not implemented yet; ignoring"
        );
    }
    let dns = match dns {
        Some(d) => d,
        None => Arc::new(dns::HickoryResolver::from_system()?),
    };
    let mut http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("oauthz/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(std::time::Duration::from_secs(5));
    if !config.allow_private_outbound {
        http = http.dns_resolver(Arc::new(outbound::PublicResolver));
    }
    let http = http.build()?;
    Ok(AppState {
        config: Arc::new(config),
        db,
        sealer,
        http,
        schema: Arc::new(oauthz_authz::platform_schema()),
        dns,
        outbox: Default::default(),
    })
}

pub fn app(state: AppState) -> axum::Router {
    routes::router(state).layer(tower_http::trace::TraceLayer::new_for_http())
}
