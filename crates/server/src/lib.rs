//! oauthz server library: exposed so integration tests can build the app.

pub mod bootstrap;
pub mod config;
pub mod error;
pub mod routes;
pub mod state;
pub mod tenancy;

use std::sync::Arc;

use sqlx::postgres::PgPoolOptions;

pub use config::Config;
pub use state::AppState;

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// Connects, migrates and bootstraps; returns the ready-to-serve state.
pub async fn init(config: Config) -> anyhow::Result<AppState> {
    oauthz_zid::init_region(&config.region)?;
    let db = PgPoolOptions::new()
        .max_connections(20)
        .connect(&config.database_url)
        .await?;
    MIGRATOR.run(&db).await?;
    bootstrap::ensure_default_tenant(&db, &config).await?;
    if config.redis_url.is_some() {
        tracing::warn!(
            "REDIS_URL is set but the Redis integration is not implemented yet; ignoring"
        );
    }
    Ok(AppState {
        config: Arc::new(config),
        db,
    })
}

pub fn app(state: AppState) -> axum::Router {
    routes::router(state).layer(tower_http::trace::TraceLayer::new_for_http())
}
