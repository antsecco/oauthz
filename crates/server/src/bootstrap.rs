//! First-start initialization.

use oauthz_zid::TenantId;
use sqlx::PgPool;

use crate::config::Config;

/// Creates the default tenant if none exists. Idempotent and safe to run
/// concurrently from several nodes (guarded by the unique partial index).
pub async fn ensure_default_tenant(db: &PgPool, cfg: &Config) -> anyhow::Result<TenantId> {
    if let Some((id,)) = sqlx::query_as::<_, (String,)>("SELECT id FROM tenants WHERE is_default")
        .fetch_optional(db)
        .await?
    {
        return Ok(id.parse()?);
    }
    let id = TenantId::generate();
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, is_default) VALUES ($1, $2, $3, TRUE)
         ON CONFLICT DO NOTHING",
    )
    .bind(id.to_string())
    .bind(&cfg.default_tenant_slug)
    .bind("Default")
    .execute(db)
    .await?;
    let (id,): (String,) = sqlx::query_as("SELECT id FROM tenants WHERE is_default")
        .fetch_one(db)
        .await?;
    tracing::info!(tenant_id = %id, "default tenant ready");
    Ok(id.parse()?)
}
