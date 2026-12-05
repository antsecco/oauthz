//! Per-tenant delivery and CAPTCHA provider configurations. They contain
//! secrets, so they are stored sealed (context `provider:{tenant}:{kind}`);
//! sealing happens in the caller, which owns the master key.

use oauthz_zid::TenantId;
use serde_json::json;
use sqlx::PgPool;

use crate::audit::{AuditedTx, Event, EventType};
use crate::error::Result;

pub const KINDS: [&str; 3] = ["email", "sms", "captcha"];

pub fn seal_context(tenant_id: TenantId, kind: &str) -> String {
    format!("provider:{tenant_id}:{kind}")
}

pub async fn get_sealed(pool: &PgPool, tenant_id: TenantId, kind: &str) -> Result<Option<Vec<u8>>> {
    let r: Option<(Vec<u8>,)> = sqlx::query_as("SELECT config_sealed FROM tenant_providers WHERE tenant_id = $1 AND kind = $2")
        .bind(tenant_id.to_string())
        .bind(kind)
        .fetch_optional(pool)
        .await?;
    Ok(r.map(|(b,)| b))
}

pub async fn put(tx: &mut AuditedTx, kind: &str, sealed: &[u8], provider: &str) -> Result<()> {
    let tenant_id = tx.ctx().tenant_id;
    sqlx::query(
        "INSERT INTO tenant_providers (tenant_id, kind, config_sealed) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id, kind) DO UPDATE SET config_sealed = EXCLUDED.config_sealed, updated_at = now()",
    )
    .bind(tenant_id.to_string())
    .bind(kind)
    .bind(sealed)
    .execute(tx.conn())
    .await?;
    tx.record(Event::new(EventType::TenantUpdated).resource(tenant_id).data(json!({"provider": kind, "type": provider})));
    Ok(())
}

pub async fn delete(tx: &mut AuditedTx, kind: &str) -> Result<bool> {
    let tenant_id = tx.ctx().tenant_id;
    let n = sqlx::query("DELETE FROM tenant_providers WHERE tenant_id = $1 AND kind = $2")
        .bind(tenant_id.to_string())
        .bind(kind)
        .execute(tx.conn())
        .await?
        .rows_affected();
    if n > 0 {
        tx.record(Event::new(EventType::TenantUpdated).resource(tenant_id).data(json!({"provider": kind, "removed": true})));
    }
    Ok(n > 0)
}
