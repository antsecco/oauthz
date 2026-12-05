use oauthz_domain::{Branding, Tenant};
use oauthz_zid::TenantId;
use serde_json::json;
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::audit::{AuditedTx, Event, EventType};
use crate::error::{Result, StoreError, id};

#[derive(sqlx::FromRow)]
struct Row {
    id: String,
    slug: String,
    name: String,
    is_default: bool,
    branding: sqlx::types::Json<Branding>,
    created_at: OffsetDateTime,
}

impl TryFrom<Row> for Tenant {
    type Error = StoreError;
    fn try_from(r: Row) -> Result<Self> {
        Ok(Tenant {
            id: id(&r.id)?,
            slug: r.slug,
            name: r.name,
            is_default: r.is_default,
            branding: r.branding.0,
            created_at: r.created_at,
        })
    }
}

const COLS: &str = "id, slug, name, is_default, branding, created_at";

pub fn validate_slug(slug: &str) -> Result<()> {
    let ok = (1..=63).contains(&slug.len())
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !slug.starts_with('-')
        && !slug.ends_with('-');
    if ok {
        Ok(())
    } else {
        Err(StoreError::Invalid(format!(
            "invalid slug {slug:?}: use 1-63 chars of [a-z0-9-]"
        )))
    }
}

/// Creates a tenant. The event is recorded both in the actor's tenant (the
/// system tenant, for super-admin oversight) and in the new tenant.
pub async fn create(tx: &mut AuditedTx, slug: &str, name: &str) -> Result<Tenant> {
    validate_slug(slug)?;
    let tid = TenantId::generate();
    let row: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO tenants (id, slug, name) VALUES ($1, $2, $3) RETURNING {COLS}"
    )))
    .bind(tid.to_string())
    .bind(slug)
    .bind(name)
    .fetch_one(tx.conn())
    .await?;
    let t = Tenant::try_from(row)?;
    let data = json!({"slug": t.slug, "name": t.name});
    tx.record(
        Event::new(EventType::TenantCreated)
            .resource(t.id)
            .data(data.clone()),
    );
    if tx.ctx().tenant_id != t.id {
        tx.record(
            Event::new(EventType::TenantCreated)
                .resource(t.id)
                .in_tenant(t.id)
                .data(data),
        );
    }
    Ok(t)
}

pub async fn get(pool: &PgPool, tenant_id: TenantId) -> Result<Tenant> {
    sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM tenants WHERE id = $1")))
        .bind(tenant_id.to_string())
        .fetch_one(pool)
        .await?
        .try_into()
}

pub async fn default_tenant(pool: &PgPool) -> Result<Tenant> {
    sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM tenants WHERE is_default")))
        .fetch_one(pool)
        .await?
        .try_into()
}

pub async fn list(pool: &PgPool) -> Result<Vec<Tenant>> {
    sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM tenants ORDER BY created_at")))
        .fetch_all(pool)
        .await?
        .into_iter()
        .map(Tenant::try_from)
        .collect()
}
