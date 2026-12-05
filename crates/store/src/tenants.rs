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

pub async fn settings(pool: &PgPool, tenant_id: TenantId) -> Result<oauthz_domain::TenantSettings> {
    let (s,): (sqlx::types::Json<oauthz_domain::TenantSettings>,) = sqlx::query_as("SELECT settings FROM tenants WHERE id = $1")
        .bind(tenant_id.to_string())
        .fetch_one(pool)
        .await?;
    Ok(s.0)
}

pub async fn set_settings(tx: &mut AuditedTx, tenant_id: TenantId, s: &oauthz_domain::TenantSettings) -> Result<()> {
    s.validate().map_err(StoreError::Invalid)?;
    let n = sqlx::query("UPDATE tenants SET settings = $2, updated_at = now() WHERE id = $1")
        .bind(tenant_id.to_string())
        .bind(sqlx::types::Json(s))
        .execute(tx.conn())
        .await?
        .rows_affected();
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    tx.record(Event::new(EventType::TenantUpdated).resource(tenant_id).data(json!({"settings": s})));
    Ok(())
}

pub async fn update(tx: &mut AuditedTx, tenant_id: TenantId, name: Option<&str>, branding: Option<&Branding>) -> Result<Tenant> {
    if let Some(n) = name
        && (n.trim().is_empty() || n.len() > 200)
    {
        return Err(StoreError::Invalid("name must be 1-200 characters".into()));
    }
    let row: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE tenants SET name = COALESCE($2, name), branding = COALESCE($3, branding), updated_at = now()
          WHERE id = $1 RETURNING {COLS}"
    )))
    .bind(tenant_id.to_string())
    .bind(name)
    .bind(branding.map(sqlx::types::Json))
    .fetch_one(tx.conn())
    .await?;
    let t = Tenant::try_from(row)?;
    tx.record(Event::new(EventType::TenantUpdated).resource(t.id).data(json!({"name": name, "branding": branding.is_some()})));
    Ok(t)
}

/// Deletes a tenant and everything in it. The default tenant cannot be deleted.
pub async fn delete(tx: &mut AuditedTx, tenant_id: TenantId) -> Result<()> {
    let r: Option<(bool,)> = sqlx::query_as("SELECT is_default FROM tenants WHERE id = $1 FOR UPDATE")
        .bind(tenant_id.to_string())
        .fetch_optional(tx.conn())
        .await?;
    match r {
        None => return Err(StoreError::NotFound),
        Some((true,)) => return Err(StoreError::Invalid("the default tenant cannot be deleted".into())),
        Some((false,)) => {}
    }
    sqlx::query("DELETE FROM tenants WHERE id = $1").bind(tenant_id.to_string()).execute(tx.conn()).await?;
    tx.record(Event::new(EventType::TenantDeleted).resource(tenant_id));
    Ok(())
}
