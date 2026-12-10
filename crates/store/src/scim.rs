//! SCIM provisioning tokens. A token is tenant-wide or bound to one org;
//! org-bound tokens provision members of that org and its teams.

use oauthz_domain::token::{NewSecret, SecretKind, generate_secret, hash_secret};
use oauthz_zid::{OrgId, ScimTokenId, SetupLinkId, TenantId, UserId};
use serde::Serialize;
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use crate::audit::{AuditedTx, Event, EventType};
use crate::error::{Result, StoreError, id};

#[derive(Debug, Clone, Serialize)]
pub struct ScimToken {
    pub id: ScimTokenId,
    pub org_id: Option<OrgId>,
    pub name: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

type Row = (String, Option<String>, String, Option<OffsetDateTime>, Option<OffsetDateTime>, OffsetDateTime);

fn token(r: Row) -> Result<ScimToken> {
    Ok(ScimToken { id: id(&r.0)?, org_id: r.1.as_deref().map(id).transpose()?, name: r.2, last_used_at: r.3, revoked_at: r.4, created_at: r.5 })
}

/// Creates a SCIM token; `setup_link` names the setup link creating it,
/// which may then list and revoke it.
pub async fn create(tx: &mut AuditedTx, org_id: Option<OrgId>, name: &str, setup_link: Option<SetupLinkId>) -> Result<(ScimToken, NewSecret)> {
    if name.trim().is_empty() || name.len() > 200 {
        return Err(StoreError::Invalid("name must be 1-200 characters".into()));
    }
    let secret = generate_secret(SecretKind::Scim);
    let tid = ScimTokenId::generate();
    let created_by = tx.ctx().actor.id.map(|z| z.to_string());
    let r: Row = sqlx::query_as(
        "INSERT INTO scim_tokens (id, tenant_id, org_id, name, token_hash, created_by, setup_link_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, org_id, name, last_used_at, revoked_at, created_at",
    )
    .bind(tid.to_string())
    .bind(tx.ctx().tenant_id.to_string())
    .bind(org_id.map(|o| o.to_string()))
    .bind(name)
    .bind(&secret.hash[..])
    .bind(created_by)
    .bind(setup_link.map(|l| l.to_string()))
    .fetch_one(tx.conn())
    .await?;
    let mut data = json!({"name": name});
    if let Some(l) = setup_link {
        data["setup_link_id"] = json!(l);
    }
    tx.record(Event::new(EventType::ScimTokenCreated).resource(tid).org_opt(org_id).data(data));
    Ok((token(r)?, secret))
}

pub async fn list(pool: &PgPool, tenant_id: TenantId, org_id: Option<OrgId>) -> Result<Vec<ScimToken>> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, org_id, name, last_used_at, revoked_at, created_at FROM scim_tokens
          WHERE tenant_id = $1 AND ($2::text IS NULL OR org_id = $2) ORDER BY created_at DESC",
    )
    .bind(tenant_id.to_string())
    .bind(org_id.map(|o| o.to_string()))
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(token).collect()
}

/// The SCIM tokens a setup link created.
pub async fn list_for_link(pool: &PgPool, tenant_id: TenantId, setup_link: SetupLinkId) -> Result<Vec<ScimToken>> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, org_id, name, last_used_at, revoked_at, created_at FROM scim_tokens
          WHERE tenant_id = $1 AND setup_link_id = $2 ORDER BY created_at DESC",
    )
    .bind(tenant_id.to_string())
    .bind(setup_link.to_string())
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(token).collect()
}

pub async fn get(pool: &PgPool, tenant_id: TenantId, tid: ScimTokenId) -> Result<ScimToken> {
    let r: Row = sqlx::query_as("SELECT id, org_id, name, last_used_at, revoked_at, created_at FROM scim_tokens WHERE id = $1 AND tenant_id = $2")
        .bind(tid.to_string())
        .bind(tenant_id.to_string())
        .fetch_one(pool)
        .await?;
    token(r)
}

pub async fn revoke(tx: &mut AuditedTx, tid: ScimTokenId) -> Result<()> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("UPDATE scim_tokens SET revoked_at = now() WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL RETURNING org_id")
            .bind(tid.to_string())
            .bind(tx.ctx().tenant_id.to_string())
            .fetch_optional(tx.conn())
            .await?;
    let Some((org,)) = row else { return Err(StoreError::NotFound) };
    let org: Option<OrgId> = org.as_deref().map(id).transpose()?;
    tx.record(Event::new(EventType::ScimTokenRevoked).resource(tid).org_opt(org));
    Ok(())
}

/// Resolves a presented SCIM bearer token within a tenant.
pub async fn authenticate(pool: &PgPool, tenant_id: TenantId, plaintext: &str) -> Result<Option<ScimToken>> {
    let hash = hash_secret(plaintext);
    let r: Option<Row> = sqlx::query_as(
        "UPDATE scim_tokens SET last_used_at = now()
          WHERE token_hash = $1 AND tenant_id = $2 AND revoked_at IS NULL
          RETURNING id, org_id, name, last_used_at, revoked_at, created_at",
    )
    .bind(&hash[..])
    .bind(tenant_id.to_string())
    .fetch_optional(pool)
    .await?;
    r.map(token).transpose()
}

pub async fn user_external_id(pool: &PgPool, user_id: UserId) -> Result<Option<String>> {
    let r: Option<(Option<String>,)> = sqlx::query_as("SELECT external_id FROM users WHERE id = $1").bind(user_id.to_string()).fetch_optional(pool).await?;
    Ok(r.and_then(|(e,)| e))
}

pub async fn set_user_external_id(conn: &mut PgConnection, user_id: UserId, external_id: Option<&str>) -> Result<()> {
    sqlx::query("UPDATE users SET external_id = $2, updated_at = now() WHERE id = $1").bind(user_id.to_string()).bind(external_id).execute(conn).await?;
    Ok(())
}
