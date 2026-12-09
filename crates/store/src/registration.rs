//! Dynamic client registration (RFC 7591/7592). An initial access token lets
//! its holder register apps in one project; each registered app gets a
//! registration access token that reads, replaces or deletes it.

use oauthz_domain::token::{NewSecret, SecretKind, generate_secret, hash_secret, verify_secret};
use oauthz_zid::{AppId, ProjectId, RegistrationTokenId, TenantId};
use serde::Serialize;
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use crate::audit::{AuditedTx, Event, EventType};
use crate::error::{Result, StoreError, id};

#[derive(Debug, Clone, Serialize)]
pub struct RegistrationToken {
    pub id: RegistrationTokenId,
    pub project_id: ProjectId,
    pub name: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    pub max_uses: Option<i32>,
    pub uses: i32,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

type Row = (String, String, String, Option<OffsetDateTime>, Option<i32>, i32, Option<OffsetDateTime>, Option<OffsetDateTime>, OffsetDateTime);

const COLS: &str = "id, project_id, name, expires_at, max_uses, uses, last_used_at, revoked_at, created_at";

fn token(r: Row) -> Result<RegistrationToken> {
    Ok(RegistrationToken {
        id: id(&r.0)?,
        project_id: id(&r.1)?,
        name: r.2,
        expires_at: r.3,
        max_uses: r.4,
        uses: r.5,
        last_used_at: r.6,
        revoked_at: r.7,
        created_at: r.8,
    })
}

/// Creates an initial access token for `project_id`; returns it with the
/// plaintext (shown once, stored hashed).
pub async fn create(
    tx: &mut AuditedTx,
    project_id: ProjectId,
    name: &str,
    expires_at: Option<OffsetDateTime>,
    max_uses: Option<i32>,
) -> Result<(RegistrationToken, NewSecret)> {
    if name.trim().is_empty() || name.len() > 200 {
        return Err(StoreError::Invalid("name must be 1-200 characters".into()));
    }
    if max_uses.is_some_and(|m| m < 1) {
        return Err(StoreError::Invalid("max_uses must be at least 1".into()));
    }
    let secret = generate_secret(SecretKind::Iat);
    let tid = RegistrationTokenId::generate();
    let created_by = tx.ctx().actor.id.map(|z| z.to_string());
    let r: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO registration_tokens (id, tenant_id, project_id, name, token_hash, expires_at, max_uses, created_by)
         SELECT $1, $2, p.id, $4, $5, $6, $7, $8 FROM projects p WHERE p.id = $3 AND p.tenant_id = $2
         RETURNING {COLS}"
    )))
    .bind(tid.to_string())
    .bind(tx.ctx().tenant_id.to_string())
    .bind(project_id.to_string())
    .bind(name)
    .bind(&secret.hash[..])
    .bind(expires_at)
    .bind(max_uses)
    .bind(created_by)
    .fetch_optional(tx.conn())
    .await?
    .ok_or(StoreError::NotFound)?;
    tx.record(Event::new(EventType::RegistrationTokenCreated).resource(tid).data(json!({
        "name": name, "project_id": project_id, "expires_at": expires_at.map(|e| e.unix_timestamp()), "max_uses": max_uses,
    })));
    Ok((token(r)?, secret))
}

pub async fn list(pool: &PgPool, tenant_id: TenantId, project_id: ProjectId) -> Result<Vec<RegistrationToken>> {
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM registration_tokens WHERE tenant_id = $1 AND project_id = $2 ORDER BY created_at DESC, id"
    )))
    .bind(tenant_id.to_string())
    .bind(project_id.to_string())
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(token).collect()
}

pub async fn get(pool: &PgPool, tenant_id: TenantId, tid: RegistrationTokenId) -> Result<RegistrationToken> {
    let r: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM registration_tokens WHERE id = $1 AND tenant_id = $2")))
        .bind(tid.to_string())
        .bind(tenant_id.to_string())
        .fetch_one(pool)
        .await?;
    token(r)
}

/// Revokes an initial access token. Apps it registered stay.
pub async fn revoke(tx: &mut AuditedTx, tid: RegistrationTokenId) -> Result<()> {
    let row: Option<(String,)> =
        sqlx::query_as("UPDATE registration_tokens SET revoked_at = now() WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL RETURNING project_id")
            .bind(tid.to_string())
            .bind(tx.ctx().tenant_id.to_string())
            .fetch_optional(tx.conn())
            .await?;
    let Some((project,)) = row else { return Err(StoreError::NotFound) };
    tx.record(Event::new(EventType::RegistrationTokenRevoked).resource(tid).data(json!({"project_id": project})));
    Ok(())
}

/// Spends one use of a presented initial access token: it must be live (not
/// revoked, not expired, uses left). Run it in the registering transaction
/// so that a refused registration gives the use back; the row lock also
/// serializes concurrent registrations against `max_uses`.
pub async fn consume(conn: &mut PgConnection, tenant_id: TenantId, plaintext: &str) -> Result<Option<RegistrationToken>> {
    let hash = hash_secret(plaintext);
    let r: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE registration_tokens SET uses = uses + 1, last_used_at = now()
          WHERE token_hash = $1 AND tenant_id = $2 AND revoked_at IS NULL
            AND (expires_at IS NULL OR expires_at > now()) AND (max_uses IS NULL OR uses < max_uses)
          RETURNING {COLS}"
    )))
    .bind(&hash[..])
    .bind(tenant_id.to_string())
    .fetch_optional(conn)
    .await?;
    r.map(token).transpose()
}

/// Marks `app_id` as registered with `with` and gives it a fresh
/// registration access token; returns the plaintext.
pub async fn issue_access_token(conn: &mut PgConnection, tenant_id: TenantId, app_id: AppId, with: RegistrationTokenId) -> Result<String> {
    let s = generate_secret(SecretKind::Rat);
    let done = sqlx::query("UPDATE apps SET registration_token_hash = $3, registered_with = $4 WHERE id = $1 AND tenant_id = $2")
        .bind(app_id.to_string())
        .bind(tenant_id.to_string())
        .bind(&s.hash[..])
        .bind(with.to_string())
        .execute(conn)
        .await?;
    if done.rows_affected() == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(s.plaintext)
}

/// Does `plaintext` manage `app_id`? Apps created in the console have no
/// registration access token and answer false.
pub async fn verify_access_token(pool: &PgPool, tenant_id: TenantId, app_id: AppId, plaintext: &str) -> Result<bool> {
    let r: Option<(Option<Vec<u8>>,)> = sqlx::query_as("SELECT registration_token_hash FROM apps WHERE id = $1 AND tenant_id = $2")
        .bind(app_id.to_string())
        .bind(tenant_id.to_string())
        .fetch_optional(pool)
        .await?;
    let stored = r.and_then(|(h,)| h).and_then(|h| <[u8; 32]>::try_from(h.as_slice()).ok());
    Ok(stored.is_some_and(|h| verify_secret(plaintext, &h)))
}
