//! OAuth/OIDC runtime state: browser sessions, login flows, authorization
//! codes, refresh-token families and revoked access tokens.
//!
//! Durable security state changes (sessions, codes, refresh tokens) are
//! written on a connection the caller owns, normally an [`crate::AuditedTx`]
//! so issuance and revocation are audited atomically. Login flows are
//! short-lived UI state and are written directly.

use oauthz_domain::AuthEvent;
use oauthz_zid::{FlowId, SessionId, TenantId, UserId};
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use crate::error::{Result, StoreError, id};

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Session {
    pub id: SessionId,
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub auth_events: Vec<AuthEvent>,
    pub expires_at: OffsetDateTime,
}

type SessionRow = (String, String, String, sqlx::types::Json<Vec<AuthEvent>>, OffsetDateTime);

fn session(r: SessionRow) -> Result<Session> {
    Ok(Session { id: id(&r.0)?, tenant_id: id(&r.1)?, user_id: id(&r.2)?, auth_events: r.3.0, expires_at: r.4 })
}

const SESSION_COLS: &str = "id, tenant_id, user_id, auth_events, expires_at";
const SESSION_LIVE: &str = "revoked_at IS NULL AND expires_at > now()";

pub struct NewSession<'a> {
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub token_hash: &'a [u8; 32],
    pub auth_events: &'a [AuthEvent],
    pub ip: Option<std::net::IpAddr>,
    pub user_agent: Option<&'a str>,
    pub expires_at: OffsetDateTime,
}

pub async fn create_session(conn: &mut PgConnection, n: NewSession<'_>) -> Result<SessionId> {
    let sid = SessionId::generate();
    sqlx::query(
        "INSERT INTO sessions (id, tenant_id, user_id, token_hash, auth_events, ip, user_agent, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(sid.to_string())
    .bind(n.tenant_id.to_string())
    .bind(n.user_id.to_string())
    .bind(n.token_hash.as_slice())
    .bind(sqlx::types::Json(n.auth_events))
    .bind(n.ip.map(ipnet::IpNet::from))
    .bind(n.user_agent)
    .bind(n.expires_at)
    .execute(conn)
    .await?;
    Ok(sid)
}

/// A live session of this tenant by cookie token hash.
pub async fn session_by_token(pool: &PgPool, tenant_id: TenantId, hash: &[u8; 32]) -> Result<Option<Session>> {
    let r: Option<SessionRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE sessions SET last_seen_at = now() WHERE token_hash = $1 AND tenant_id = $2 AND {SESSION_LIVE}
         RETURNING {SESSION_COLS}"
    )))
    .bind(hash.as_slice())
    .bind(tenant_id.to_string())
    .fetch_optional(pool)
    .await?;
    r.map(session).transpose()
}

/// A live session by id.
pub async fn live_session(conn: &mut PgConnection, tenant_id: TenantId, sid: SessionId) -> Result<Option<Session>> {
    let r: Option<SessionRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {SESSION_COLS} FROM sessions WHERE id = $1 AND tenant_id = $2 AND {SESSION_LIVE}"
    )))
    .bind(sid.to_string())
    .bind(tenant_id.to_string())
    .fetch_optional(conn)
    .await?;
    r.map(session).transpose()
}

/// Ends a session and revokes every refresh token bound to it.
pub async fn revoke_session(conn: &mut PgConnection, tenant_id: TenantId, sid: SessionId) -> Result<bool> {
    let n = sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL")
        .bind(sid.to_string())
        .bind(tenant_id.to_string())
        .execute(&mut *conn)
        .await?
        .rows_affected();
    sqlx::query("UPDATE refresh_tokens SET revoked_at = now() WHERE session_id = $1 AND revoked_at IS NULL")
        .bind(sid.to_string())
        .execute(conn)
        .await?;
    Ok(n > 0)
}

// ---------------------------------------------------------------------------
// Login flows
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Flow {
    pub id: FlowId,
    pub tenant_id: TenantId,
    pub binding_hash: [u8; 32],
    pub request: Value,
    pub attempts: i32,
    pub completed: bool,
    pub expired: bool,
}

pub async fn create_flow(
    pool: &PgPool,
    tenant_id: TenantId,
    org_id: Option<String>,
    binding_hash: &[u8; 32],
    request: &Value,
    ttl_secs: i64,
) -> Result<FlowId> {
    let fid = FlowId::generate();
    sqlx::query(
        "INSERT INTO login_flows (id, tenant_id, org_id, binding_hash, request, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))",
    )
    .bind(fid.to_string())
    .bind(tenant_id.to_string())
    .bind(org_id)
    .bind(binding_hash.as_slice())
    .bind(request)
    .bind(ttl_secs as f64)
    .execute(pool)
    .await?;
    Ok(fid)
}

pub async fn get_flow(pool: &PgPool, tenant_id: TenantId, fid: FlowId) -> Result<Flow> {
    let (fid_s, tid, binding, request, attempts, completed, expired): (String, String, Vec<u8>, Value, i32, bool, bool) =
        sqlx::query_as(
            "SELECT id, tenant_id, binding_hash, request, attempts, completed_at IS NOT NULL, expires_at <= now()
               FROM login_flows WHERE id = $1 AND tenant_id = $2",
        )
        .bind(fid.to_string())
        .bind(tenant_id.to_string())
        .fetch_one(pool)
        .await?;
    Ok(Flow {
        id: id(&fid_s)?,
        tenant_id: id(&tid)?,
        binding_hash: binding.try_into().map_err(|_| StoreError::Corrupt("binding hash".into()))?,
        request,
        attempts,
        completed,
        expired,
    })
}

/// Counts a credential attempt against the flow; returns the new count.
pub async fn flow_attempt(pool: &PgPool, fid: FlowId) -> Result<i32> {
    let (n,): (i32,) = sqlx::query_as("UPDATE login_flows SET attempts = attempts + 1 WHERE id = $1 RETURNING attempts")
        .bind(fid.to_string())
        .fetch_one(pool)
        .await?;
    Ok(n)
}

/// Marks the flow completed; false if it already was (single use).
pub async fn complete_flow(conn: &mut PgConnection, fid: FlowId) -> Result<bool> {
    let n = sqlx::query(
        "UPDATE login_flows SET completed_at = now() WHERE id = $1 AND completed_at IS NULL AND expires_at > now()",
    )
    .bind(fid.to_string())
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n > 0)
}

// ---------------------------------------------------------------------------
// Authorization codes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Code {
    pub app_id: String,
    pub user_id: String,
    pub session_id: String,
    pub org_id: Option<String>,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub nonce: Option<String>,
    pub code_challenge: String,
    pub auth_time: OffsetDateTime,
    pub amr: Vec<String>,
    pub expires_at: OffsetDateTime,
    pub consumed_at: Option<OffsetDateTime>,
    pub family_id: Option<String>,
    pub access_jti: Option<String>,
}

pub async fn insert_code(conn: &mut PgConnection, tenant_id: TenantId, hash: &[u8; 32], c: &Code) -> Result<()> {
    sqlx::query(
        "INSERT INTO authorization_codes (code_hash, tenant_id, app_id, user_id, session_id, org_id, redirect_uri,
                scopes, nonce, code_challenge, auth_time, amr, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(hash.as_slice())
    .bind(tenant_id.to_string())
    .bind(&c.app_id)
    .bind(&c.user_id)
    .bind(&c.session_id)
    .bind(&c.org_id)
    .bind(&c.redirect_uri)
    .bind(&c.scopes)
    .bind(&c.nonce)
    .bind(&c.code_challenge)
    .bind(c.auth_time)
    .bind(&c.amr)
    .bind(c.expires_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Loads and row-locks a code (concurrent redemptions serialize here).
pub async fn lock_code(conn: &mut PgConnection, tenant_id: TenantId, hash: &[u8; 32]) -> Result<Option<Code>> {
    Ok(sqlx::query_as(
        "SELECT app_id, user_id, session_id, org_id, redirect_uri, scopes, nonce, code_challenge, auth_time, amr,
                expires_at, consumed_at, family_id, access_jti
           FROM authorization_codes WHERE code_hash = $1 AND tenant_id = $2 FOR UPDATE",
    )
    .bind(hash.as_slice())
    .bind(tenant_id.to_string())
    .fetch_optional(conn)
    .await?)
}

pub async fn consume_code(conn: &mut PgConnection, hash: &[u8; 32], family_id: Option<&str>, access_jti: &str) -> Result<()> {
    sqlx::query("UPDATE authorization_codes SET consumed_at = now(), family_id = $2, access_jti = $3 WHERE code_hash = $1")
        .bind(hash.as_slice())
        .bind(family_id)
        .bind(access_jti)
        .execute(conn)
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Refresh tokens
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Refresh {
    pub family_id: String,
    pub app_id: String,
    pub subject_type: String,
    pub subject_id: String,
    pub session_id: Option<String>,
    pub org_id: Option<String>,
    pub scopes: Vec<String>,
    pub auth_time: Option<OffsetDateTime>,
    pub amr: Vec<String>,
    pub used_at: Option<OffsetDateTime>,
    pub revoked_at: Option<OffsetDateTime>,
    pub expires_at: OffsetDateTime,
}

pub async fn insert_refresh(conn: &mut PgConnection, tenant_id: TenantId, hash: &[u8; 32], r: &Refresh) -> Result<()> {
    sqlx::query(
        "INSERT INTO refresh_tokens (token_hash, tenant_id, family_id, app_id, subject_type, subject_id, session_id,
                org_id, scopes, auth_time, amr, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(hash.as_slice())
    .bind(tenant_id.to_string())
    .bind(&r.family_id)
    .bind(&r.app_id)
    .bind(&r.subject_type)
    .bind(&r.subject_id)
    .bind(&r.session_id)
    .bind(&r.org_id)
    .bind(&r.scopes)
    .bind(r.auth_time)
    .bind(&r.amr)
    .bind(r.expires_at)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn lock_refresh(conn: &mut PgConnection, tenant_id: TenantId, hash: &[u8; 32]) -> Result<Option<Refresh>> {
    Ok(sqlx::query_as(
        "SELECT family_id, app_id, subject_type, subject_id, session_id, org_id, scopes, auth_time, amr, used_at,
                revoked_at, expires_at
           FROM refresh_tokens WHERE token_hash = $1 AND tenant_id = $2 FOR UPDATE",
    )
    .bind(hash.as_slice())
    .bind(tenant_id.to_string())
    .fetch_optional(conn)
    .await?)
}

pub async fn mark_refresh_used(conn: &mut PgConnection, hash: &[u8; 32]) -> Result<()> {
    sqlx::query("UPDATE refresh_tokens SET used_at = now() WHERE token_hash = $1")
        .bind(hash.as_slice())
        .execute(conn)
        .await?;
    Ok(())
}

/// Revokes every token of a rotation family; returns how many were live.
pub async fn revoke_family(conn: &mut PgConnection, tenant_id: TenantId, family_id: &str) -> Result<u64> {
    Ok(sqlx::query("UPDATE refresh_tokens SET revoked_at = now() WHERE tenant_id = $1 AND family_id = $2 AND revoked_at IS NULL")
        .bind(tenant_id.to_string())
        .bind(family_id)
        .execute(conn)
        .await?
        .rows_affected())
}

// ---------------------------------------------------------------------------
// Access token revocation (JWT ids)
// ---------------------------------------------------------------------------

pub async fn revoke_jti(conn: &mut PgConnection, tenant_id: TenantId, jti: &str, expires_at: OffsetDateTime) -> Result<()> {
    sqlx::query("INSERT INTO revoked_tokens (jti, tenant_id, expires_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
        .bind(jti)
        .bind(tenant_id.to_string())
        .bind(expires_at)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn is_jti_revoked(pool: &PgPool, tenant_id: TenantId, jti: &str) -> Result<bool> {
    let r: Option<(i32,)> = sqlx::query_as("SELECT 1 FROM revoked_tokens WHERE jti = $1 AND tenant_id = $2")
        .bind(jti)
        .bind(tenant_id.to_string())
        .fetch_optional(pool)
        .await?;
    Ok(r.is_some())
}

/// Deletes expired codes, flows and revocation entries.
pub async fn purge_expired(pool: &PgPool) -> Result<u64> {
    let mut n = 0;
    for q in [
        "DELETE FROM authorization_codes WHERE expires_at < now() - interval '1 day'",
        "DELETE FROM login_flows WHERE expires_at < now() - interval '1 day'",
        "DELETE FROM revoked_tokens WHERE expires_at < now()",
        "DELETE FROM refresh_tokens WHERE expires_at < now() - interval '1 day'",
    ] {
        n += sqlx::query(q).execute(pool).await?.rows_affected();
    }
    Ok(n)
}
