//! Client-initiated backchannel authentication requests (OpenID Connect
//! CIBA Core 1.0): a client asks for a named user's approval, the user
//! decides on the hosted UI, and the client collects tokens with the
//! request's `auth_req_id` (stored hashed).

use oauthz_domain::crypto::Sealer;
use oauthz_zid::{TenantId, UserId};
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use crate::error::Result;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Request {
    pub id: String,
    pub app_id: String,
    pub user_id: String,
    pub scopes: Vec<String>,
    pub org_id: Option<String>,
    pub binding_message: Option<String>,
    pub ping_sealed: Option<Vec<u8>>,
    pub status: String,
    pub session_id: Option<String>,
    pub auth_time: Option<OffsetDateTime>,
    pub amr: Vec<String>,
    pub interval_secs: i32,
    pub last_polled_at: Option<OffsetDateTime>,
    pub expires_at: OffsetDateTime,
}

const COLS: &str = "id, app_id, user_id, scopes, org_id, binding_message, ping_sealed, status, session_id, auth_time, amr, \
                    interval_secs, last_polled_at, expires_at";

/// The master-key context the ping callback's details are sealed under.
pub fn seal_context(id: &str) -> String {
    format!("backchannel_request:{id}")
}

/// What a ping callback needs (CIBA §10.2): the request's handle and the
/// client's bearer token for its notification endpoint.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Ping {
    pub auth_req_id: String,
    pub client_notification_token: String,
}

/// Opens a request's sealed ping details.
pub fn ping(sealer: &Sealer, r: &Request) -> Result<Option<Ping>> {
    let Some(sealed) = &r.ping_sealed else { return Ok(None) };
    let plain = sealer.open(&seal_context(&r.id), sealed)?;
    Ok(Some(serde_json::from_slice(&plain).map_err(|e| crate::StoreError::Corrupt(format!("backchannel request {}: {e}", r.id)))?))
}

pub struct NewRequest<'a> {
    pub app_id: &'a str,
    pub auth_req_id_hash: &'a [u8; 32],
    pub user_id: UserId,
    pub scopes: &'a [String],
    pub org_id: Option<&'a str>,
    pub binding_message: Option<&'a str>,
    /// Ping mode: what the callback needs.
    pub ping: Option<&'a Ping>,
    pub interval_secs: i32,
    pub expires_at: OffsetDateTime,
}

/// Stores a request; returns its id (the approval link names it).
pub async fn create(conn: &mut PgConnection, sealer: &Sealer, tenant_id: TenantId, r: &NewRequest<'_>) -> Result<String> {
    // Only the user the request names may open it, so the id needs no secrecy.
    let id = uuid::Uuid::now_v7().to_string();
    let sealed = r.ping.map(|p| sealer.seal(&seal_context(&id), &serde_json::to_vec(p).unwrap_or_default()));
    sqlx::query(
        "INSERT INTO backchannel_requests (id, tenant_id, app_id, auth_req_id_hash, user_id, scopes, org_id, binding_message,
                                           ping_sealed, interval_secs, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(&id)
    .bind(tenant_id.to_string())
    .bind(r.app_id)
    .bind(r.auth_req_id_hash.as_slice())
    .bind(r.user_id.to_string())
    .bind(r.scopes)
    .bind(r.org_id)
    .bind(r.binding_message)
    .bind(sealed)
    .bind(r.interval_secs)
    .bind(r.expires_at)
    .execute(conn)
    .await?;
    Ok(id)
}

/// A pending, unexpired request addressed to `user_id`.
pub async fn pending(pool: &PgPool, tenant_id: TenantId, id: &str, user_id: UserId) -> Result<Option<Request>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM backchannel_requests
          WHERE tenant_id = $1 AND id = $2 AND user_id = $3 AND status = 'pending' AND expires_at > now()"
    )))
    .bind(tenant_id.to_string())
    .bind(id)
    .bind(user_id.to_string())
    .fetch_optional(pool)
    .await?)
}

/// The user's decision. `false` if the request is no longer pending.
pub struct Decision<'a> {
    pub approve: bool,
    pub session_id: &'a str,
    pub auth_time: OffsetDateTime,
    pub amr: &'a [String],
}

pub async fn decide(conn: &mut PgConnection, tenant_id: TenantId, id: &str, user_id: UserId, d: &Decision<'_>) -> Result<bool> {
    let r = sqlx::query(
        "UPDATE backchannel_requests SET status = $4, session_id = $5, auth_time = $6, amr = $7
          WHERE tenant_id = $1 AND id = $2 AND user_id = $3 AND status = 'pending' AND expires_at > now()",
    )
    .bind(tenant_id.to_string())
    .bind(id)
    .bind(user_id.to_string())
    .bind(if d.approve { "approved" } else { "denied" })
    .bind(d.session_id)
    .bind(d.auth_time)
    .bind(d.amr)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Loads and row-locks a request for the token endpoint.
pub async fn lock(conn: &mut PgConnection, tenant_id: TenantId, auth_req_id_hash: &[u8; 32]) -> Result<Option<Request>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM backchannel_requests WHERE tenant_id = $1 AND auth_req_id_hash = $2 FOR UPDATE")))
        .bind(tenant_id.to_string())
        .bind(auth_req_id_hash.as_slice())
        .fetch_optional(conn)
        .await?)
}

/// Records a poll; `slow_down` also widens the interval by 5 seconds
/// (CIBA §11, as RFC 8628 §3.5).
pub async fn polled(conn: &mut PgConnection, id: &str, slow_down: bool) -> Result<()> {
    sqlx::query("UPDATE backchannel_requests SET last_polled_at = now(), interval_secs = interval_secs + CASE WHEN $2 THEN 5 ELSE 0 END WHERE id = $1")
        .bind(id)
        .bind(slow_down)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn consume(conn: &mut PgConnection, id: &str) -> Result<()> {
    sqlx::query("UPDATE backchannel_requests SET status = 'consumed' WHERE id = $1").bind(id).execute(conn).await?;
    Ok(())
}
