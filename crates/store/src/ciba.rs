//! Client-initiated backchannel authentication requests (OpenID CIBA Core 1.0).
//!
//! An app names a user at the backchannel authentication endpoint; the user
//! approves or denies on the hosted UI; the app then redeems its
//! `auth_req_id` (stored hashed) at the token endpoint.

use oauthz_zid::{TenantId, UserId};
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use crate::audit::{AuditedTx, Event, EventType};
use crate::device::Decision;
use crate::error::Result;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CibaRequest {
    /// The handle in the approval link (not a credential: approving needs
    /// the named user's session).
    pub id: String,
    pub app_id: String,
    pub user_id: String,
    pub scopes: Vec<String>,
    pub org_id: Option<String>,
    pub binding_message: Option<String>,
    pub status: String,
    pub session_id: Option<String>,
    pub auth_time: Option<OffsetDateTime>,
    pub amr: Vec<String>,
    pub interval_secs: i32,
    pub last_polled_at: Option<OffsetDateTime>,
    /// Ping clients: the auth_req_id and notification token, sealed.
    pub ping_sealed: Option<Vec<u8>>,
    pub expires_at: OffsetDateTime,
}

const COLS: &str = "id, app_id, user_id, scopes, org_id, binding_message, status, session_id, auth_time, amr, interval_secs, \
                    last_polled_at, ping_sealed, expires_at";

pub struct NewRequest<'a> {
    pub id: &'a str,
    pub app_id: &'a str,
    pub auth_req_id_hash: &'a [u8; 32],
    pub user_id: UserId,
    pub scopes: &'a [String],
    pub org_id: Option<&'a str>,
    pub binding_message: Option<&'a str>,
    pub interval_secs: i32,
    pub ping_sealed: Option<&'a [u8]>,
    pub expires_at: OffsetDateTime,
}

/// Stores a request and records `user.ciba_requested` (with `data`, which
/// Actions deliver to webhooks) against the user.
pub async fn create(tx: &mut AuditedTx, r: &NewRequest<'_>, data: Value) -> Result<()> {
    let tenant_id = tx.ctx().tenant_id;
    sqlx::query(
        "INSERT INTO ciba_requests (id, tenant_id, app_id, auth_req_id_hash, user_id, scopes, org_id, binding_message, interval_secs, ping_sealed, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(r.id)
    .bind(tenant_id.to_string())
    .bind(r.app_id)
    .bind(r.auth_req_id_hash.as_slice())
    .bind(r.user_id.to_string())
    .bind(r.scopes)
    .bind(r.org_id)
    .bind(r.binding_message)
    .bind(r.interval_secs)
    .bind(r.ping_sealed)
    .bind(r.expires_at)
    .execute(tx.conn())
    .await?;
    tx.record(Event::new(EventType::CibaRequested).resource(r.user_id).data(data));
    Ok(())
}

/// How many undecided, unexpired requests `app_id` has for `user_id`.
pub async fn pending_count(pool: &PgPool, tenant_id: TenantId, user_id: &str, app_id: &str) -> Result<i64> {
    let (n,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM ciba_requests WHERE tenant_id = $1 AND user_id = $2 AND app_id = $3 AND status = 'pending' AND expires_at > now()",
    )
    .bind(tenant_id.to_string())
    .bind(user_id)
    .bind(app_id)
    .fetch_one(pool)
    .await?;
    Ok(n)
}

/// An undecided, unexpired request by its approval handle.
pub async fn pending(pool: &PgPool, tenant_id: TenantId, id: &str) -> Result<Option<CibaRequest>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM ciba_requests WHERE tenant_id = $1 AND id = $2 AND status = 'pending' AND expires_at > now()"
    )))
    .bind(tenant_id.to_string())
    .bind(id)
    .fetch_optional(pool)
    .await?)
}

/// The user's decision; `false` if the request is no longer pending.
pub async fn decide(conn: &mut PgConnection, tenant_id: TenantId, id: &str, d: &Decision<'_>) -> Result<bool> {
    let r = sqlx::query(
        "UPDATE ciba_requests SET status = $3, session_id = $4, auth_time = $5, amr = $6
          WHERE tenant_id = $1 AND id = $2 AND user_id = $7 AND status = 'pending' AND expires_at > now()",
    )
    .bind(tenant_id.to_string())
    .bind(id)
    .bind(if d.approve { "approved" } else { "denied" })
    .bind(d.session_id)
    .bind(d.auth_time)
    .bind(d.amr)
    .bind(d.user_id)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Loads and row-locks a request by its `auth_req_id` for redemption.
pub async fn lock(conn: &mut PgConnection, tenant_id: TenantId, auth_req_id_hash: &[u8; 32]) -> Result<Option<CibaRequest>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM ciba_requests WHERE tenant_id = $1 AND auth_req_id_hash = $2 FOR UPDATE")))
        .bind(tenant_id.to_string())
        .bind(auth_req_id_hash.as_slice())
        .fetch_optional(conn)
        .await?)
}

/// Records a poll; `slow_down` also widens the interval by 5 seconds
/// (CIBA §11, as RFC 8628 §3.5).
pub async fn polled(conn: &mut PgConnection, id: &str, slow_down: bool) -> Result<()> {
    sqlx::query("UPDATE ciba_requests SET last_polled_at = now(), interval_secs = interval_secs + CASE WHEN $2 THEN 5 ELSE 0 END WHERE id = $1")
        .bind(id)
        .bind(slow_down)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn consume(conn: &mut PgConnection, id: &str) -> Result<()> {
    sqlx::query("UPDATE ciba_requests SET status = 'consumed' WHERE id = $1").bind(id).execute(conn).await?;
    Ok(())
}
