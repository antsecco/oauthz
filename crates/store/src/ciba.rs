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
    /// Whether the user is already asked once this commits (Actions);
    /// otherwise [`announce`] opens it after delivery.
    pub announced: bool,
    pub expires_at: OffsetDateTime,
}

/// Stores a request and records `user.ciba_requested` (with `data`, which
/// Actions deliver to webhooks) against the user, unless the app already
/// has `max_pending` undecided requests for them: then `false`, nothing
/// stored.
pub async fn create(tx: &mut AuditedTx, r: &NewRequest<'_>, max_pending: i64, data: Value) -> Result<bool> {
    let tenant_id = tx.ctx().tenant_id;
    // Concurrent requests for the same user and app wait here until this
    // transaction ends, so the count below cannot be raced (there may be no
    // row yet to lock).
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("ciba:{tenant_id}:{}:{}", r.user_id, r.app_id))
        .execute(tx.conn())
        .await?;
    let (n,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM ciba_requests WHERE tenant_id = $1 AND user_id = $2 AND app_id = $3 AND status = 'pending' AND expires_at > now()",
    )
    .bind(tenant_id.to_string())
    .bind(r.user_id.to_string())
    .bind(r.app_id)
    .fetch_one(tx.conn())
    .await?;
    if n >= max_pending {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO ciba_requests (id, tenant_id, app_id, auth_req_id_hash, user_id, scopes, org_id, binding_message, interval_secs, ping_sealed, announced, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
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
    .bind(r.announced)
    .bind(r.expires_at)
    .execute(tx.conn())
    .await?;
    tx.record(Event::new(EventType::CibaRequested).resource(r.user_id).org_opt(r.org_id.and_then(|o| o.parse().ok())).data(data));
    Ok(true)
}

/// Opens a request to the user's answer once they were told about it;
/// `false` if it is no longer pending. Until then neither the link nor a
/// guessed or leaked handle can answer it, so a request whose delivery
/// failed stays unusable even if withdrawing it fails too. Not audited:
/// `user.ciba_requested` is the record.
pub async fn announce(pool: &PgPool, tenant_id: TenantId, id: &str) -> Result<bool> {
    let r = sqlx::query("UPDATE ciba_requests SET announced = true WHERE tenant_id = $1 AND id = $2 AND status = 'pending' AND expires_at > clock_timestamp()")
        .bind(tenant_id.to_string())
        .bind(id)
        .execute(pool)
        .await?;
    Ok(r.rows_affected() == 1)
}

/// Removes a request the user could not be told about. Not audited: it was
/// never usable, and its `user.ciba_requested` event stays as the record.
/// An open request (which may have been answered) is never removed.
pub async fn withdraw(pool: &PgPool, tenant_id: TenantId, id: &str) -> Result<()> {
    sqlx::query("DELETE FROM ciba_requests WHERE tenant_id = $1 AND id = $2 AND NOT announced").bind(tenant_id.to_string()).bind(id).execute(pool).await?;
    Ok(())
}

/// An undecided, unexpired, announced request by its approval handle.
pub async fn pending(pool: &PgPool, tenant_id: TenantId, id: &str) -> Result<Option<CibaRequest>> {
    // Only the code-defined column list is interpolated; values are bound.
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM ciba_requests WHERE tenant_id = $1 AND id = $2 AND status = 'pending' AND announced AND expires_at > now()"
    )))
    .bind(tenant_id.to_string())
    .bind(id)
    .fetch_optional(pool)
    .await?)
}

/// The user's decision; `false` if the request is no longer pending.
/// Expiry is read from the clock, not `now()` (the transaction's start), so
/// an answer that waited on the row's lock past expiry is refused.
pub async fn decide(conn: &mut PgConnection, tenant_id: TenantId, id: &str, d: &Decision<'_>) -> Result<bool> {
    let r = sqlx::query(
        "UPDATE ciba_requests SET status = $3, session_id = $4, auth_time = $5, amr = $6
          WHERE tenant_id = $1 AND id = $2 AND user_id = $7 AND status = 'pending' AND announced AND expires_at > clock_timestamp()",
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
    // Only the code-defined column list is interpolated; values are bound.
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM ciba_requests WHERE tenant_id = $1 AND auth_req_id_hash = $2 FOR UPDATE")))
        .bind(tenant_id.to_string())
        .bind(auth_req_id_hash.as_slice())
        .fetch_optional(conn)
        .await?)
}

/// Records a poll of a pending request and tells whether it came sooner
/// than the interval allows: then the interval also widens by 5 seconds
/// (CIBA §11, as RFC 8628 §3.5). The check and the update hold the row
/// lock together, so of two concurrent polls the second is the early one.
/// Not audited, like the device grant's polls.
pub async fn polled(pool: &PgPool, tenant_id: TenantId, id: &str) -> Result<bool> {
    let mut tx = pool.begin().await?;
    let (early,): (bool,) = sqlx::query_as(
        "SELECT COALESCE(last_polled_at + make_interval(secs => interval_secs) > now(), false) FROM ciba_requests
          WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(tenant_id.to_string())
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE ciba_requests SET last_polled_at = now(), interval_secs = interval_secs + CASE WHEN $3 THEN 5 ELSE 0 END WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id.to_string())
    .bind(id)
    .bind(early)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(early)
}

pub async fn consume(conn: &mut PgConnection, tenant_id: TenantId, id: &str) -> Result<()> {
    sqlx::query("UPDATE ciba_requests SET status = 'consumed' WHERE tenant_id = $1 AND id = $2").bind(tenant_id.to_string()).bind(id).execute(conn).await?;
    Ok(())
}
