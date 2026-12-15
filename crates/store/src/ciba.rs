//! Client-initiated backchannel authentication requests (OpenID Connect
//! CIBA Core 1.0): a client asks for a named user's approval, the user
//! decides on the hosted UI, and the client collects tokens with the
//! request's `auth_req_id` (stored hashed).

use oauthz_domain::crypto::Sealer;
use oauthz_zid::{TenantId, UserId};
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use crate::error::Result;

#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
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

/// What a ping callback needs (CIBA §10.2): the request's handle, the
/// client's bearer token for its notification endpoint, and that endpoint
/// as it was when the request was made.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Ping {
    pub auth_req_id: String,
    pub client_notification_token: String,
    /// The token was given for this endpoint: it is sent nowhere else. A
    /// request stored before the endpoint was kept has none, and is not
    /// pinged.
    #[serde(default)]
    pub endpoint: Option<String>,
}

/// Opens a request's sealed ping details.
pub fn ping(sealer: &Sealer, r: &Request) -> Result<Option<Ping>> {
    let Some(sealed) = &r.ping_sealed else { return Ok(None) };
    let plain = sealer.open(&seal_context(&r.id), sealed)?;
    Ok(Some(serde_json::from_slice(&plain).map_err(|e| crate::StoreError::Corrupt(format!("backchannel request {}: {e}", r.id)))?))
}

pub struct NewRequest<'a> {
    /// Chosen by the caller, which sends the approval link (naming it)
    /// before it stores the request. Only the user the request names may
    /// open it, so the id needs no secrecy.
    pub id: &'a str,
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

/// Stores a request.
pub async fn create(conn: &mut PgConnection, sealer: &Sealer, tenant_id: TenantId, r: &NewRequest<'_>) -> Result<()> {
    let sealed = r.ping.map(|p| sealer.seal(&seal_context(r.id), &serde_json::to_vec(p).unwrap_or_default()));
    sqlx::query(
        "INSERT INTO backchannel_requests (id, tenant_id, app_id, auth_req_id_hash, user_id, scopes, org_id, binding_message,
                                           ping_sealed, interval_secs, expires_at)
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
    .bind(sealed)
    .bind(r.interval_secs)
    .bind(r.expires_at)
    .execute(conn)
    .await?;
    Ok(())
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

/// Expiry is checked against the clock (`clock_timestamp()`), not the
/// transaction's start (`now()`), once the row is locked: the lock may wait
/// for the token endpoint's.
pub async fn decide(conn: &mut PgConnection, tenant_id: TenantId, id: &str, user_id: UserId, d: &Decision<'_>) -> Result<bool> {
    // Lock first, so the expiry below is checked once any wait for the row
    // is over (an update that waited on a lock holder that then rolled back
    // would not check its condition again).
    sqlx::query("SELECT 1 FROM backchannel_requests WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
        .bind(tenant_id.to_string())
        .bind(id)
        .execute(&mut *conn)
        .await?;
    let r = sqlx::query(
        "UPDATE backchannel_requests SET status = $4, session_id = $5, auth_time = $6, amr = $7
          WHERE tenant_id = $1 AND id = $2 AND user_id = $3 AND status = 'pending' AND expires_at > clock_timestamp()",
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

/// Reads a request by its `auth_req_id` without locking it: polls need no
/// lock, and a redemption locks it with [`lock`] and goes on only if it is
/// unchanged.
pub async fn get(pool: &PgPool, tenant_id: TenantId, auth_req_id_hash: &[u8; 32]) -> Result<Option<Request>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM backchannel_requests WHERE tenant_id = $1 AND auth_req_id_hash = $2")))
        .bind(tenant_id.to_string())
        .bind(auth_req_id_hash.as_slice())
        .fetch_optional(pool)
        .await?)
}

/// Loads and row-locks a request for redemption.
pub async fn lock(conn: &mut PgConnection, tenant_id: TenantId, auth_req_id_hash: &[u8; 32]) -> Result<Option<Request>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM backchannel_requests WHERE tenant_id = $1 AND auth_req_id_hash = $2 FOR UPDATE")))
        .bind(tenant_id.to_string())
        .bind(auth_req_id_hash.as_slice())
        .fetch_optional(conn)
        .await?)
}

/// Records a poll and says whether it came too early, which also widens
/// the interval by 5 seconds (RFC 8628 §3.5; CIBA §11 likewise). The row is
/// locked and read again first, so a concurrent poll's update counts. A
/// request decided meanwhile is not touched (`false`: the next poll sees the
/// decision).
pub async fn polled(conn: &mut PgConnection, id: &str) -> Result<bool> {
    let early: Option<bool> = sqlx::query_scalar(
        "WITH r AS (SELECT id, last_polled_at + make_interval(secs => interval_secs) > clock_timestamp() AS early
                      FROM backchannel_requests WHERE id = $1 AND status = 'pending' FOR UPDATE)
         UPDATE backchannel_requests t SET last_polled_at = clock_timestamp(), interval_secs = t.interval_secs + CASE WHEN r.early THEN 5 ELSE 0 END
           FROM r WHERE t.id = r.id
         RETURNING COALESCE(r.early, false)",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?;
    Ok(early.unwrap_or(false))
}

pub async fn consume(conn: &mut PgConnection, id: &str) -> Result<()> {
    sqlx::query("UPDATE backchannel_requests SET status = 'consumed' WHERE id = $1").bind(id).execute(conn).await?;
    Ok(())
}
