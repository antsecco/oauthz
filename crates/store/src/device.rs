//! Device authorization grant (RFC 8628) and pushed authorization requests
//! (RFC 9126).

use oauthz_zid::TenantId;
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use crate::error::Result;

#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct DeviceCode {
    pub id: String,
    pub app_id: String,
    pub user_code: String,
    pub scopes: Vec<String>,
    pub org_id: Option<String>,
    pub status: String,
    pub user_id: Option<String>,
    pub session_id: Option<String>,
    pub auth_time: Option<OffsetDateTime>,
    pub amr: Vec<String>,
    pub interval_secs: i32,
    pub last_polled_at: Option<OffsetDateTime>,
    pub expires_at: OffsetDateTime,
}

const COLS: &str = "id, app_id, user_code, scopes, org_id, status, user_id, session_id, auth_time, amr, interval_secs, last_polled_at, expires_at";

pub struct NewDeviceCode<'a> {
    pub app_id: &'a str,
    pub device_code_hash: &'a [u8; 32],
    pub user_code: &'a str,
    pub scopes: &'a [String],
    pub org_id: Option<&'a str>,
    pub interval_secs: i32,
    pub expires_at: OffsetDateTime,
}

/// Stores a device code; `false` when the user code collides with a
/// pending one (the caller picks another).
pub async fn create(pool: &PgPool, tenant_id: TenantId, d: &NewDeviceCode<'_>) -> Result<bool> {
    let r = sqlx::query(
        "INSERT INTO device_codes (id, tenant_id, app_id, device_code_hash, user_code, scopes, org_id, interval_secs, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT DO NOTHING",
    )
    .bind(uuid::Uuid::now_v7().to_string())
    .bind(tenant_id.to_string())
    .bind(d.app_id)
    .bind(d.device_code_hash.as_slice())
    .bind(d.user_code)
    .bind(d.scopes)
    .bind(d.org_id)
    .bind(d.interval_secs)
    .bind(d.expires_at)
    .execute(pool)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// A pending, unexpired device code by its user code.
pub async fn pending(pool: &PgPool, tenant_id: TenantId, user_code: &str) -> Result<Option<DeviceCode>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM device_codes WHERE tenant_id = $1 AND user_code = $2 AND status = 'pending' AND expires_at > now()"
    )))
    .bind(tenant_id.to_string())
    .bind(user_code)
    .fetch_optional(pool)
    .await?)
}

/// The user's decision on a pending code. `false` if it is no longer pending.
pub struct Decision<'a> {
    pub approve: bool,
    pub user_id: &'a str,
    pub session_id: &'a str,
    pub auth_time: OffsetDateTime,
    pub amr: &'a [String],
}

pub async fn decide(conn: &mut PgConnection, tenant_id: TenantId, id: &str, d: &Decision<'_>) -> Result<bool> {
    // Lock first, so the expiry below is checked once any wait for the row
    // is over (an update that waited on a lock holder that then rolled back
    // would not check its condition again).
    sqlx::query("SELECT 1 FROM device_codes WHERE tenant_id = $1 AND id = $2 FOR UPDATE").bind(tenant_id.to_string()).bind(id).execute(&mut *conn).await?;
    let r = sqlx::query(
        "UPDATE device_codes SET status = $3, user_id = $4, session_id = $5, auth_time = $6, amr = $7
          WHERE tenant_id = $1 AND id = $2 AND status = 'pending' AND expires_at > clock_timestamp()",
    )
    .bind(tenant_id.to_string())
    .bind(id)
    .bind(if d.approve { "approved" } else { "denied" })
    .bind(d.user_id)
    .bind(d.session_id)
    .bind(d.auth_time)
    .bind(d.amr)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Reads a device code without locking it: polls need no lock, and a
/// redemption locks it with [`lock`] and goes on only if it is unchanged.
pub async fn get(pool: &PgPool, tenant_id: TenantId, device_code_hash: &[u8; 32]) -> Result<Option<DeviceCode>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM device_codes WHERE tenant_id = $1 AND device_code_hash = $2")))
        .bind(tenant_id.to_string())
        .bind(device_code_hash.as_slice())
        .fetch_optional(pool)
        .await?)
}

/// Loads and row-locks a device code for redemption.
pub async fn lock(conn: &mut PgConnection, tenant_id: TenantId, device_code_hash: &[u8; 32]) -> Result<Option<DeviceCode>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM device_codes WHERE tenant_id = $1 AND device_code_hash = $2 FOR UPDATE")))
        .bind(tenant_id.to_string())
        .bind(device_code_hash.as_slice())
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
                      FROM device_codes WHERE id = $1 AND status = 'pending' FOR UPDATE)
         UPDATE device_codes t SET last_polled_at = clock_timestamp(), interval_secs = t.interval_secs + CASE WHEN r.early THEN 5 ELSE 0 END
           FROM r WHERE t.id = r.id
         RETURNING COALESCE(r.early, false)",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?;
    Ok(early.unwrap_or(false))
}

pub async fn consume(conn: &mut PgConnection, id: &str) -> Result<()> {
    sqlx::query("UPDATE device_codes SET status = 'consumed' WHERE id = $1").bind(id).execute(conn).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Pushed authorization requests
// ---------------------------------------------------------------------------

pub async fn push_request(pool: &PgPool, tenant_id: TenantId, hash: &[u8; 32], app_id: &str, params: &Value, expires_at: OffsetDateTime) -> Result<()> {
    sqlx::query("INSERT INTO par_requests (request_uri_hash, tenant_id, app_id, params, expires_at) VALUES ($1, $2, $3, $4, $5)")
        .bind(hash.as_slice())
        .bind(tenant_id.to_string())
        .bind(app_id)
        .bind(params)
        .bind(expires_at)
        .execute(pool)
        .await?;
    Ok(())
}

/// Takes a pushed request (single use) for its client.
pub async fn take_request(pool: &PgPool, tenant_id: TenantId, hash: &[u8; 32], app_id: &str) -> Result<Option<Value>> {
    let row: Option<(Value,)> = sqlx::query_as(
        "UPDATE par_requests SET used_at = now()
          WHERE request_uri_hash = $1 AND tenant_id = $2 AND app_id = $3 AND used_at IS NULL AND expires_at > now()
          RETURNING params",
    )
    .bind(hash.as_slice())
    .bind(tenant_id.to_string())
    .bind(app_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|r| r.0))
}
