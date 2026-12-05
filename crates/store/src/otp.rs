//! Persistence of email/SMS one-time-code challenges. The code itself is
//! never stored: only a keyed hash (see `oauthz_authn::otp`).

use oauthz_zid::{FlowId, OtpId, TenantId, UserId};
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use crate::error::{Result, id};

#[derive(Debug, Clone)]
pub struct Challenge {
    pub id: OtpId,
    pub user_id: Option<UserId>,
    pub channel: String,
    pub purpose: String,
    pub destination: String,
    pub code_hash: [u8; 32],
    pub attempts: i32,
    pub max_attempts: i32,
    pub expires_at: OffsetDateTime,
    pub consumed: bool,
    pub flow_id: Option<FlowId>,
}

pub struct NewChallenge<'a> {
    pub id: OtpId,
    pub tenant_id: TenantId,
    pub user_id: Option<UserId>,
    pub channel: &'a str,
    pub purpose: &'a str,
    pub destination: &'a str,
    pub code_hash: &'a [u8; 32],
    pub max_attempts: i32,
    pub expires_at: OffsetDateTime,
    pub flow_id: Option<FlowId>,
}

/// Limits on codes sent to one destination.
#[derive(Debug, Clone, Copy)]
pub struct SendLimits {
    /// Minimum seconds between two codes to the same destination.
    pub cooldown_secs: i64,
    /// At most `per_window` codes per `window_secs` within a tenant.
    pub per_window: i64,
    pub window_secs: i64,
    /// At most `global_per_hour` codes per hour across all tenants.
    pub global_per_hour: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Throttled {
    Cooldown,
    Window,
}

/// Records a challenge unless the destination is over its limits. Requests
/// for the same destination serialize on an advisory lock, so concurrent
/// requests cannot all slip under the limit.
pub async fn insert_throttled(pool: &PgPool, c: NewChallenge<'_>, limits: SendLimits) -> Result<std::result::Result<(), Throttled>> {
    let mut tx = pool.begin().await?;
    let dest = c.destination.to_lowercase();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('otp:' || $1, 0))").bind(&dest).execute(&mut *tx).await?;
    let (last, window, global): (Option<f64>, i64, i64) = sqlx::query_as(
        "SELECT
            EXTRACT(EPOCH FROM now() - max(created_at) FILTER (WHERE tenant_id = $1))::float8,
            count(*) FILTER (WHERE tenant_id = $1 AND created_at > now() - make_interval(secs => $3)),
            count(*) FILTER (WHERE created_at > now() - interval '1 hour')
           FROM otp_challenges WHERE lower(destination) = $2 AND created_at > now() - interval '1 hour'",
    )
    .bind(c.tenant_id.to_string())
    .bind(&dest)
    .bind(limits.window_secs as f64)
    .fetch_one(&mut *tx)
    .await?;
    if last.is_some_and(|l| l < limits.cooldown_secs as f64) {
        return Ok(Err(Throttled::Cooldown));
    }
    if window >= limits.per_window || global >= limits.global_per_hour {
        return Ok(Err(Throttled::Window));
    }
    insert_conn(&mut tx, c).await?;
    tx.commit().await?;
    Ok(Ok(()))
}

async fn insert_conn(conn: &mut PgConnection, c: NewChallenge<'_>) -> Result<()> {
    sqlx::query(
        "INSERT INTO otp_challenges (id, tenant_id, user_id, channel, purpose, destination, code_hash, max_attempts, expires_at, flow_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(c.id.to_string())
    .bind(c.tenant_id.to_string())
    .bind(c.user_id.map(|u| u.to_string()))
    .bind(c.channel)
    .bind(c.purpose)
    .bind(c.destination)
    .bind(c.code_hash.as_slice())
    .bind(c.max_attempts)
    .bind(c.expires_at)
    .bind(c.flow_id.map(|f| f.to_string()))
    .execute(conn)
    .await?;
    Ok(())
}

type Row = (String, Option<String>, String, String, String, Vec<u8>, i32, i32, OffsetDateTime, bool, Option<String>);

/// Loads and row-locks a challenge (concurrent guesses serialize here).
pub async fn lock(conn: &mut PgConnection, tenant_id: TenantId, oid: OtpId) -> Result<Option<Challenge>> {
    let r: Option<Row> = sqlx::query_as(
        "SELECT id, user_id, channel, purpose, destination, code_hash, attempts, max_attempts, expires_at,
                consumed_at IS NOT NULL, flow_id
           FROM otp_challenges WHERE id = $1 AND tenant_id = $2 FOR UPDATE",
    )
    .bind(oid.to_string())
    .bind(tenant_id.to_string())
    .fetch_optional(conn)
    .await?;
    r.map(|r| {
        Ok(Challenge {
            id: id(&r.0)?,
            user_id: r.1.as_deref().map(id).transpose()?,
            channel: r.2,
            purpose: r.3,
            destination: r.4,
            code_hash: r.5.try_into().map_err(|_| crate::StoreError::Corrupt("otp hash".into()))?,
            attempts: r.6,
            max_attempts: r.7,
            expires_at: r.8,
            consumed: r.9,
            flow_id: r.10.as_deref().map(id).transpose()?,
        })
    })
    .transpose()
}

pub async fn save_state(conn: &mut PgConnection, oid: OtpId, attempts: i32, consumed: bool) -> Result<()> {
    sqlx::query("UPDATE otp_challenges SET attempts = $2, consumed_at = CASE WHEN $3 THEN now() ELSE consumed_at END WHERE id = $1")
        .bind(oid.to_string())
        .bind(attempts)
        .bind(consumed)
        .execute(conn)
        .await?;
    Ok(())
}
