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

pub async fn insert(pool: &PgPool, c: NewChallenge<'_>) -> Result<()> {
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
    .execute(pool)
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

/// Codes sent to a destination recently (send-rate limiting).
pub async fn recent_count(pool: &PgPool, tenant_id: TenantId, destination: &str, secs: i64) -> Result<i64> {
    let (n,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM otp_challenges WHERE tenant_id = $1 AND destination = $2
            AND created_at > now() - make_interval(secs => $3)",
    )
    .bind(tenant_id.to_string())
    .bind(destination)
    .bind(secs as f64)
    .fetch_one(pool)
    .await?;
    Ok(n)
}
