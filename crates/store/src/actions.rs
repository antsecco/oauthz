//! Actions v2 persistence: targets, executions and the delivery outbox.

use oauthz_domain::crypto::Sealer;
use oauthz_zid::{TargetId, TenantId};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::audit::{AuditedTx, Event, EventType};
use crate::error::{Result, StoreError, id};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetType {
    /// Waits for a 2xx response; the body is ignored.
    Webhook,
    /// Waits for the response and uses its body (functions / request rewriting).
    Call,
    /// Fire and forget.
    Async,
}

impl TargetType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::Call => "call",
            Self::Async => "async",
        }
    }
    fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "webhook" => Self::Webhook,
            "call" => Self::Call,
            "async" => Self::Async,
            o => return Err(StoreError::Corrupt(format!("target_type {o}"))),
        })
    }
}

/// Functions that can be extended with `call` targets.
pub const FUNCTIONS: &[&str] = &[
    "pre_userinfo",
    "pre_access_token",
    "pre_id_token",
    "pre_saml_response",
];

/// Validates an execution condition:
/// `event:*`, `event:<group>.*`, `event:<type>`, `function:<name>`,
/// `request:*` / `request:<operation>` / `request:<service>.*`, and the same for `response:`.
pub fn validate_condition(c: &str) -> Result<()> {
    let bad = || Err(StoreError::Invalid(format!("invalid condition {c:?}")));
    let Some((kind, what)) = c.split_once(':') else {
        return bad();
    };
    let op_like = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
    };
    match kind {
        "event" => {
            if what == "*" || crate::audit::EventType::parse(what).is_some() {
                return Ok(());
            }
            match what.strip_suffix(".*") {
                Some(g) if crate::audit::EventType::ALL.iter().any(|e| e.group() == g) => Ok(()),
                _ => bad(),
            }
        }
        "function" if FUNCTIONS.contains(&what) => Ok(()),
        "request" | "response" => {
            let core = what.strip_suffix(".*").unwrap_or(what);
            if what == "*" || op_like(core) {
                Ok(())
            } else {
                bad()
            }
        }
        _ => bad(),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Target {
    pub id: TargetId,
    pub tenant_id: TenantId,
    pub name: String,
    pub target_type: TargetType,
    pub endpoint: String,
    pub timeout_ms: i32,
    pub interrupt_on_error: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(sqlx::FromRow)]
struct TargetRow {
    id: String,
    tenant_id: String,
    name: String,
    target_type: String,
    endpoint: String,
    timeout_ms: i32,
    interrupt_on_error: bool,
    created_at: OffsetDateTime,
}

impl TryFrom<TargetRow> for Target {
    type Error = StoreError;
    fn try_from(r: TargetRow) -> Result<Self> {
        Ok(Target {
            id: id(&r.id)?,
            tenant_id: id(&r.tenant_id)?,
            name: r.name,
            target_type: TargetType::parse(&r.target_type)?,
            endpoint: r.endpoint,
            timeout_ms: r.timeout_ms,
            interrupt_on_error: r.interrupt_on_error,
            created_at: r.created_at,
        })
    }
}

const TCOLS: &str =
    "id, tenant_id, name, target_type, endpoint, timeout_ms, interrupt_on_error, created_at";

pub fn signing_key_context(target: TargetId) -> String {
    format!("action_target:{target}")
}

#[derive(Debug, Clone, Deserialize)]
pub struct NewTarget {
    pub name: String,
    pub target_type: TargetType,
    pub endpoint: String,
    #[serde(default)]
    pub timeout_ms: Option<i32>,
    #[serde(default)]
    pub interrupt_on_error: bool,
}

fn validate_endpoint(e: &str) -> Result<()> {
    match e.split_once("://") {
        Some(("https" | "http", rest)) if !rest.is_empty() => Ok(()),
        _ => Err(StoreError::Invalid(
            "endpoint must be an http(s) URL".into(),
        )),
    }
}

/// Creates a target and returns it with its signing key (shown once).
pub async fn create_target(
    tx: &mut AuditedTx,
    sealer: &Sealer,
    new: &NewTarget,
) -> Result<(Target, String)> {
    validate_endpoint(&new.endpoint)?;
    let tid = TargetId::generate();
    let key = oauthz_domain::token::generate_secret(oauthz_domain::token::SecretKind::Cs).plaintext;
    let sealed = sealer.seal(&signing_key_context(tid), key.as_bytes());
    let row: TargetRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO action_targets (id, tenant_id, name, target_type, endpoint, timeout_ms, interrupt_on_error, signing_key_sealed)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {TCOLS}"
    )))
    .bind(tid.to_string())
    .bind(tx.ctx().tenant_id.to_string())
    .bind(&new.name)
    .bind(new.target_type.as_str())
    .bind(&new.endpoint)
    .bind(new.timeout_ms.unwrap_or(10_000))
    .bind(new.interrupt_on_error)
    .bind(sealed)
    .fetch_one(tx.conn())
    .await?;
    let t = Target::try_from(row)?;
    tx.record(
        Event::new(EventType::TargetCreated)
            .resource(t.id)
            .data(json!({"name": t.name, "type": t.target_type, "endpoint": t.endpoint})),
    );
    Ok((t, key))
}

pub async fn list_targets(pool: &PgPool, tenant_id: TenantId) -> Result<Vec<Target>> {
    sqlx::query_as::<_, TargetRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {TCOLS} FROM action_targets WHERE tenant_id = $1 ORDER BY name"
    )))
    .bind(tenant_id.to_string())
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(Target::try_from)
    .collect()
}

pub async fn get_target(pool: &PgPool, tenant_id: TenantId, target_id: TargetId) -> Result<Target> {
    sqlx::query_as::<_, TargetRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {TCOLS} FROM action_targets WHERE id = $1 AND tenant_id = $2"
    )))
    .bind(target_id.to_string())
    .bind(tenant_id.to_string())
    .fetch_one(pool)
    .await?
    .try_into()
}

pub async fn delete_target(tx: &mut AuditedTx, target_id: TargetId) -> Result<()> {
    let tenant = tx.ctx().tenant_id.to_string();
    let n = sqlx::query("DELETE FROM action_targets WHERE id = $1 AND tenant_id = $2")
        .bind(target_id.to_string())
        .bind(&tenant)
        .execute(tx.conn())
        .await?
        .rows_affected();
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    // Drop the target from executions; remove executions left empty.
    sqlx::query("UPDATE action_executions SET target_ids = array_remove(target_ids, $1), updated_at = now() WHERE tenant_id = $2")
        .bind(target_id.to_string())
        .bind(&tenant)
        .execute(tx.conn())
        .await?;
    sqlx::query(
        "DELETE FROM action_executions WHERE tenant_id = $1 AND cardinality(target_ids) = 0",
    )
    .bind(&tenant)
    .execute(tx.conn())
    .await?;
    tx.record(Event::new(EventType::TargetDeleted).resource(target_id));
    Ok(())
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Execution {
    pub condition: String,
    pub target_ids: Vec<String>,
}

/// Sets the targets for a condition (empty list removes the execution).
pub async fn set_execution(
    tx: &mut AuditedTx,
    condition: &str,
    target_ids: &[TargetId],
) -> Result<()> {
    validate_condition(condition)?;
    let tenant = tx.ctx().tenant_id.to_string();
    let ids: Vec<String> = target_ids.iter().map(|t| t.to_string()).collect();
    if ids.is_empty() {
        sqlx::query("DELETE FROM action_executions WHERE tenant_id = $1 AND condition = $2")
            .bind(&tenant)
            .bind(condition)
            .execute(tx.conn())
            .await?;
    } else {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT id, target_type FROM action_targets WHERE tenant_id = $1 AND id = ANY($2)",
        )
        .bind(&tenant)
        .bind(&ids)
        .fetch_all(tx.conn())
        .await?;
        if rows.len() != {
            let mut u = ids.clone();
            u.sort();
            u.dedup();
            u.len()
        } {
            return Err(StoreError::Invalid("unknown target id".into()));
        }
        if condition.starts_with("function:") && rows.iter().any(|(_, t)| t != "call") {
            return Err(StoreError::Invalid(
                "function executions require targets of type 'call'".into(),
            ));
        }
        sqlx::query(
            "INSERT INTO action_executions (tenant_id, condition, target_ids) VALUES ($1, $2, $3)
             ON CONFLICT (tenant_id, condition) DO UPDATE SET target_ids = EXCLUDED.target_ids, updated_at = now()",
        )
        .bind(&tenant)
        .bind(condition)
        .bind(&ids)
        .execute(tx.conn())
        .await?;
    }
    tx.record(
        Event::new(EventType::ExecutionSet)
            .data(json!({"condition": condition, "target_ids": ids})),
    );
    Ok(())
}

pub async fn list_executions(pool: &PgPool, tenant_id: TenantId) -> Result<Vec<Execution>> {
    Ok(sqlx::query_as("SELECT condition, target_ids FROM action_executions WHERE tenant_id = $1 ORDER BY condition")
        .bind(tenant_id.to_string())
        .fetch_all(pool)
        .await?)
}

/// A target to invoke, with its opened signing key.
#[derive(Debug, Clone)]
pub struct ResolvedTarget {
    pub target: Target,
    pub signing_key: String,
}

async fn open_key(sealer: &Sealer, target: TargetId, sealed: &[u8]) -> Result<String> {
    let key = sealer.open(&signing_key_context(target), sealed)?;
    String::from_utf8(key).map_err(|_| StoreError::Corrupt("signing key is not utf-8".into()))
}

/// Targets (in order) of the first matching execution for a synchronous
/// condition. Specific conditions win over wildcards: `request:orgs.create`
/// beats `request:orgs.*` beats `request:*`.
pub async fn resolve_sync(
    pool: &PgPool,
    sealer: &Sealer,
    tenant_id: TenantId,
    candidates: &[String],
) -> Result<Vec<ResolvedTarget>> {
    for c in candidates {
        let row: Option<(Vec<String>,)> = sqlx::query_as(
            "SELECT target_ids FROM action_executions WHERE tenant_id = $1 AND condition = $2",
        )
        .bind(tenant_id.to_string())
        .bind(c)
        .fetch_optional(pool)
        .await?;
        let Some((ids,)) = row else { continue };
        let mut out = Vec::with_capacity(ids.len());
        for tid in ids {
            let r: Option<(TargetRow, Vec<u8>)> = sqlx::query_as::<_, (String, String, String, String, String, i32, bool, OffsetDateTime, Vec<u8>)>(
                sqlx::AssertSqlSafe(format!("SELECT {TCOLS}, signing_key_sealed FROM action_targets WHERE id = $1 AND tenant_id = $2")),
            )
            .bind(&tid)
            .bind(tenant_id.to_string())
            .fetch_optional(pool)
            .await?
            .map(|(id, tenant_id, name, target_type, endpoint, timeout_ms, interrupt_on_error, created_at, k)| {
                (TargetRow { id, tenant_id, name, target_type, endpoint, timeout_ms, interrupt_on_error, created_at }, k)
            });
            if let Some((row, sealed)) = r {
                let target = Target::try_from(row)?;
                let signing_key = open_key(sealer, target.id, &sealed).await?;
                out.push(ResolvedTarget {
                    target,
                    signing_key,
                });
            }
        }
        return Ok(out);
    }
    Ok(Vec::new())
}

// ---------------------------------------------------------------------------
// Outbox
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Delivery {
    pub id: i64,
    pub attempts: i32,
    pub payload: Value,
    pub target: ResolvedTarget,
}

/// Claims up to `limit` due deliveries. Claimed rows are leased for
/// `lease_secs` (their `next_attempt_at` moves forward), so a crashed worker's
/// deliveries are retried by another node. Safe to call concurrently.
pub async fn claim_due(
    pool: &PgPool,
    sealer: &Sealer,
    limit: i64,
    lease_secs: i64,
) -> Result<Vec<Delivery>> {
    type Claimed = (
        i64,
        i32,
        Value,
        String,
        String,
        String,
        String,
        String,
        i32,
        bool,
        OffsetDateTime,
        Vec<u8>,
    );
    let rows: Vec<Claimed> = sqlx::query_as(
        "WITH due AS (
            SELECT id FROM action_deliveries
             WHERE status = 'pending' AND next_attempt_at <= now()
             ORDER BY next_attempt_at
             LIMIT $1
             FOR UPDATE SKIP LOCKED
         ), claimed AS (
            UPDATE action_deliveries d
               SET next_attempt_at = now() + make_interval(secs => $2), attempts = d.attempts + 1
              FROM due WHERE d.id = due.id
            RETURNING d.id, d.attempts, d.payload, d.target_id
         )
         SELECT c.id, c.attempts, c.payload, t.id, t.tenant_id, t.name, t.target_type, t.endpoint,
                t.timeout_ms, t.interrupt_on_error, t.created_at, t.signing_key_sealed
           FROM claimed c JOIN action_targets t ON t.id = c.target_id",
    )
    .bind(limit)
    .bind(lease_secs as f64)
    .fetch_all(pool)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for (
        did,
        attempts,
        payload,
        id,
        tenant_id,
        name,
        target_type,
        endpoint,
        timeout_ms,
        interrupt_on_error,
        created_at,
        sealed,
    ) in rows
    {
        let target = Target::try_from(TargetRow {
            id,
            tenant_id,
            name,
            target_type,
            endpoint,
            timeout_ms,
            interrupt_on_error,
            created_at,
        })?;
        let signing_key = open_key(sealer, target.id, &sealed).await?;
        out.push(Delivery {
            id: did,
            attempts,
            payload,
            target: ResolvedTarget {
                target,
                signing_key,
            },
        });
    }
    Ok(out)
}

pub const MAX_ATTEMPTS: i32 = 10;

/// Backoff before attempt `n + 1`: 5s, 10s, 20s … capped at 1h.
pub fn backoff_secs(attempts: i32) -> i64 {
    oauthz_logic::backoff::backoff_secs(attempts)
}

pub async fn complete_delivery(pool: &PgPool, id: i64, status: Option<u16>) -> Result<()> {
    sqlx::query(
        "UPDATE action_deliveries SET status = 'succeeded', completed_at = now(), last_status = $2, last_error = NULL WHERE id = $1",
    )
    .bind(id)
    .bind(status.map(i32::from))
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn fail_delivery(
    pool: &PgPool,
    d: &Delivery,
    status: Option<u16>,
    error: &str,
) -> Result<()> {
    let give_up = d.attempts >= MAX_ATTEMPTS;
    sqlx::query(
        "UPDATE action_deliveries
            SET status = CASE WHEN $2 THEN 'failed' ELSE 'pending' END,
                completed_at = CASE WHEN $2 THEN now() END,
                next_attempt_at = now() + make_interval(secs => $3),
                last_status = $4, last_error = $5
          WHERE id = $1",
    )
    .bind(d.id)
    .bind(give_up)
    .bind(backoff_secs(d.attempts) as f64)
    .bind(status.map(i32::from))
    .bind(error.chars().take(1000).collect::<String>())
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct DeliveryRecord {
    pub id: i64,
    pub event_id: String,
    pub status: String,
    pub attempts: i32,
    pub last_status: Option<i32>,
    pub last_error: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

pub async fn list_deliveries(
    pool: &PgPool,
    tenant_id: TenantId,
    target_id: TargetId,
    limit: i64,
) -> Result<Vec<DeliveryRecord>> {
    Ok(sqlx::query_as(
        "SELECT id, event_id, status, attempts, last_status, last_error, created_at
           FROM action_deliveries WHERE tenant_id = $1 AND target_id = $2 ORDER BY id DESC LIMIT $3",
    )
    .bind(tenant_id.to_string())
    .bind(target_id.to_string())
    .bind(limit.clamp(1, 500))
    .fetch_all(pool)
    .await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conditions() {
        for ok in [
            "event:*",
            "event:org.*",
            "event:org.created",
            "function:pre_access_token",
            "request:*",
            "request:orgs.create",
            "response:orgs.*",
        ] {
            assert!(validate_condition(ok).is_ok(), "{ok}");
        }
        for bad in [
            "event:nope",
            "event:nope.*",
            "function:x",
            "org.created",
            "request:",
            "request:Orgs",
            "x:y",
        ] {
            assert!(validate_condition(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn backoff() {
        assert_eq!(backoff_secs(1), 5);
        assert_eq!(backoff_secs(2), 10);
        assert_eq!(backoff_secs(5), 80);
        assert_eq!(backoff_secs(20), 3600);
    }
}
