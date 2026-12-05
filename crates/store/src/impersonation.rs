//! Impersonation records. An impersonation is authorized by the API (which
//! checks the `can_impersonate` permission and the escalation rules), starts
//! as a single-use ticket, and becomes a browser session for the target user
//! on the target tenant's host when the ticket is redeemed. The session is
//! marked with the impersonation, so every request, token and audit event made
//! through it names the real person.

use oauthz_zid::{ImpersonationId, SessionId, TenantId, UserId};
use serde::Serialize;
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use crate::audit::{AuditedTx, Event, EventType};
use crate::error::{Result, StoreError, id};

/// Longest impersonation allowed, in minutes.
pub const MAX_MINUTES: i64 = 240;
/// Default impersonation length, in minutes.
pub const DEFAULT_MINUTES: i64 = 30;
/// How long a start ticket is valid, in seconds.
pub const TICKET_TTL_SECS: i64 = 120;

#[derive(Debug, Clone, Serialize)]
pub struct Impersonation {
    pub id: ImpersonationId,
    pub tenant_id: TenantId,
    pub target_user_id: UserId,
    pub actor_tenant_id: TenantId,
    pub actor_id: String,
    pub actor_name: Option<String>,
    pub actor_email: Option<String>,
    /// `platform`, `tenant` or `org`.
    pub via: String,
    pub via_org_id: Option<String>,
    pub reason: String,
    #[serde(skip_serializing)]
    pub return_url: Option<String>,
    #[serde(skip_serializing)]
    pub actor_session_id: Option<String>,
    pub session_id: Option<SessionId>,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub ended_at: Option<OffsetDateTime>,
    pub end_reason: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl Impersonation {
    pub fn is_active(&self) -> bool {
        self.ended_at.is_none() && self.expires_at > OffsetDateTime::now_utc()
    }
}

const COLS: &str = "id, tenant_id, target_user_id, actor_tenant_id, actor_id, actor_name, actor_email, via, via_org_id, reason, return_url,
                    actor_session_id, session_id, expires_at, started_at, ended_at, end_reason, created_at";

#[derive(sqlx::FromRow)]
struct Row {
    id: String,
    tenant_id: String,
    target_user_id: String,
    actor_tenant_id: String,
    actor_id: String,
    actor_name: Option<String>,
    actor_email: Option<String>,
    via: String,
    via_org_id: Option<String>,
    reason: String,
    return_url: Option<String>,
    actor_session_id: Option<String>,
    session_id: Option<String>,
    expires_at: OffsetDateTime,
    started_at: Option<OffsetDateTime>,
    ended_at: Option<OffsetDateTime>,
    end_reason: Option<String>,
    created_at: OffsetDateTime,
}

fn imp(r: Row) -> Result<Impersonation> {
    Ok(Impersonation {
        id: id(&r.id)?,
        tenant_id: id(&r.tenant_id)?,
        target_user_id: id(&r.target_user_id)?,
        actor_tenant_id: id(&r.actor_tenant_id)?,
        actor_id: r.actor_id,
        actor_name: r.actor_name,
        actor_email: r.actor_email,
        via: r.via,
        via_org_id: r.via_org_id,
        reason: r.reason,
        return_url: r.return_url,
        actor_session_id: r.actor_session_id,
        session_id: r.session_id.as_deref().map(id).transpose()?,
        expires_at: r.expires_at,
        started_at: r.started_at,
        ended_at: r.ended_at,
        end_reason: r.end_reason,
        created_at: r.created_at,
    })
}

/// Checks and trims a reason: 3-500 characters.
pub fn validate_reason(reason: &str) -> Result<String> {
    let r = reason.trim();
    if r.chars().count() < 3 || r.chars().count() > 500 {
        return Err(StoreError::Invalid("give a reason of 3-500 characters (it is shown to the user and kept in the audit log)".into()));
    }
    Ok(r.to_owned())
}

pub struct NewImpersonation<'a> {
    pub tenant_id: TenantId,
    pub target_user_id: UserId,
    pub actor_tenant_id: TenantId,
    pub actor_id: &'a str,
    pub actor_session_id: Option<&'a str>,
    pub actor_name: Option<&'a str>,
    pub actor_email: Option<&'a str>,
    pub via: &'a str,
    pub via_org_id: Option<&'a str>,
    pub reason: &'a str,
    pub return_url: Option<&'a str>,
    pub minutes: i64,
    pub ticket_hash: &'a [u8; 32],
}

/// Records an authorized impersonation and its start ticket. The event is
/// recorded in the transaction's tenant (the actor's) and, when that differs,
/// in the target tenant too.
pub async fn create(tx: &mut AuditedTx, n: NewImpersonation<'_>) -> Result<Impersonation> {
    let reason = validate_reason(n.reason)?;
    let minutes = n.minutes.clamp(1, MAX_MINUTES);
    let r: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO impersonations (id, tenant_id, target_user_id, actor_tenant_id, actor_id, actor_session_id, actor_name, actor_email,
                                     via, via_org_id, reason, return_url, ticket_hash, ticket_expires_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, now() + make_interval(secs => $14), now() + make_interval(mins => $15))
         RETURNING {COLS}"
    )))
    .bind(ImpersonationId::generate().to_string())
    .bind(n.tenant_id.to_string())
    .bind(n.target_user_id.to_string())
    .bind(n.actor_tenant_id.to_string())
    .bind(n.actor_id)
    .bind(n.actor_session_id)
    .bind(n.actor_name)
    .bind(n.actor_email)
    .bind(n.via)
    .bind(n.via_org_id)
    .bind(&reason)
    .bind(n.return_url)
    .bind(n.ticket_hash.as_slice())
    .bind(TICKET_TTL_SECS as f64)
    .bind(minutes as i32)
    .fetch_one(tx.conn())
    .await?;
    let i = imp(r)?;
    let data = json!({
        "impersonation_id": i.id, "target_user_id": i.target_user_id, "tenant_id": i.tenant_id,
        "via": i.via, "via_org_id": i.via_org_id, "reason": i.reason, "expires_at": i.expires_at.unix_timestamp(),
    });
    let ev = Event::new(EventType::ImpersonationRequested).resource(i.target_user_id).data(data);
    if tx.ctx().tenant_id != i.tenant_id {
        tx.record(Event { tenant_id: Some(i.tenant_id), ..ev.clone() });
    }
    tx.record(ev);
    Ok(i)
}

/// Consumes a start ticket (single use, short-lived).
pub async fn redeem_ticket(conn: &mut PgConnection, tenant_id: TenantId, ticket_hash: &[u8; 32]) -> Result<Option<Impersonation>> {
    let r: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE impersonations SET ticket_hash = NULL
          WHERE ticket_hash = $1 AND tenant_id = $2 AND ticket_expires_at > now() AND started_at IS NULL AND ended_at IS NULL AND expires_at > now()
          RETURNING {COLS}"
    )))
    .bind(ticket_hash.as_slice())
    .bind(tenant_id.to_string())
    .fetch_optional(conn)
    .await?;
    r.map(imp).transpose()
}

/// Binds the impersonation to the session created for it.
pub async fn attach_session(conn: &mut PgConnection, imp_id: ImpersonationId, sid: SessionId) -> Result<()> {
    sqlx::query("UPDATE impersonations SET session_id = $2, started_at = now() WHERE id = $1")
        .bind(imp_id.to_string())
        .bind(sid.to_string())
        .execute(&mut *conn)
        .await?;
    sqlx::query("UPDATE sessions SET impersonation_id = $1 WHERE id = $2").bind(imp_id.to_string()).bind(sid.to_string()).execute(&mut *conn).await?;
    Ok(())
}

pub async fn get(pool: &PgPool, imp_id: ImpersonationId) -> Result<Impersonation> {
    let r: Row =
        sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM impersonations WHERE id = $1"))).bind(imp_id.to_string()).fetch_one(pool).await?;
    imp(r)
}

/// The impersonation behind a session, if it is still running.
pub async fn active_for_session(pool: &PgPool, sid: &str) -> Result<Option<Impersonation>> {
    let r: Option<Row> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM impersonations WHERE session_id = $1 AND ended_at IS NULL AND expires_at > now()")))
            .bind(sid)
            .fetch_optional(pool)
            .await?;
    r.map(imp).transpose()
}

/// Marks an impersonation ended. Returns false if it had already ended.
pub async fn end(conn: &mut PgConnection, imp_id: ImpersonationId, reason: &str) -> Result<bool> {
    let n = sqlx::query("UPDATE impersonations SET ended_at = now(), end_reason = $2, ticket_hash = NULL WHERE id = $1 AND ended_at IS NULL")
        .bind(imp_id.to_string())
        .bind(reason)
        .execute(conn)
        .await?
        .rows_affected();
    Ok(n == 1)
}

#[derive(Debug, Default, serde::Deserialize)]
pub struct ImpersonationQuery {
    pub target_user_id: Option<String>,
    pub actor_id: Option<String>,
    #[serde(default)]
    pub active: bool,
    pub limit: Option<i64>,
}

/// Impersonations of users of `tenant_id`, newest first.
pub async fn list(pool: &PgPool, tenant_id: TenantId, q: &ImpersonationQuery) -> Result<Vec<Impersonation>> {
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM impersonations
          WHERE tenant_id = $1 AND ($2::text IS NULL OR target_user_id = $2) AND ($3::text IS NULL OR actor_id = $3)
            AND (NOT $4 OR (ended_at IS NULL AND expires_at > now() AND started_at IS NOT NULL))
          ORDER BY created_at DESC LIMIT $5"
    )))
    .bind(tenant_id.to_string())
    .bind(&q.target_user_id)
    .bind(&q.actor_id)
    .bind(q.active)
    .bind(q.limit.unwrap_or(50).clamp(1, 200))
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(imp).collect()
}

/// Ends every running impersonation of `user` (e.g. when the user is
/// deactivated); returns their session ids so the caller can revoke them.
pub async fn end_all_for_target(conn: &mut PgConnection, tenant_id: TenantId, user: UserId, reason: &str) -> Result<Vec<String>> {
    let rows: Vec<(Option<String>,)> = sqlx::query_as(
        "UPDATE impersonations SET ended_at = now(), end_reason = $3, ticket_hash = NULL
          WHERE tenant_id = $1 AND target_user_id = $2 AND ended_at IS NULL RETURNING session_id",
    )
    .bind(tenant_id.to_string())
    .bind(user.to_string())
    .bind(reason)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().filter_map(|(s,)| s).collect())
}

/// Records `impersonation.started` / `impersonation.ended` in the target
/// tenant and, when the actor came from another tenant, in the actor's too.
pub fn record(tx: &mut AuditedTx, i: &Impersonation, event: EventType, extra: serde_json::Value) {
    let mut data = json!({
        "impersonation_id": i.id, "target_user_id": i.target_user_id, "actor_id": i.actor_id,
        "actor_tenant_id": i.actor_tenant_id, "via": i.via, "reason": i.reason,
    });
    if let (Some(d), serde_json::Value::Object(e)) = (data.as_object_mut(), extra) {
        d.extend(e);
    }
    let ev = Event::new(event).resource(i.target_user_id).data(data);
    if i.actor_tenant_id != i.tenant_id {
        tx.record(Event { tenant_id: Some(i.actor_tenant_id), ..ev.clone() });
    }
    tx.record(Event { tenant_id: Some(i.tenant_id), ..ev });
}
