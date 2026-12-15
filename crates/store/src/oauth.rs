//! OAuth/OIDC runtime state: browser sessions, login flows, authorization
//! codes, refresh-token families and revoked access tokens.
//!
//! Durable security state changes (sessions, codes, refresh tokens) are
//! written on a connection the caller owns, normally an [`crate::AuditedTx`]
//! so issuance and revocation are audited atomically. Login flows are
//! short-lived UI state and are written directly.

use oauthz_domain::AuthEvent;
use oauthz_zid::{FlowId, ImpersonationId, OrgId, ProjectId, SessionId, TenantId, UserId};
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use crate::error::{Result, StoreError, id};

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, serde::Serialize, serde::Deserialize)]
pub struct Workspace {
    pub org_id: Option<OrgId>,
    pub project_id: Option<ProjectId>,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub id: SessionId,
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub auth_events: Vec<AuthEvent>,
    pub expires_at: OffsetDateTime,
    /// Set when someone else is acting as `user_id` in this session.
    pub impersonation_id: Option<ImpersonationId>,
    pub workspace: Workspace,
}

type SessionRow = (String, String, String, sqlx::types::Json<Vec<AuthEvent>>, OffsetDateTime, Option<String>, Option<String>, Option<String>);

fn session(r: SessionRow) -> Result<Session> {
    Ok(Session {
        id: id(&r.0)?,
        tenant_id: id(&r.1)?,
        user_id: id(&r.2)?,
        auth_events: r.3.0,
        expires_at: r.4,
        impersonation_id: r.5.as_deref().map(id).transpose()?,
        workspace: Workspace { org_id: r.6.as_deref().map(id).transpose()?, project_id: r.7.as_deref().map(id).transpose()? },
    })
}

const SESSION_COLS: &str = "id, tenant_id, user_id, auth_events, expires_at, impersonation_id, org_id, project_id";
const SESSION_LIVE: &str =
    "revoked_at IS NULL AND expires_at > now() AND (idle_timeout_secs IS NULL OR last_seen_at > now() - make_interval(secs => idle_timeout_secs))";

pub struct NewSession<'a> {
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub token_hash: &'a [u8; 32],
    pub auth_events: &'a [AuthEvent],
    pub ip: Option<std::net::IpAddr>,
    pub user_agent: Option<&'a str>,
    pub expires_at: OffsetDateTime,
    /// End the session after this long without use.
    pub idle_timeout_secs: Option<i64>,
}

pub async fn create_session(conn: &mut PgConnection, n: NewSession<'_>) -> Result<SessionId> {
    let sid = SessionId::generate();
    sqlx::query(
        "INSERT INTO sessions (id, tenant_id, user_id, token_hash, auth_events, ip, user_agent, expires_at, idle_timeout_secs, last_seen_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())",
    )
    .bind(sid.to_string())
    .bind(n.tenant_id.to_string())
    .bind(n.user_id.to_string())
    .bind(n.token_hash.as_slice())
    .bind(sqlx::types::Json(n.auth_events))
    .bind(n.ip.map(ipnet::IpNet::from))
    .bind(n.user_agent)
    .bind(n.expires_at)
    .bind(n.idle_timeout_secs.map(|v| v as i32))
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
    let r: Option<SessionRow> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {SESSION_COLS} FROM sessions WHERE id = $1 AND tenant_id = $2 AND {SESSION_LIVE}")))
            .bind(sid.to_string())
            .bind(tenant_id.to_string())
            .fetch_optional(conn)
            .await?;
    r.map(session).transpose()
}

/// Is the session with this id (as stored, unparsed) live? An id that names
/// no session, or no live one, is not.
pub async fn session_live<'e>(ex: impl sqlx::PgExecutor<'e>, tenant_id: TenantId, sid: &str) -> Result<bool> {
    let r: Option<(i32,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT 1 FROM sessions WHERE id = $1 AND tenant_id = $2 AND {SESSION_LIVE}")))
        .bind(sid)
        .bind(tenant_id.to_string())
        .fetch_optional(ex)
        .await?;
    Ok(r.is_some())
}

/// Step-up: appends authentication events to a live session.
pub async fn add_session_events(conn: &mut PgConnection, sid: SessionId, events: &[AuthEvent]) -> Result<Option<Session>> {
    let r: Option<SessionRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE sessions SET auth_events = auth_events || $2::jsonb, last_seen_at = now()
          WHERE id = $1 AND {SESSION_LIVE} RETURNING {SESSION_COLS}"
    )))
    .bind(sid.to_string())
    .bind(sqlx::types::Json(events))
    .fetch_optional(conn)
    .await?;
    r.map(session).transpose()
}

/// Set both workspace IDs together on a live session.
pub async fn set_workspace(tx: &mut crate::AuditedTx, sid: SessionId, workspace: Workspace) -> Result<()> {
    let tenant = tx.ctx().tenant_id;
    let _: (String,) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE sessions SET org_id = $3, project_id = $4 WHERE id = $1 AND tenant_id = $2 AND {SESSION_LIVE} RETURNING id"
    )))
    .bind(sid.to_string())
    .bind(tenant.to_string())
    .bind(workspace.org_id.map(|id| id.to_string()))
    .bind(workspace.project_id.map(|id| id.to_string()))
    .fetch_one(tx.conn())
    .await?;
    tx.record(crate::Event::new(crate::EventType::SessionWorkspaceChanged).resource(sid).org_opt(workspace.org_id).data(serde_json::json!(workspace)));
    Ok(())
}

/// A session as shown to its owner.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SessionInfo {
    pub id: SessionId,
    pub user_agent: Option<String>,
    pub ip: Option<String>,
    pub auth_events: Vec<AuthEvent>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// For impersonation sessions: who is acting as the user.
    pub impersonated_by: Option<serde_json::Value>,
}

pub async fn user_sessions(pool: &PgPool, tenant_id: TenantId, user_id: UserId) -> Result<Vec<SessionInfo>> {
    type R = (String, Option<String>, Option<String>, sqlx::types::Json<Vec<AuthEvent>>, OffsetDateTime, OffsetDateTime, OffsetDateTime, Option<Value>);
    let rows: Vec<R> = sqlx::query_as(
        "SELECT s.id, s.user_agent, host(s.ip), s.auth_events, s.created_at, s.last_seen_at, s.expires_at,
                CASE WHEN i.id IS NULL THEN NULL
                     ELSE jsonb_build_object('impersonation_id', i.id, 'actor_id', i.actor_id, 'name', i.actor_name, 'email', i.actor_email, 'reason', i.reason) END
           FROM sessions s LEFT JOIN impersonations i ON i.id = s.impersonation_id
          WHERE s.tenant_id = $1 AND s.user_id = $2 AND s.revoked_at IS NULL AND s.expires_at > now() ORDER BY s.last_seen_at DESC",
    )
    .bind(tenant_id.to_string())
    .bind(user_id.to_string())
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            Ok(SessionInfo {
                id: id(&r.0)?,
                user_agent: r.1,
                ip: r.2,
                auth_events: r.3.0,
                created_at: r.4,
                last_seen_at: r.5,
                expires_at: r.6,
                impersonated_by: r.7,
            })
        })
        .collect()
}

/// Ids of a user's live sessions (to end them all).
pub async fn user_session_ids(conn: &mut PgConnection, tenant_id: TenantId, user_id: UserId) -> Result<Vec<SessionId>> {
    let rows: Vec<(String,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT id FROM sessions WHERE tenant_id = $1 AND user_id = $2 AND {SESSION_LIVE}")))
        .bind(tenant_id.to_string())
        .bind(user_id.to_string())
        .fetch_all(conn)
        .await?;
    rows.iter().map(|(s,)| id(s)).collect()
}

/// Records that `app_id` obtained tokens through session `sid`.
pub async fn note_session_client(conn: &mut PgConnection, sid: &str, app_id: &str) -> Result<()> {
    sqlx::query("INSERT INTO session_clients (session_id, app_id) VALUES ($1, $2) ON CONFLICT DO NOTHING").bind(sid).bind(app_id).execute(conn).await?;
    Ok(())
}

/// Clients with a back-channel logout URI that used session `sid`.
pub async fn backchannel_targets(conn: &mut PgConnection, sid: SessionId) -> Result<Vec<(String, String)>> {
    Ok(sqlx::query_as(
        "SELECT a.id, a.backchannel_logout_uri FROM session_clients sc JOIN apps a ON a.id = sc.app_id
          WHERE sc.session_id = $1 AND a.backchannel_logout_uri IS NOT NULL",
    )
    .bind(sid.to_string())
    .fetch_all(conn)
    .await?)
}

/// Front-channel logout URIs (OIDC Front-Channel Logout 1.0) of the clients
/// a session signed in to.
pub async fn frontchannel_targets(conn: &mut PgConnection, sid: SessionId) -> Result<Vec<String>> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT DISTINCT a.frontchannel_logout_uri FROM session_clients sc JOIN apps a ON a.id = sc.app_id
          WHERE sc.session_id = $1 AND a.frontchannel_logout_uri IS NOT NULL",
    )
    .bind(sid.to_string())
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|r| r.0).collect())
}

/// Ends a session and revokes every refresh token bound to it.
pub async fn revoke_session(conn: &mut PgConnection, tenant_id: TenantId, sid: SessionId) -> Result<bool> {
    let n = sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL")
        .bind(sid.to_string())
        .bind(tenant_id.to_string())
        .execute(&mut *conn)
        .await?
        .rows_affected();
    sqlx::query("UPDATE refresh_tokens SET revoked_at = now() WHERE session_id = $1 AND revoked_at IS NULL").bind(sid.to_string()).execute(&mut *conn).await?;
    // An impersonation lives exactly as long as its session.
    sqlx::query("UPDATE impersonations SET ended_at = now(), end_reason = 'session_revoked' WHERE session_id = $1 AND ended_at IS NULL")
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
    pub kind: String,
    pub binding_hash: [u8; 32],
    pub request: Value,
    pub attempts: i32,
    pub completed: bool,
    pub expired: bool,
    pub user_id: Option<UserId>,
    pub events: Vec<AuthEvent>,
    pub session_id: Option<SessionId>,
    pub state: Value,
    /// A custom login page's handle has driven this flow.
    pub handle_used: bool,
}

pub struct NewFlow<'a> {
    pub tenant_id: TenantId,
    pub kind: &'a str,
    pub org_id: Option<String>,
    pub binding_hash: &'a [u8; 32],
    pub request: &'a Value,
    pub ttl_secs: i64,
    /// Step-up of an existing session: its user and id.
    pub user_id: Option<UserId>,
    pub session_id: Option<SessionId>,
}

pub async fn create_flow(pool: &PgPool, n: NewFlow<'_>) -> Result<FlowId> {
    let fid = FlowId::generate();
    sqlx::query(
        "INSERT INTO login_flows (id, tenant_id, kind, org_id, binding_hash, request, expires_at, user_id, session_id)
         VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(secs => $7), $8, $9)",
    )
    .bind(fid.to_string())
    .bind(n.tenant_id.to_string())
    .bind(n.kind)
    .bind(n.org_id)
    .bind(n.binding_hash.as_slice())
    .bind(n.request)
    .bind(n.ttl_secs as f64)
    .bind(n.user_id.map(|u| u.to_string()))
    .bind(n.session_id.map(|s| s.to_string()))
    .execute(pool)
    .await?;
    Ok(fid)
}

type FlowRow = (String, String, String, Vec<u8>, Value, i32, bool, bool, Option<String>, sqlx::types::Json<Vec<AuthEvent>>, Option<String>, Value, bool);

pub async fn get_flow(pool: &PgPool, tenant_id: TenantId, fid: FlowId) -> Result<Flow> {
    let r: FlowRow = sqlx::query_as(
        "SELECT id, tenant_id, kind, binding_hash, request, attempts, completed_at IS NOT NULL, expires_at <= now(),
                user_id, events, session_id, state, handle_used
           FROM login_flows WHERE id = $1 AND tenant_id = $2",
    )
    .bind(fid.to_string())
    .bind(tenant_id.to_string())
    .fetch_one(pool)
    .await?;
    Ok(Flow {
        id: id(&r.0)?,
        tenant_id: id(&r.1)?,
        kind: r.2,
        binding_hash: r.3.try_into().map_err(|_| StoreError::Corrupt("binding hash".into()))?,
        request: r.4,
        attempts: r.5,
        completed: r.6,
        expired: r.7,
        user_id: r.8.as_deref().map(id).transpose()?,
        events: r.9.0,
        session_id: r.10.as_deref().map(id).transpose()?,
        state: r.11,
        handle_used: r.12,
    })
}

/// Records that a custom login page's handle has driven the flow.
pub async fn mark_flow_handle_used(pool: &PgPool, fid: FlowId) -> Result<()> {
    sqlx::query("UPDATE login_flows SET handle_used = true WHERE id = $1").bind(fid.to_string()).execute(pool).await?;
    Ok(())
}

/// Records a completed authentication step: binds the user (first factor
/// only: a flow never switches users), appends the event and clears the
/// ceremony state. A password requiring email verification binds the user
/// and installs the verification gate in the same write.
pub async fn flow_step_done(pool: &PgPool, fid: FlowId, user_id: UserId, event: &AuthEvent, verify_email: bool) -> Result<bool> {
    let n = sqlx::query(
        "UPDATE login_flows
            SET user_id = $2, events = events || $3::jsonb,
                state = CASE WHEN $4 THEN '{\"verify_email\": true}'::jsonb ELSE '{}'::jsonb END,
                attempts = GREATEST(attempts - 1, 0)
          WHERE id = $1 AND (user_id IS NULL OR (user_id = $2 AND NOT $4)) AND completed_at IS NULL AND expires_at > now()",
    )
    .bind(fid.to_string())
    .bind(user_id.to_string())
    .bind(sqlx::types::Json(vec![event]))
    .bind(verify_email)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Replaces the flow's ceremony state.
pub async fn set_flow_state(pool: &PgPool, fid: FlowId, state: &Value) -> Result<()> {
    sqlx::query("UPDATE login_flows SET state = $2 WHERE id = $1").bind(fid.to_string()).bind(state).execute(pool).await?;
    Ok(())
}

/// Counts a credential attempt against the flow; returns the new count.
pub async fn flow_attempt(pool: &PgPool, fid: FlowId) -> Result<i32> {
    let (n,): (i32,) =
        sqlx::query_as("UPDATE login_flows SET attempts = attempts + 1 WHERE id = $1 RETURNING attempts").bind(fid.to_string()).fetch_one(pool).await?;
    Ok(n)
}

/// Marks the flow completed; false if it already was (single use).
pub async fn complete_flow(conn: &mut PgConnection, fid: FlowId) -> Result<bool> {
    let n = sqlx::query("UPDATE login_flows SET completed_at = now() WHERE id = $1 AND completed_at IS NULL AND expires_at > now()")
        .bind(fid.to_string())
        .execute(conn)
        .await?
        .rows_affected();
    Ok(n > 0)
}

// ---------------------------------------------------------------------------
// Authorization codes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct Code {
    pub app_id: String,
    pub user_id: String,
    pub session_id: String,
    pub org_id: Option<String>,
    pub project_id: Option<String>,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub nonce: Option<String>,
    pub code_challenge: String,
    /// RFC 9449 §10: the token request must prove this key.
    pub dpop_jkt: Option<String>,
    pub auth_time: OffsetDateTime,
    pub amr: Vec<String>,
    pub expires_at: OffsetDateTime,
    pub consumed_at: Option<OffsetDateTime>,
    pub family_id: Option<String>,
    pub access_jti: Option<String>,
    /// RFC 9396: the authorization details the user consented to.
    pub authorization_details: sqlx::types::Json<Vec<serde_json::Value>>,
}

pub async fn insert_code(conn: &mut PgConnection, tenant_id: TenantId, hash: &[u8; 32], c: &Code) -> Result<()> {
    sqlx::query(
        "INSERT INTO authorization_codes (code_hash, tenant_id, app_id, user_id, session_id, org_id, redirect_uri,
                scopes, nonce, code_challenge, auth_time, amr, expires_at, dpop_jkt, authorization_details, project_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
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
    .bind(&c.dpop_jkt)
    .bind(&c.authorization_details)
    .bind(&c.project_id)
    .execute(conn)
    .await?;
    Ok(())
}

const CODE_COLS: &str = "app_id, user_id, session_id, org_id, redirect_uri, scopes, nonce, code_challenge, dpop_jkt, auth_time, amr, \
                         expires_at, consumed_at, family_id, access_jti, authorization_details, project_id";

/// Reads a code without locking it: the token endpoint does its slow work
/// on this copy, then locks the code with [`lock_code`] and goes on only if
/// it is unchanged.
pub async fn code(pool: &PgPool, tenant_id: TenantId, hash: &[u8; 32]) -> Result<Option<Code>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {CODE_COLS} FROM authorization_codes WHERE code_hash = $1 AND tenant_id = $2")))
        .bind(hash.as_slice())
        .bind(tenant_id.to_string())
        .fetch_optional(pool)
        .await?)
}

/// Loads and row-locks a code (concurrent redemptions serialize here).
pub async fn lock_code(conn: &mut PgConnection, tenant_id: TenantId, hash: &[u8; 32]) -> Result<Option<Code>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {CODE_COLS} FROM authorization_codes WHERE code_hash = $1 AND tenant_id = $2 FOR UPDATE")))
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

#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct Refresh {
    pub family_id: String,
    pub app_id: String,
    pub subject_type: String,
    pub subject_id: String,
    pub session_id: Option<String>,
    pub org_id: Option<String>,
    pub project_id: Option<String>,
    pub scopes: Vec<String>,
    pub auth_time: Option<OffsetDateTime>,
    pub amr: Vec<String>,
    pub used_at: Option<OffsetDateTime>,
    pub revoked_at: Option<OffsetDateTime>,
    pub expires_at: OffsetDateTime,
    /// RFC 9449: the DPoP key a public client's refresh token is bound to.
    pub dpop_jkt: Option<String>,
    /// RFC 8705 §4: the certificate a public client's refresh token is
    /// bound to (`x5t#S256`).
    pub x5t_s256: Option<String>,
    /// RFC 9396: the authorization details of the grant.
    pub authorization_details: sqlx::types::Json<Vec<serde_json::Value>>,
}

pub async fn insert_refresh(conn: &mut PgConnection, tenant_id: TenantId, hash: &[u8; 32], r: &Refresh) -> Result<()> {
    sqlx::query(
        "INSERT INTO refresh_tokens (token_hash, tenant_id, family_id, app_id, subject_type, subject_id, session_id,
                org_id, scopes, auth_time, amr, expires_at, dpop_jkt, authorization_details, project_id, x5t_s256)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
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
    .bind(&r.dpop_jkt)
    .bind(&r.authorization_details)
    .bind(&r.project_id)
    .bind(&r.x5t_s256)
    .execute(conn)
    .await?;
    Ok(())
}

const REFRESH_COLS: &str = "family_id, app_id, subject_type, subject_id, session_id, org_id, scopes, auth_time, amr, used_at, \
                            revoked_at, expires_at, dpop_jkt, x5t_s256, authorization_details, project_id";

/// Reads a refresh token without locking it (see [`code`]).
pub async fn refresh(pool: &PgPool, tenant_id: TenantId, hash: &[u8; 32]) -> Result<Option<Refresh>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {REFRESH_COLS} FROM refresh_tokens WHERE token_hash = $1 AND tenant_id = $2")))
        .bind(hash.as_slice())
        .bind(tenant_id.to_string())
        .fetch_optional(pool)
        .await?)
}

pub async fn lock_refresh(conn: &mut PgConnection, tenant_id: TenantId, hash: &[u8; 32]) -> Result<Option<Refresh>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {REFRESH_COLS} FROM refresh_tokens WHERE token_hash = $1 AND tenant_id = $2 FOR UPDATE")))
        .bind(hash.as_slice())
        .bind(tenant_id.to_string())
        .fetch_optional(conn)
        .await?)
}

pub async fn mark_refresh_used(conn: &mut PgConnection, hash: &[u8; 32]) -> Result<()> {
    sqlx::query("UPDATE refresh_tokens SET used_at = now() WHERE token_hash = $1").bind(hash.as_slice()).execute(conn).await?;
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
    let r: Option<(i32,)> =
        sqlx::query_as("SELECT 1 FROM revoked_tokens WHERE jti = $1 AND tenant_id = $2").bind(jti).bind(tenant_id.to_string()).fetch_optional(pool).await?;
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
        "DELETE FROM sessions WHERE expires_at < now() - interval '1 day' OR revoked_at < now() - interval '1 day'",
        "DELETE FROM otp_challenges WHERE expires_at < now() - interval '1 day'",
        "DELETE FROM federation_states WHERE expires_at < now() - interval '1 day'",
        "DELETE FROM credentials WHERE NOT confirmed AND created_at < now() - interval '1 day'",
        "DELETE FROM used_jtis WHERE expires_at < now()",
        "DELETE FROM par_requests WHERE expires_at < now() - interval '1 day'",
        "DELETE FROM device_codes WHERE expires_at < now() - interval '1 day'",
        "DELETE FROM backchannel_requests WHERE expires_at < now() - interval '1 day'",
        "DELETE FROM invitations WHERE expires_at < now() - interval '30 days'",
        "DELETE FROM saml_sessions WHERE session_id IS NULL AND created_at < now() - interval '1 day'",
        "DELETE FROM saml_logouts WHERE expires_at < now() - interval '1 day'",
    ] {
        n += sqlx::query(q).execute(pool).await?.rows_affected();
    }
    Ok(n)
}

/// Records a one-time JWT id; false if it was already used (replay).
pub async fn use_jti(pool: &PgPool, jti_hash: &[u8; 32], expires_at: OffsetDateTime) -> Result<bool> {
    let r = sqlx::query("INSERT INTO used_jtis (jti_hash, expires_at) VALUES ($1, $2) ON CONFLICT (jti_hash) DO NOTHING")
        .bind(jti_hash.as_slice())
        .bind(expires_at)
        .execute(pool)
        .await?;
    Ok(r.rows_affected() == 1)
}
