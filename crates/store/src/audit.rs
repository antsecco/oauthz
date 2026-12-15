//! Auditing is built into the write path.
//!
//! Every mutation runs inside an [`AuditedTx`]. Its `commit` writes the
//! recorded audit events **in the same database transaction** as the change
//! and refuses to commit if no event was recorded. Committing also enqueues
//! webhook deliveries for matching Actions executions (transactional outbox),
//! so "changed but not audited" and "audited but webhook lost" cannot happen.
//!
//! Non-mutating security events (failed logins, token use, …) are written
//! with [`record`].

use std::net::IpAddr;

use oauthz_zid::{EventId, OrgId, TenantId, Zid};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use time::OffsetDateTime;

use crate::error::{Result, StoreError};

/// Channel notified after deliveries are enqueued.
pub const DELIVERY_CHANNEL: &str = "oauthz_deliveries";

macro_rules! event_types {
    ($( $variant:ident => $s:literal, $doc:literal; )*) => {
        /// The catalog of audit event types. Webhook executions subscribe to
        /// these by exact name (`org.created`), group (`org.*`) or `*`.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum EventType { $( #[doc = $doc] #[serde(rename = $s)] $variant, )* }

        impl EventType {
            pub const ALL: &'static [EventType] = &[ $( EventType::$variant, )* ];
            pub const fn as_str(self) -> &'static str { match self { $( EventType::$variant => $s, )* } }
            pub const fn description(self) -> &'static str { match self { $( EventType::$variant => $doc, )* } }
            pub fn parse(s: &str) -> Option<Self> { match s { $( $s => Some(EventType::$variant), )* _ => None } }
            /// The part before the first dot (`org` for `org.created`).
            pub fn group(self) -> &'static str { self.as_str().split('.').next().unwrap_or("") }
        }
    };
}

event_types! {
    TenantCreated          => "tenant.created",            "A tenant was created";
    TenantUpdated          => "tenant.updated",            "A tenant was updated";
    TenantDeleted          => "tenant.deleted",            "A tenant was deleted";
    OrgCreated             => "org.created",               "An organization was created";
    OrgUpdated             => "org.updated",               "An organization was updated";
    OrgDeleted             => "org.deleted",               "An organization was deleted";
    MemberAdded            => "member.added",              "A principal was added to an organization";
    MemberRemoved          => "member.removed",            "A principal was removed from an organization";
    TeamCreated            => "team.created",              "A team was created";
    TeamDeleted            => "team.deleted",              "A team was deleted";
    ProjectCreated         => "project.created",           "A project was created";
    ProjectDeleted         => "project.deleted",           "A project was deleted";
    DomainAdded            => "domain.added",              "A custom domain was added";
    DomainVerified         => "domain.verified",           "A custom domain was verified";
    DomainVerifyFailed     => "domain.verification_failed","Custom domain verification failed";
    DomainRemoved          => "domain.removed",            "A custom domain was removed";
    UserCreated            => "user.created",              "A user was created";
    UserUpdated            => "user.updated",              "A user was updated";
    UserDeleted            => "user.deleted",              "A user was deleted";
    UserLocked             => "user.locked",               "A user was locked";
    CredentialAdded        => "user.credential_added",     "A login credential (password, passkey, TOTP) was added";
    CredentialRemoved      => "user.credential_removed",   "A login credential was removed";
    CredentialEnrolling    => "user.credential_enrollment_started", "Enrollment of a second factor was started";
    ConsentGranted         => "user.consent_granted",      "A user granted an application access";
    ConsentRevoked         => "user.consent_revoked",      "A user revoked an application's access";
    DeviceAuthorizationDecided => "user.device_authorization_decided", "A user approved or denied a device's sign-in request (RFC 8628)";
    BackchannelAuthenticationRequested => "user.backchannel_authentication_requested", "An application asked a user to approve a sign-in on another device (CIBA); the data holds the approval link, for an Actions execution to deliver";
    BackchannelAuthenticationDecided => "user.backchannel_authentication_decided", "A user approved or denied an application's backchannel sign-in request (CIBA)";
    UserRegistered         => "user.registered",           "A user signed up";
    MfaReset               => "user.mfa_reset",            "An administrator removed a user's second factors";
    PasswordReset          => "user.password_reset",       "A user reset a forgotten password with an emailed code";
    UserInvited            => "user.invited",              "A user was invited by email";
    InvitationAccepted     => "user.invitation_accepted",  "An invited user set their password and signed in";
    DeviceAdded            => "user.device_added",         "A user signed in from a device they had not used before";
    DeviceRemoved          => "user.device_removed",       "A user removed a known device";
    TeamUpdated            => "team.updated",              "A team was updated";
    TeamMemberAdded        => "team.member_added",         "A user was added to a team";
    TeamMemberRemoved      => "team.member_removed",       "A user was removed from a team";
    ProjectUpdated         => "project.updated",           "A project was updated";
    AppUpdated             => "app.updated",               "An OAuth client application was updated";
    AppDeleted             => "app.deleted",               "An OAuth client application was deleted";
    ServiceAccountUpdated  => "sa.updated",                "A service account was updated";
    IdpCreated             => "idp.created",               "An identity provider was configured";
    IdpUpdated             => "idp.updated",               "An identity provider was updated";
    IdpDeleted             => "idp.deleted",               "An identity provider was removed";
    IdentityLinked         => "user.identity_linked",      "An external identity was linked to a user";
    ScimTokenCreated       => "scim.token_created",        "A SCIM token was created";
    ScimTokenRevoked       => "scim.token_revoked",        "A SCIM token was revoked";
    RegistrationTokenCreated => "registration.token_created", "An initial access token for dynamic client registration was created";
    RegistrationTokenRevoked => "registration.token_revoked", "An initial access token for dynamic client registration was revoked";
    SetupLinkCreated       => "setup.link_created",        "A self-service SSO and SCIM setup link was created";
    SetupLinkRevoked       => "setup.link_revoked",        "A self-service SSO and SCIM setup link was revoked";
    SessionWorkspaceChanged => "session.workspace_changed", "The working organization or project changed";
    SessionRevoked         => "session.revoked",           "A session was revoked";
    LoginSucceeded         => "session.login_succeeded",   "A user signed in";
    LoginFailed            => "session.login_failed",      "A sign-in attempt failed";
    LoggedOut              => "session.logged_out",        "A session ended";
    OtpSent                => "otp.sent",                  "A one-time code was sent";
    ServiceAccountCreated  => "sa.created",                "A service account was created";
    ServiceAccountDeleted  => "sa.deleted",                "A service account was deleted";
    PatCreated             => "pat.created",               "A personal access token was created";
    PatRevoked             => "pat.revoked",               "A personal access token was revoked";
    AuthzTuplesWritten     => "authz.tuples_written",      "Authorization relationships were written or deleted";
    TargetCreated          => "action.target_created",     "An action target was created";
    TargetUpdated          => "action.target_updated",     "An action target was updated";
    TargetDeleted          => "action.target_deleted",     "An action target was deleted";
    ExecutionSet           => "action.execution_set",      "An action execution was set or removed";
    ScimProvisioned        => "scim.provisioned",          "A SCIM client created or changed a resource";
    AppCreated             => "app.created",               "An OAuth client application was created";
    AppSecretRotated       => "app.secret_rotated",        "An application's client secret was rotated";
    KeyCreated             => "key.created",               "A token signing key was generated";
    KeyRotated             => "key.rotated",               "Token signing keys were rotated";
    TokenIssued            => "token.issued",              "Tokens were issued by the token endpoint";
    TokenRevoked           => "token.revoked",             "A token was revoked";
    RefreshReuseDetected   => "token.refresh_reuse_detected", "A used refresh token was replayed; its family was revoked";
    CodeReplayDetected     => "token.code_replay_detected", "An authorization code was replayed; tokens issued from it were revoked";
    RoleCreated            => "role.created",              "A custom role was created";
    RoleUpdated            => "role.updated",              "A custom role's name or permissions changed";
    RoleDeleted            => "role.deleted",              "A custom role was deleted";
    RoleAssigned           => "role.assigned",             "A custom role was assigned to a user, service account or team";
    RoleUnassigned         => "role.unassigned",           "A custom role assignment was removed";
    ImpersonationRequested => "impersonation.requested",   "An impersonation was authorized and its sign-in ticket issued";
    ImpersonationStarted   => "impersonation.started",     "Someone started acting as a user";
    ImpersonationEnded     => "impersonation.ended",       "An impersonation ended (stopped, expired or revoked)";
}

impl std::fmt::Display for EventType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    User,
    Sa,
    /// An OAuth client authenticating as itself.
    App,
    System,
    Anonymous,
}

impl ActorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Sa => "sa",
            Self::App => "app",
            Self::System => "system",
            Self::Anonymous => "anonymous",
        }
    }
}

/// Who performed an action.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Actor {
    pub kind: ActorKind,
    pub id: Option<Zid>,
    /// The credential used (PAT id, session id, …).
    pub cred_id: Option<Zid>,
    /// The person acting as `id` while impersonating them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impersonator: Option<Zid>,
}

impl Actor {
    pub fn system() -> Self {
        Self { kind: ActorKind::System, id: None, cred_id: None, impersonator: None }
    }
    pub fn anonymous() -> Self {
        Self { kind: ActorKind::Anonymous, id: None, cred_id: None, impersonator: None }
    }
}

/// Request metadata attached to every event.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RequestMeta {
    pub request_id: Option<String>,
    pub ip: Option<IpAddr>,
    pub user_agent: Option<String>,
}

/// Context for recording events: the tenant they belong to, the actor and
/// the request.
#[derive(Debug, Clone)]
pub struct AuditCtx {
    pub tenant_id: TenantId,
    pub actor: Actor,
    pub meta: RequestMeta,
}

/// An event to record.
#[derive(Debug, Clone)]
pub struct Event {
    pub event_type: EventType,
    /// Defaults to the context's tenant.
    pub tenant_id: Option<TenantId>,
    pub org_id: Option<OrgId>,
    pub resource: Option<Zid>,
    pub data: Value,
}

impl Event {
    pub fn new(event_type: EventType) -> Self {
        Self { event_type, tenant_id: None, org_id: None, resource: None, data: json!({}) }
    }
    pub fn resource(mut self, z: impl Into<Zid>) -> Self {
        self.resource = Some(z.into());
        self
    }
    pub fn org(mut self, o: OrgId) -> Self {
        self.org_id = Some(o);
        self
    }
    pub fn org_opt(mut self, o: Option<OrgId>) -> Self {
        self.org_id = o;
        self
    }
    /// Record the event in a different tenant than the actor's.
    pub fn in_tenant(mut self, t: TenantId) -> Self {
        self.tenant_id = Some(t);
        self
    }
    pub fn data(mut self, d: Value) -> Self {
        self.data = d;
        self
    }
}

/// A database transaction that must record at least one audit event.
pub struct AuditedTx {
    tx: Transaction<'static, Postgres>,
    ctx: AuditCtx,
    pending: Vec<Event>,
}

impl AuditedTx {
    pub async fn begin(pool: &PgPool, ctx: AuditCtx) -> Result<Self> {
        Ok(Self { tx: pool.begin().await?, ctx, pending: Vec::new() })
    }

    pub fn conn(&mut self) -> &mut PgConnection {
        &mut self.tx
    }

    pub fn ctx(&self) -> &AuditCtx {
        &self.ctx
    }

    pub fn ctx_mut(&mut self) -> &mut AuditCtx {
        &mut self.ctx
    }

    pub fn record(&mut self, mut event: Event) {
        // Pin the tenant now: a later `set_tenant` must not move this event.
        event.tenant_id.get_or_insert(self.ctx.tenant_id);
        self.pending.push(event);
    }

    /// Switches the tenant that subsequent writes and events belong to (the
    /// actor is unchanged). Used by system operations such as provisioning a
    /// tenant together with its first admin.
    pub fn set_tenant(&mut self, tenant_id: TenantId) {
        self.ctx.tenant_id = tenant_id;
    }

    /// Writes all events, enqueues webhook deliveries and commits.
    /// Returns the ids of the recorded events.
    pub async fn commit(mut self) -> Result<Vec<EventId>> {
        if self.pending.is_empty() {
            return Err(StoreError::Unaudited);
        }
        let events = std::mem::take(&mut self.pending);
        let mut ids = Vec::with_capacity(events.len());
        let mut enqueued = 0;
        for ev in &events {
            let (eid, n) = insert_event(&mut self.tx, &self.ctx, ev).await?;
            ids.push(eid);
            enqueued += n;
        }
        if enqueued > 0 {
            sqlx::query("SELECT pg_notify($1, '')").bind(DELIVERY_CHANNEL).execute(&mut *self.tx).await?;
        }
        self.tx.commit().await?;
        Ok(ids)
    }
}

/// Records standalone events (no accompanying data change).
pub async fn record(pool: &PgPool, ctx: AuditCtx, events: impl IntoIterator<Item = Event>) -> Result<Vec<EventId>> {
    let mut tx = AuditedTx::begin(pool, ctx).await?;
    for e in events {
        tx.record(e);
    }
    tx.commit().await
}

/// Inserts one event and its outbox rows. Returns the event id and the
/// number of deliveries enqueued.
async fn insert_event(conn: &mut PgConnection, ctx: &AuditCtx, ev: &Event) -> Result<(EventId, u64)> {
    let event_id = EventId::generate();
    let tenant_id = ev.tenant_id.unwrap_or(ctx.tenant_id);
    // Chain to the tenant's previous event. The lock is held until commit,
    // so the chain stays linear under concurrent transactions.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('audit:' || $1, 0))").bind(tenant_id.to_string()).execute(&mut *conn).await?;
    let prev: Option<(Vec<u8>,)> = sqlx::query_as("SELECT hash FROM audit_events WHERE tenant_id = $1 AND hash IS NOT NULL ORDER BY seq DESC LIMIT 1")
        .bind(tenant_id.to_string())
        .fetch_optional(&mut *conn)
        .await?;
    let (created_at,): (OffsetDateTime,) = sqlx::query_as(
        "INSERT INTO audit_events
            (id, tenant_id, org_id, event_type, actor_type, actor_id, actor_cred_id,
             resource_type, resource_id, request_id, ip, user_agent, data, impersonator_id, created_at, prev_hash, hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, now(), $15,
                 audit_event_digest($15, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, now()))
         RETURNING created_at",
    )
    .bind(event_id.to_string())
    .bind(tenant_id.to_string())
    .bind(ev.org_id.map(|o| o.to_string()))
    .bind(ev.event_type.as_str())
    .bind(ctx.actor.kind.as_str())
    .bind(ctx.actor.id.map(|z| z.to_string()))
    .bind(ctx.actor.cred_id.map(|z| z.to_string()))
    .bind(ev.resource.map(|z| z.kind().as_str()))
    .bind(ev.resource.map(|z| z.to_string()))
    .bind(&ctx.meta.request_id)
    .bind(ctx.meta.ip.map(ipnet::IpNet::from))
    .bind(&ctx.meta.user_agent)
    .bind(&ev.data)
    .bind(ctx.actor.impersonator.map(|z| z.to_string()))
    .bind(prev.map(|(h,)| h))
    .fetch_one(&mut *conn)
    .await?;

    // Outbox: one delivery per target of every matching event execution.
    let payload = json!({
        "event_id": event_id,
        "event_type": ev.event_type,
        "tenant_id": tenant_id,
        "org_id": ev.org_id,
        "resource": ev.resource.map(|z| json!({"type": z.kind().as_str(), "id": z})),
        "actor": {"type": ctx.actor.kind, "id": ctx.actor.id, "impersonator_id": ctx.actor.impersonator},
        "request_id": ctx.meta.request_id,
        "created_at": created_at.format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
        "data": ev.data,
    });
    let conditions = ["event:*".to_owned(), format!("event:{}.*", ev.event_type.group()), format!("event:{}", ev.event_type.as_str())];
    let res = sqlx::query(
        "INSERT INTO action_deliveries (tenant_id, target_id, event_id, payload)
         SELECT DISTINCT e.tenant_id, t.id, $3, $4
           FROM action_executions e
           CROSS JOIN LATERAL unnest(e.target_ids) AS tid(id)
           JOIN action_targets t ON t.id = tid.id AND t.tenant_id = e.tenant_id
          WHERE e.tenant_id = $1 AND e.condition = ANY($2)",
    )
    .bind(tenant_id.to_string())
    .bind(&conditions[..])
    .bind(event_id.to_string())
    .bind(&payload)
    .execute(&mut *conn)
    .await?;
    Ok((event_id, res.rows_affected()))
}

// ---------------------------------------------------------------------------
// Querying
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct AuditRecord {
    pub seq: i64,
    pub id: String,
    pub tenant_id: String,
    pub org_id: Option<String>,
    pub event_type: String,
    pub actor_type: String,
    pub actor_id: Option<String>,
    pub actor_cred_id: Option<String>,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub request_id: Option<String>,
    pub ip: Option<ipnet::IpNet>,
    pub user_agent: Option<String>,
    pub data: Value,
    pub impersonator_id: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuditQuery {
    /// Exact type (`org.created`) or group prefix (`org.*`).
    pub event_type: Option<String>,
    pub actor_id: Option<String>,
    pub resource_id: Option<String>,
    pub org_id: Option<String>,
    /// Only events performed while this person was impersonating someone.
    pub impersonator_id: Option<String>,
    /// Return events with `seq` lower than this (pagination cursor).
    pub before_seq: Option<i64>,
    pub limit: Option<i64>,
}

/// Newest-first audit events of a tenant.
pub async fn query(pool: &PgPool, tenant_id: TenantId, q: &AuditQuery) -> Result<Vec<AuditRecord>> {
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let (type_exact, type_prefix) = match q.event_type.as_deref() {
        Some(t) if t.ends_with(".*") => (None, Some(format!("{}.%", &t[..t.len() - 2]))),
        Some("*") | None => (None, None),
        Some(t) => (Some(t.to_owned()), None),
    };
    Ok(sqlx::query_as(
        "SELECT seq, id, tenant_id, org_id, event_type, actor_type, actor_id, actor_cred_id,
                resource_type, resource_id, request_id, ip, user_agent, data, impersonator_id, created_at
           FROM audit_events
          WHERE tenant_id = $1
            AND ($2::text IS NULL OR event_type = $2)
            AND ($3::text IS NULL OR event_type LIKE $3)
            AND ($4::text IS NULL OR actor_id = $4)
            AND ($5::text IS NULL OR resource_id = $5)
            AND ($6::text IS NULL OR org_id = $6)
            AND ($7::bigint IS NULL OR seq < $7)
            AND ($9::text IS NULL OR impersonator_id = $9)
          ORDER BY seq DESC
          LIMIT $8",
    )
    .bind(tenant_id.to_string())
    .bind(type_exact)
    .bind(type_prefix)
    .bind(&q.actor_id)
    .bind(&q.resource_id)
    .bind(&q.org_id)
    .bind(q.before_seq)
    .bind(limit)
    .bind(&q.impersonator_id)
    .fetch_all(pool)
    .await?)
}

/// Deletes events older than `older_than` for a tenant (retention).
pub async fn apply_retention(pool: &PgPool, tenant_id: TenantId, older_than: OffsetDateTime) -> Result<u64> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('oauthz.audit_retention', 'on', true)").execute(&mut *tx).await?;
    let n = sqlx::query("DELETE FROM audit_events WHERE tenant_id = $1 AND created_at < $2")
        .bind(tenant_id.to_string())
        .bind(older_than)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.commit().await?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::EventType;

    #[test]
    fn catalog_is_consistent() {
        for e in EventType::ALL {
            assert_eq!(EventType::parse(e.as_str()), Some(*e));
            assert!(e.as_str().contains('.'));
            assert_eq!(e.to_string(), e.as_str());
            assert_eq!(serde_json::to_value(e).unwrap(), e.as_str());
        }
    }
}

/// Result of checking a tenant's audit chain.
#[derive(Debug, serde::Serialize)]
pub struct ChainReport {
    /// Events carrying a hash (written since chaining was introduced).
    pub chained: i64,
    /// Events without a hash (older).
    pub unchained: i64,
    /// `seq` of events whose content no longer matches their hash, or whose
    /// `prev_hash` is not the previous event's hash (first 20).
    pub broken: Vec<i64>,
    pub ok: bool,
}

/// Recomputes every hash of a tenant's chain in the database.
pub async fn verify_chain(pool: &PgPool, tenant_id: TenantId) -> Result<ChainReport> {
    let (chained, unchained): (i64, i64) =
        sqlx::query_as("SELECT count(*) FILTER (WHERE hash IS NOT NULL), count(*) FILTER (WHERE hash IS NULL) FROM audit_events WHERE tenant_id = $1")
            .bind(tenant_id.to_string())
            .fetch_one(pool)
            .await?;
    let broken: Vec<(i64,)> = sqlx::query_as(
        "SELECT seq FROM (
            SELECT seq, hash,
                   audit_event_digest(prev_hash, id, tenant_id, org_id, event_type, actor_type, actor_id, actor_cred_id,
                                      resource_type, resource_id, request_id, ip, user_agent, data, impersonator_id, created_at) AS digest,
                   prev_hash, lag(hash) OVER (ORDER BY seq) AS prev, row_number() OVER (ORDER BY seq) AS n
              FROM audit_events WHERE tenant_id = $1 AND hash IS NOT NULL
         ) c
         WHERE digest <> hash OR (n > 1 AND prev_hash IS DISTINCT FROM prev)
         ORDER BY seq LIMIT 20",
    )
    .bind(tenant_id.to_string())
    .fetch_all(pool)
    .await?;
    let broken: Vec<i64> = broken.into_iter().map(|(s,)| s).collect();
    Ok(ChainReport { chained, unchained, ok: broken.is_empty(), broken })
}

/// An audit event (alias `e`) as the JSON object used by export and
/// streaming.
const AUDIT_JSON: &str = "jsonb_build_object(
    'seq', e.seq, 'id', e.id, 'tenant_id', e.tenant_id, 'org_id', e.org_id, 'event_type', e.event_type,
    'actor_type', e.actor_type, 'actor_id', e.actor_id, 'actor_cred_id', e.actor_cred_id,
    'resource_type', e.resource_type, 'resource_id', e.resource_id, 'request_id', e.request_id,
    'ip', e.ip::text, 'user_agent', e.user_agent, 'data', e.data, 'impersonator_id', e.impersonator_id,
    'created_at', e.created_at, 'prev_hash', encode(e.prev_hash, 'hex'), 'hash', encode(e.hash, 'hex'))";

/// Oldest-first events after `after_seq`, with their chain hashes (hex),
/// for export.
pub async fn export_page(pool: &PgPool, tenant_id: TenantId, after_seq: i64, limit: i64) -> Result<Vec<serde_json::Value>> {
    let rows: Vec<(serde_json::Value,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        // AUDIT_JSON is a constant SQL expression.
        "SELECT {AUDIT_JSON} FROM audit_events e WHERE tenant_id = $1 AND seq > $2 ORDER BY seq LIMIT $3"
    )))
    .bind(tenant_id.to_string())
    .bind(after_seq)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(v,)| v).collect())
}

/// The queue that streams audit events to external sinks (see migration
/// 0013). Queue maintenance is not itself audited.
pub mod stream {
    use super::AUDIT_JSON;
    use crate::error::Result;
    use sqlx::{PgPool, Postgres, Transaction};

    /// Registers (or refreshes) sinks: events committed from now on are
    /// queued for them.
    pub async fn register(pool: &PgPool, names: &[String]) -> Result<()> {
        if names.is_empty() {
            return Ok(());
        }
        sqlx::query(
            "INSERT INTO audit_sinks (name) SELECT unnest($1::text[])
             ON CONFLICT (name) DO UPDATE SET last_seen_at = now()",
        )
        .bind(names)
        .execute(pool)
        .await?;
        Ok(())
    }

    /// Drops sinks no instance has refreshed for `days`, with their backlog.
    pub async fn expire(pool: &PgPool, days: i32) -> Result<u64> {
        let r = sqlx::query("DELETE FROM audit_sinks WHERE last_seen_at < now() - make_interval(days => $1)").bind(days).execute(pool).await?;
        Ok(r.rows_affected())
    }

    /// Locks up to `limit` of the oldest queued events of `sink` that no
    /// other instance holds, returning `(seq, event)`.
    pub async fn claim(tx: &mut Transaction<'static, Postgres>, sink: &str, limit: i64) -> Result<Vec<(i64, serde_json::Value)>> {
        let rows: Vec<(i64, serde_json::Value)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            // AUDIT_JSON is a constant SQL expression.
            "SELECT q.seq, {AUDIT_JSON} FROM audit_sink_queue q JOIN audit_events e ON e.seq = q.seq
              WHERE q.sink = $1 ORDER BY q.seq LIMIT $2 FOR UPDATE OF q SKIP LOCKED"
        )))
        .bind(sink)
        .bind(limit)
        .fetch_all(&mut **tx)
        .await?;
        Ok(rows)
    }

    /// Removes delivered (or filtered-out) events from the sink's queue.
    pub async fn ack(tx: &mut Transaction<'static, Postgres>, sink: &str, seqs: &[i64]) -> Result<()> {
        sqlx::query("DELETE FROM audit_sink_queue WHERE sink = $1 AND seq = ANY($2)").bind(sink).bind(seqs).execute(&mut **tx).await?;
        Ok(())
    }

    /// Events waiting for `sink`.
    pub async fn backlog(pool: &PgPool, sink: &str) -> Result<i64> {
        Ok(sqlx::query_scalar("SELECT count(*) FROM audit_sink_queue WHERE sink = $1").bind(sink).fetch_one(pool).await?)
    }
}
