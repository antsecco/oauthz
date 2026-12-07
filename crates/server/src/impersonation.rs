//! Impersonation: acting as another user, with a reason, for a limited time,
//! with every action audited under the real person's name.
//!
//! Who may impersonate whom:
//! * `system:platform#can_impersonate` (super admins, and anyone granted the
//!   platform `impersonator` role) may impersonate users of any tenant;
//! * `tenant:<id>#can_impersonate` may impersonate users of that tenant;
//! * `org:<id>#can_impersonate` (inherited down the org tree) may impersonate
//!   members of that org and its sub-orgs.
//!
//! Impersonation is a separate permission that custom roles can import;
//! tenant and org admins do not hold it implicitly. Escalation guards:
//! nobody impersonates a super admin; impersonating a tenant admin needs the
//! platform permission or tenant admin yourself; org-level impersonators
//! cannot impersonate tenant-level impersonators, nor admins of the org they
//! impersonate through unless they are admins of it too. Impersonation is
//! started from a browser session with a recent sign-in, never from another
//! impersonation, and cannot touch credentials or tokens.
//!
//! Flow: `POST …/impersonate` authorizes and returns a single-use URL on the
//! target tenant's host (`/login/impersonate?ticket=…`). Opening it creates a
//! session for the target user marked with the impersonation (its sign-in
//! events are the actor's, so assurance reflects the person actually present)
//! and keeps the actor's own session cookie aside. Stopping ends the session
//! and restores the actor's. Tokens issued through the session carry an RFC
//! 8693 `act` claim.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use oauthz_authz::ObjectRef;
use oauthz_domain::{AuthEvent, Principal, User, UserState};
use oauthz_store::impersonation::{self as store, DEFAULT_MINUTES, Impersonation, ImpersonationQuery, MAX_MINUTES, NewImpersonation};
use oauthz_store::oauth::{self as oauth_store, NewSession};
use oauthz_store::{Actor, ActorKind, AuditCtx, AuditedTx, EventType, RequestMeta};
use oauthz_zid::{ImpersonationId, TenantId, UserId, Zid};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::{Auth, Meta, SYSTEM_OBJECT};
use crate::error::ApiError;
use crate::oauth::{SESSION_COOKIE, cookie, hash, now, random_token, set_cookie};
use crate::state::AppState;
use crate::tenancy::{Tenancy, tenant_base_url};

/// Cookie holding the impersonator's own session while they impersonate on
/// the same host, restored when they stop.
pub const PREVIOUS_SESSION_COOKIE: &str = "oauthz_session_prev";

/// Management API routes (under `/api/v1`).
pub fn api_router() -> Router<AppState> {
    Router::new()
        .route("/users/{id}/impersonate", post(start))
        .route("/users/{id}/impersonation", get(check))
        .route("/impersonations", get(list))
        .route("/impersonations/{id}", delete(revoke))
        .route("/me/impersonation", get(current).delete(stop))
        .route("/system/tenants/{id}/impersonate", post(start_platform))
        .route("/system/impersonators", get(list_platform_impersonators))
        .route("/system/impersonators/{principal}", axum::routing::put(grant_platform).delete(revoke_platform))
}

/// Browser routes (on the target tenant's host).
pub fn login_router() -> Router<AppState> {
    Router::new().route("/login/impersonate", get(redeem)).route("/login/impersonate/restore", post(restore)).route("/login/impersonation", get(login_banner))
}

/// The banner data for the hosted login pages, which may be visited without
/// a session: `{"impersonation": null}` unless this browser is impersonating.
async fn login_banner(State(s): State<AppState>, t: Tenancy, headers: HeaderMap) -> Json<Value> {
    let none = || Json(json!({"impersonation": null}));
    let Some(raw) = cookie(&s, &headers, SESSION_COOKIE, "/") else { return none() };
    let Ok(Some(sess)) = oauth_store::session_by_token(&s.db, t.tenant_id, &hash(raw)).await else { return none() };
    if sess.impersonation_id.is_none() {
        return none();
    }
    let Ok(Some(i)) = store::active_for_session(&s.db, &sess.id.to_string()).await else { return none() };
    let Ok(target) = oauthz_store::users::get(&s.db, t.tenant_id, i.target_user_id).await else { return none() };
    Json(json!({"impersonation": banner(&i, &target)}))
}

/// After an impersonation ended on its own (expired or revoked), puts the
/// impersonator's own session back from the cookie kept aside, if it is
/// still valid. A running impersonation must be stopped instead.
async fn restore(State(s): State<AppState>, t: Tenancy, headers: HeaderMap) -> Response {
    if !crate::auth::has_csrf_header(&headers) {
        return ApiError::forbidden("missing CSRF header").into_response();
    }
    if let Some(cur) = cookie(&s, &headers, SESSION_COOKIE, "/")
        && let Ok(Some(sess)) = oauth_store::session_by_token(&s.db, t.tenant_id, &hash(cur)).await
        && sess.impersonation_id.is_some()
        && store::active_for_session(&s.db, &sess.id.to_string()).await.ok().flatten().is_some()
    {
        return ApiError::bad_request("the impersonation is still running; stop it instead").into_response();
    }
    let mut cookies = vec![set_cookie(&s, PREVIOUS_SESSION_COOKIE, "", "/", 0)];
    let mut restored = false;
    if let Some(prev) = cookie(&s, &headers, PREVIOUS_SESSION_COOKIE, "/")
        && let Ok(Some(sess)) = oauth_store::session_by_token(&s.db, t.tenant_id, &hash(prev)).await
        && sess.impersonation_id.is_none()
    {
        cookies.push(set_cookie(&s, SESSION_COOKIE, prev, "/", (sess.expires_at - now()).whole_seconds().max(0)));
        restored = true;
    } else {
        cookies.push(set_cookie(&s, SESSION_COOKIE, "", "/", 0));
    }
    let mut resp = Json(json!({"restored": restored, "redirect": s.config.routes.public("/ui/")})).into_response();
    for c in cookies {
        if let Ok(v) = c.parse() {
            resp.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    resp
}

/// How the actor holds the permission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Via {
    Platform,
    Tenant,
    Org(oauthz_zid::OrgId),
}

impl Via {
    fn as_str(&self) -> &'static str {
        match self {
            Via::Platform => "platform",
            Via::Tenant => "tenant",
            Via::Org(_) => "org",
        }
    }
}

fn denied(msg: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::FORBIDDEN, "impersonation_denied", msg)
}

/// Is `user` a super admin? (Super admins are users of the default tenant.)
async fn is_super_admin(s: &AppState, user: UserId) -> Result<bool, ApiError> {
    let default = oauthz_store::tenants::default_tenant(&s.db).await?;
    let in_default: Option<(i32,)> = sqlx::query_as("SELECT 1 FROM users WHERE id = $1 AND tenant_id = $2")
        .bind(user.to_string())
        .bind(default.id.to_string())
        .fetch_optional(&s.db)
        .await?;
    if in_default.is_none() {
        return Ok(false);
    }
    Ok(s.authz(default.id).check(&SYSTEM_OBJECT.parse().expect("valid"), "super_admin", &ObjectRef::from_zid(user).subject()).await?)
}

/// Does the caller hold the platform-wide impersonation permission? Only
/// principals of the default tenant, calling through it, can.
pub async fn platform_impersonator(s: &AppState, auth: &Auth) -> Result<bool, ApiError> {
    let default = oauthz_store::tenants::default_tenant(&s.db).await?;
    if auth.tenancy.tenant_id != default.id || auth.org_scope.is_some() {
        return Ok(false);
    }
    Ok(s.authz(default.id).check(&SYSTEM_OBJECT.parse().expect("valid"), "can_impersonate", &auth.subject()).await?)
}

/// Can the caller impersonate anyone at all? (Drives the console.)
pub async fn may_impersonate_someone(s: &AppState, auth: &Auth) -> Result<bool, ApiError> {
    if auth.impersonation.is_some() || !matches!(auth.principal, Principal::User(_)) {
        return Ok(false);
    }
    if auth.can_tenant(s, "can_impersonate").await? || platform_impersonator(s, auth).await? {
        return Ok(true);
    }
    // Org-level grants are inherited downwards, so checking the orgs that
    // carry an `impersonator` grant at all is enough.
    let orgs: Vec<(String,)> =
        sqlx::query_as("SELECT DISTINCT object_id FROM relation_tuples WHERE tenant_id = $1 AND object_type = 'org' AND relation = 'impersonator' LIMIT 500")
            .bind(auth.tenancy.tenant_id.to_string())
            .fetch_all(&s.db)
            .await?;
    for (o,) in orgs {
        let Ok(oid) = o.parse::<oauthz_zid::OrgId>() else { continue };
        if auth.can(s, &ObjectRef::from_zid(oid), "can_impersonate").await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Checks the caller's credential is fit to start an impersonation.
async fn check_actor(s: &AppState, auth: &Auth) -> Result<(), ApiError> {
    if auth.impersonation.is_some() {
        return Err(denied("you are already impersonating someone; stop first"));
    }
    if !matches!(auth.principal, Principal::User(_)) {
        return Err(denied("only people can impersonate"));
    }
    if auth.session_id().is_none() {
        return Err(denied("impersonation is started from a signed-in browser session, not with a token"));
    }
    crate::api::me::require_recent_auth(s, auth).await
}

/// Looks up the user `id` in the caller's tenant only: the one place
/// impersonation targets come from.
async fn target_user(s: &AppState, auth: &Auth, id: UserId) -> Result<User, ApiError> {
    Ok(oauthz_store::users::get(&s.db, auth.tenancy.tenant_id, id).await?)
}

/// Decides whether the caller may impersonate `target` (from `target_user`)
/// and how they hold the permission.
async fn authorize(s: &AppState, auth: &Auth, target: &User) -> Result<Via, ApiError> {
    let actor = auth.user_id()?;
    if actor == target.id {
        return Err(denied("you cannot impersonate yourself"));
    }
    if target.state != UserState::Active {
        return Err(denied("only active users can be impersonated"));
    }
    if is_super_admin(s, target.id).await? {
        return Err(denied("super admins cannot be impersonated"));
    }
    let via = if platform_impersonator(s, auth).await? {
        Via::Platform
    } else if auth.can_tenant(s, "can_impersonate").await? {
        Via::Tenant
    } else {
        let mut found = None;
        for m in oauthz_store::members::of_principal(&s.db, auth.tenancy.tenant_id, &target.id.to_string()).await? {
            let Ok(oid) = m.org_id.parse::<oauthz_zid::OrgId>() else { continue };
            if auth.can(s, &ObjectRef::from_zid(oid), "can_impersonate").await? {
                found = Some(oid);
                break;
            }
        }
        match found {
            Some(o) => Via::Org(o),
            None => return Err(denied("you do not have the impersonator role for this user's tenant or orgs")),
        }
    };
    let engine = s.authz(auth.tenancy.tenant_id);
    let tenant_obj = ObjectRef::from_zid(auth.tenancy.tenant_id);
    let target_subject = ObjectRef::from_zid(target.id).subject();
    if via != Via::Platform && engine.check(&tenant_obj, "can_manage", &target_subject).await? && !auth.can_tenant(s, "can_manage").await? {
        return Err(denied("impersonating a tenant administrator requires being one yourself"));
    }
    if let Via::Org(o) = via {
        if engine.check(&tenant_obj, "can_impersonate", &target_subject).await? {
            return Err(denied("org-level impersonators cannot impersonate tenant-level impersonators"));
        }
        let org_obj = ObjectRef::from_zid(o);
        if engine.check(&org_obj, "can_manage", &target_subject).await? && !auth.can(s, &org_obj, "can_manage").await? {
            return Err(denied("impersonating an administrator of this org requires being one yourself"));
        }
    }
    Ok(via)
}

#[derive(Deserialize)]
struct StartReq {
    reason: String,
    /// Length in minutes (default 30, at most 240).
    minutes: Option<i64>,
    /// Where to send the impersonator when they stop: a path of the hosted UI.
    return_to: Option<String>,
}

fn safe_return_path(routes: &crate::paths::Routes, p: Option<&str>, default: &str) -> String {
    let ui = format!("{}/", routes.get("ui"));
    match p {
        Some(p) if (p.starts_with("/ui/") || p.starts_with(&ui)) && !p.contains("//") && !p.contains('\\') && p.len() <= 512 => p.to_owned(),
        _ => routes.public(default),
    }
}

async fn actor_user(s: &AppState, auth: &Auth) -> Result<User, ApiError> {
    Ok(oauthz_store::users::get(&s.db, auth.tenancy.tenant_id, auth.user_id()?).await?)
}

#[allow(clippy::too_many_arguments)]
async fn issue_ticket(
    s: &AppState,
    auth: &Auth,
    actor: &User,
    target: &User,
    target_base: &str,
    via: &Via,
    req: &StartReq,
    return_path: &str,
) -> Result<Value, ApiError> {
    let minutes = req.minutes.unwrap_or(DEFAULT_MINUTES);
    if !(1..=MAX_MINUTES).contains(&minutes) {
        return Err(ApiError::bad_request(format!("minutes must be 1-{MAX_MINUTES}")));
    }
    let ticket = random_token();
    let actor_id = actor.id.to_string();
    let session_id = auth.session_id().map(|x| x.to_string());
    let via_org = match via {
        Via::Org(o) => Some(o.to_string()),
        _ => None,
    };
    let return_url = format!("{}{return_path}", auth.tenancy.issuer);
    let mut tx = auth.begin(s).await?;
    let i = store::create(
        &mut tx,
        NewImpersonation {
            tenant_id: target.tenant_id,
            target_user_id: target.id,
            actor_tenant_id: auth.tenancy.tenant_id,
            actor_id: &actor_id,
            actor_session_id: session_id.as_deref(),
            actor_name: actor.display_name.as_deref().or(actor.username.as_deref()),
            actor_email: actor.email.as_deref(),
            via: via.as_str(),
            via_org_id: via_org.as_deref(),
            reason: &req.reason,
            return_url: Some(&return_url),
            minutes,
            ticket_hash: &hash(&ticket),
        },
    )
    .await?;
    tx.commit().await?;
    let mut url = url::Url::parse(&s.config.routes.public_url(target_base, "/login/impersonate")).map_err(|e| ApiError::internal(e.to_string()))?;
    url.query_pairs_mut().append_pair("ticket", &ticket);
    Ok(json!({
        "impersonation": i,
        "url": url.as_str(),
        // Redeemable only while the impersonation itself lasts.
        "ticket_expires_in": store::TICKET_TTL_SECS.min(minutes * 60),
    }))
}

/// Starts impersonating a user of this tenant.
async fn start(State(s): State<AppState>, auth: Auth, Path(id): Path<UserId>, Json(req): Json<StartReq>) -> Result<(StatusCode, Json<Value>), ApiError> {
    check_actor(&s, &auth).await?;
    let target = target_user(&s, &auth, id).await?;
    let via = authorize(&s, &auth, &target).await?;
    let actor = actor_user(&s, &auth).await?;
    let return_path = safe_return_path(&s.config.routes, req.return_to.as_deref(), &format!("/ui/console/users/{id}"));
    // The impersonation runs on the host the request came to.
    let body = issue_ticket(&s, &auth, &actor, &target, &auth.tenancy.issuer.clone(), &via, &req, &return_path).await?;
    Ok((StatusCode::CREATED, Json(body)))
}

#[derive(Deserialize)]
struct PlatformStartReq {
    user_id: Option<UserId>,
    email: Option<String>,
    #[serde(flatten)]
    inner: StartReq,
}

/// Super admins and platform impersonators: impersonate a user of any
/// tenant. Returns a URL on that tenant's host.
async fn start_platform(
    State(s): State<AppState>,
    auth: Auth,
    Path(tid): Path<TenantId>,
    Json(req): Json<PlatformStartReq>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    check_actor(&s, &auth).await?;
    if !platform_impersonator(&s, &auth).await? {
        return Err(denied("platform impersonation requires the platform impersonator role"));
    }
    let tenant = oauthz_store::tenants::get(&s.db, tid).await?;
    let target = match (req.user_id, req.email.as_deref()) {
        (Some(u), _) => oauthz_store::users::get(&s.db, tid, u).await?,
        (None, Some(e)) => {
            let row: Option<(String,)> = sqlx::query_as("SELECT id FROM users WHERE tenant_id = $1 AND lower(email) = lower($2)")
                .bind(tid.to_string())
                .bind(e.trim())
                .fetch_optional(&s.db)
                .await?;
            let uid: UserId = row.and_then(|(u,)| u.parse().ok()).ok_or_else(|| ApiError::not_found("no user with that email in this tenant"))?;
            oauthz_store::users::get(&s.db, tid, uid).await?
        }
        (None, None) => return Err(ApiError::bad_request("give user_id or email")),
    };
    if auth.user_id()? == target.id {
        return Err(denied("you cannot impersonate yourself"));
    }
    if target.state != UserState::Active {
        return Err(denied("only active users can be impersonated"));
    }
    if is_super_admin(&s, target.id).await? {
        return Err(denied("super admins cannot be impersonated"));
    }
    let actor = actor_user(&s, &auth).await?;
    let return_path = safe_return_path(&s.config.routes, req.inner.return_to.as_deref(), "/ui/console/system");
    let base = tenant_base_url(&s.config, &tenant.slug, tenant.is_default);
    let body = issue_ticket(&s, &auth, &actor, &target, &base, &Via::Platform, &req.inner, &return_path).await?;
    Ok((StatusCode::CREATED, Json(body)))
}

/// Super admins: who holds the platform-wide impersonator role (besides
/// super admins, who always do).
async fn list_platform_impersonators(State(s): State<AppState>, auth: Auth) -> Result<Json<Value>, ApiError> {
    auth.require_super_admin(&s).await?;
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT subject_type, subject_id FROM relation_tuples
          WHERE tenant_id = $1 AND object_type = 'system' AND object_id = 'platform' AND relation = 'impersonator' AND subject_relation = ''
          ORDER BY created_at",
    )
    .bind(auth.tenancy.tenant_id.to_string())
    .fetch_all(&s.db)
    .await?;
    Ok(Json(json!({"impersonators": rows.into_iter().map(|(t, id)| json!({"principal_type": t, "principal_id": id})).collect::<Vec<_>>()})))
}

async fn platform_tuple(s: &AppState, auth: &Auth, principal: Zid) -> Result<oauthz_authz::Tuple, ApiError> {
    auth.require_super_admin(s).await?;
    auth.forbid_impersonation("changing platform roles")?;
    let p = crate::api::principal_of(principal)?;
    let table = match p {
        Principal::User(_) => "users",
        Principal::ServiceAccount(_) => "service_accounts",
    };
    let ok: Option<(i32,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT 1 FROM {table} WHERE id = $1 AND tenant_id = $2")))
        .bind(principal.to_string())
        .bind(auth.tenancy.tenant_id.to_string())
        .fetch_optional(&s.db)
        .await?;
    if ok.is_none() {
        return Err(ApiError::not_found("platform roles go to principals of the default tenant"));
    }
    Ok(oauthz_authz::Tuple::new(SYSTEM_OBJECT.parse().expect("valid"), "impersonator", ObjectRef::from_zid(principal).subject()))
}

async fn grant_platform(State(s): State<AppState>, auth: Auth, Path(principal): Path<Zid>) -> Result<StatusCode, ApiError> {
    let t = platform_tuple(&s, &auth, principal).await?;
    let mut tx = auth.begin(&s).await?;
    oauthz_store::tuples::write_tuples(tx.conn(), &auth.tenancy.tenant_id.to_string(), std::slice::from_ref(&t), &[]).await?;
    tx.record(oauthz_store::Event::new(EventType::AuthzTuplesWritten).resource(principal).data(json!({"writes": [t], "deletes": []})));
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_platform(State(s): State<AppState>, auth: Auth, Path(principal): Path<Zid>) -> Result<StatusCode, ApiError> {
    let t = platform_tuple(&s, &auth, principal).await?;
    let mut tx = auth.begin(&s).await?;
    oauthz_store::tuples::write_tuples(tx.conn(), &auth.tenancy.tenant_id.to_string(), &[], std::slice::from_ref(&t)).await?;
    tx.record(oauthz_store::Event::new(EventType::AuthzTuplesWritten).resource(principal).data(json!({"writes": [], "deletes": [t]})));
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Whether the caller may impersonate this user (for the console button).
async fn check(State(s): State<AppState>, auth: Auth, Path(id): Path<UserId>) -> Result<Json<Value>, ApiError> {
    let target = target_user(&s, &auth, id).await?;
    if auth.impersonation.is_some() {
        return Ok(Json(json!({"allowed": false, "reason": "you are already impersonating someone"})));
    }
    if let Err(e) = auth.user_id() {
        return Ok(Json(json!({"allowed": false, "reason": e.detail})));
    }
    Ok(Json(match authorize(&s, &auth, &target).await {
        Ok(via) => json!({"allowed": true, "via": via.as_str(), "max_minutes": MAX_MINUTES, "default_minutes": DEFAULT_MINUTES}),
        Err(e) => json!({"allowed": false, "reason": e.detail}),
    }))
}

/// Impersonation history of this tenant (auditors and admins), or the
/// caller's own as the impersonator.
async fn list(State(s): State<AppState>, auth: Auth, Query(mut q): Query<ImpersonationQuery>) -> Result<Json<Value>, ApiError> {
    if !auth.can_tenant(&s, "can_view_audit").await? {
        // Everyone may see the impersonations they performed or underwent.
        let me = auth.principal_zid().to_string();
        if q.actor_id.as_deref() != Some(&me) && q.target_user_id.as_deref() != Some(&me) {
            return Err(ApiError::forbidden("missing permission can_view_audit on the tenant"));
        }
    }
    q.limit = Some(q.limit.unwrap_or(50));
    Ok(Json(json!({"impersonations": store::list(&s.db, auth.tenancy.tenant_id, &q).await?})))
}

/// Ends an impersonation (tenant admins, or the impersonator).
async fn revoke(State(s): State<AppState>, auth: Auth, Path(id): Path<ImpersonationId>) -> Result<StatusCode, ApiError> {
    let i = store::get(&s.db, id).await.map_err(|_| ApiError::not_found("impersonation not found"))?;
    if i.tenant_id != auth.tenancy.tenant_id && i.actor_tenant_id != auth.tenancy.tenant_id {
        return Err(ApiError::not_found("impersonation not found"));
    }
    let own = i.actor_id == auth.principal_zid().to_string();
    if !own && !(i.tenant_id == auth.tenancy.tenant_id && auth.can_tenant(&s, "can_manage").await?) {
        return Err(ApiError::forbidden("only tenant administrators or the impersonator can end an impersonation"));
    }
    end(&s, &i, "revoked", &auth.audit).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Ends an impersonation and its session (audited in both tenants). One that
/// has already ended is left as it is.
async fn end(s: &AppState, i: &Impersonation, reason: &str, ctx: &AuditCtx) -> Result<(), ApiError> {
    let mut tx = AuditedTx::begin(&s.db, ctx.clone()).await?;
    if !store::end(tx.conn(), i.id, reason).await? {
        return Ok(());
    }
    store::record(&mut tx, i, EventType::ImpersonationEnded, json!({"end_reason": reason}));
    // A ticket that was never redeemed has no session to end.
    let Some(sid) = i.session_id else {
        tx.commit().await?;
        return Ok(());
    };
    let targets = oauth_store::backchannel_targets(tx.conn(), sid).await?;
    oauth_store::revoke_session(tx.conn(), i.tenant_id, sid).await?;
    tx.commit().await?;
    let tenant = oauthz_store::tenants::get(&s.db, i.tenant_id).await?;
    let t =
        Tenancy { tenant_id: tenant.id, tenant_slug: tenant.slug.clone(), org_id: None, issuer: tenant_base_url(&s.config, &tenant.slug, tenant.is_default) };
    crate::oauth::backchannel_logout(s, &t, i.target_user_id, sid, targets).await;
    Ok(())
}

/// What the banner shows.
pub fn banner(i: &Impersonation, target: &User) -> Value {
    json!({
        "id": i.id,
        "actor": {"id": i.actor_id, "name": i.actor_name, "email": i.actor_email, "tenant_id": i.actor_tenant_id},
        "target": {"id": target.id, "name": target.display_name.clone().or_else(|| target.username.clone()), "email": target.email},
        "via": i.via,
        "via_org_id": i.via_org_id,
        "reason": i.reason,
        "started_at": i.started_at.map(|t| t.unix_timestamp()),
        "expires_at": i.expires_at.unix_timestamp(),
    })
}

/// The impersonation the caller is in, if any.
async fn current(State(s): State<AppState>, auth: Auth) -> Result<Json<Value>, ApiError> {
    let Some(i) = &auth.impersonation else { return Ok(Json(json!({"impersonation": null}))) };
    let target = oauthz_store::users::get(&s.db, auth.tenancy.tenant_id, i.target_user_id).await?;
    Ok(Json(json!({"impersonation": banner(i, &target)})))
}

/// Stops the caller's impersonation: ends the session, restores the
/// impersonator's own session on this host if it was kept aside, and says
/// where to go next.
async fn stop(State(s): State<AppState>, auth: Auth, headers: HeaderMap) -> Result<Response, ApiError> {
    let Some(i) = auth.impersonation.clone() else { return Err(ApiError::bad_request("you are not impersonating anyone")) };
    if auth.session_id().is_none() {
        return Err(ApiError::bad_request("stop the impersonation from the browser session"));
    }
    end(&s, &i, "stopped", &auth.audit).await?;
    let cookies = restore_cookies(&s, &auth.tenancy, &headers, &i).await;
    let redirect = i.return_url.clone().unwrap_or_else(|| s.config.routes.public("/ui/"));
    let mut resp = Json(json!({"redirect": redirect})).into_response();
    for c in cookies {
        if let Ok(v) = c.parse() {
            resp.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    Ok(resp)
}

/// Cookies that put the impersonator's own session back (if it was kept on
/// this host and is still valid) or clear the session.
pub async fn restore_cookies(s: &AppState, t: &Tenancy, headers: &HeaderMap, i: &Impersonation) -> Vec<String> {
    let clear_prev = set_cookie(s, PREVIOUS_SESSION_COOKIE, "", "/", 0);
    if let Some(prev) = cookie(s, headers, PREVIOUS_SESSION_COOKIE, "/")
        && let Ok(Some(sess)) = oauth_store::session_by_token(&s.db, t.tenant_id, &hash(prev)).await
        && sess.user_id.to_string() == i.actor_id
        && sess.impersonation_id.is_none()
    {
        let ttl = (sess.expires_at - now()).whole_seconds().max(0);
        return vec![set_cookie(s, SESSION_COOKIE, prev, "/", ttl), clear_prev];
    }
    vec![set_cookie(s, SESSION_COOKIE, "", "/", 0), clear_prev]
}

#[derive(Deserialize)]
struct RedeemQuery {
    ticket: String,
}

fn error_page(status: StatusCode, msg: &str) -> Response {
    crate::oauth::authorize::error_page(status, &oauthz_oidc::OAuthError::new(oauthz_oidc::OAuthErrorCode::AccessDenied, msg))
}

/// Exchanges a start ticket for an impersonation session on this host.
async fn redeem(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Query(q): Query<RedeemQuery>) -> Response {
    match redeem_inner(&s, &t, &meta, &headers, &q.ticket).await {
        Ok(cookies) => {
            let mut resp = Redirect::to(&s.config.routes.public("/ui/")).into_response();
            *resp.status_mut() = StatusCode::SEE_OTHER;
            for c in cookies {
                if let Ok(v) = c.parse() {
                    resp.headers_mut().append(header::SET_COOKIE, v);
                }
            }
            resp
        }
        Err(e) => error_page(e.status, &e.detail),
    }
}

async fn redeem_inner(s: &AppState, t: &Tenancy, meta: &RequestMeta, headers: &HeaderMap, ticket: &str) -> Result<Vec<String>, ApiError> {
    let gone = || ApiError::new(StatusCode::GONE, "impersonation_link_invalid", "this impersonation link is invalid, already used or expired");
    let mut conn = s.db.acquire().await?;
    let i = store::redeem_ticket(&mut conn, t.tenant_id, &hash(ticket)).await?.ok_or_else(gone)?;
    drop(conn);
    let target = oauthz_store::users::get(&s.db, t.tenant_id, i.target_user_id).await?;
    let actor_zid: Zid = i.actor_id.parse().map_err(|_| ApiError::internal("corrupt actor id"))?;
    let ctx = AuditCtx {
        tenant_id: t.tenant_id,
        actor: Actor { kind: ActorKind::User, id: Some(target.id.into()), cred_id: None, impersonator: Some(actor_zid) },
        meta: meta.clone(),
    };
    if target.state != UserState::Active {
        abandon(s, ctx, &i, "target_inactive").await?;
        return Err(denied("the user is no longer active"));
    }
    // The impersonator must still be signed in; their sign-in events carry over.
    let events: Option<(sqlx::types::Json<Vec<AuthEvent>>,)> =
        sqlx::query_as("SELECT auth_events FROM sessions WHERE id = $1 AND revoked_at IS NULL AND expires_at > now() AND impersonation_id IS NULL")
            .bind(&i.actor_session_id)
            .fetch_optional(&s.db)
            .await?;
    let Some((events,)) = events else {
        abandon(s, ctx, &i, "actor_signed_out").await?;
        return Err(gone());
    };
    let token = random_token();
    let mut tx = AuditedTx::begin(&s.db, ctx).await?;
    let sid = oauth_store::create_session(
        tx.conn(),
        NewSession {
            tenant_id: t.tenant_id,
            user_id: target.id,
            token_hash: &hash(&token),
            auth_events: &events.0,
            ip: meta.ip,
            user_agent: meta.user_agent.as_deref(),
            expires_at: i.expires_at,
            idle_timeout_secs: oauthz_store::tenants::settings(&s.db, t.tenant_id).await?.session_idle_timeout_secs,
        },
    )
    .await?;
    store::attach_session(tx.conn(), i.id, sid).await?;
    tx.ctx_mut().actor.cred_id = Some(sid.into());
    store::record(&mut tx, &i, EventType::ImpersonationStarted, json!({"session_id": sid, "expires_at": i.expires_at.unix_timestamp()}));
    tx.commit().await?;

    let ttl = (i.expires_at - now()).whole_seconds().max(1);
    let mut cookies = vec![set_cookie(s, SESSION_COOKIE, &token, "/", ttl)];
    // Keep the impersonator's own session on this host aside, to restore it.
    if let Some(prev) = cookie(s, headers, SESSION_COOKIE, "/")
        && let Ok(Some(sess)) = oauth_store::session_by_token(&s.db, t.tenant_id, &hash(prev)).await
        && sess.user_id.to_string() == i.actor_id
        && sess.impersonation_id.is_none()
    {
        cookies.push(set_cookie(s, PREVIOUS_SESSION_COOKIE, prev, "/", (sess.expires_at - now()).whole_seconds().max(0)));
    }
    Ok(cookies)
}

/// Ends an impersonation whose ticket can no longer be redeemed, recording
/// why (the audited transaction refuses a write without an event).
async fn abandon(s: &AppState, ctx: AuditCtx, i: &Impersonation, reason: &str) -> Result<(), ApiError> {
    let mut tx = AuditedTx::begin(&s.db, ctx).await?;
    // Ended meanwhile (revoked, say): that end was recorded already.
    if store::end(tx.conn(), i.id, reason).await? {
        store::record(&mut tx, i, EventType::ImpersonationEnded, json!({"end_reason": reason}));
        tx.commit().await?;
    }
    Ok(())
}

/// Ends impersonations that ran out of time and records it (housekeeping).
pub async fn expire(s: &AppState) -> Result<u64, ApiError> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "UPDATE impersonations SET ended_at = expires_at, end_reason = 'expired', ticket_hash = NULL
          WHERE ended_at IS NULL AND expires_at <= now() RETURNING id",
    )
    .fetch_all(&s.db)
    .await?;
    for (id,) in &rows {
        let Ok(iid) = id.parse::<ImpersonationId>() else { continue };
        let Ok(i) = store::get(&s.db, iid).await else { continue };
        // A ticket that was never redeemed started nothing: nothing to end.
        // A started one is recorded even if its session was purged already.
        if i.started_at.is_none() {
            continue;
        }
        let mut tx = AuditedTx::begin(&s.db, AuditCtx { tenant_id: i.tenant_id, actor: Actor::system(), meta: RequestMeta::default() }).await?;
        if let Some(sid) = i.session_id {
            oauth_store::revoke_session(tx.conn(), i.tenant_id, sid).await?;
        }
        store::record(&mut tx, &i, EventType::ImpersonationEnded, json!({"end_reason": "expired"}));
        tx.commit().await?;
    }
    Ok(rows.len() as u64)
}

/// The RFC 8693 `act` claim for tokens issued through an impersonation
/// session.
/// The impersonation entry of an `act` claim: the claim itself, or, for a
/// delegated token (RFC 8693 nested `act`), the first nested entry that
/// carries an `impersonation_id`.
pub fn impersonation_act(act: &Value) -> Option<&Value> {
    let mut cur = act;
    for _ in 0..8 {
        if cur.get("impersonation_id").is_some() {
            return Some(cur);
        }
        cur = cur.get("act")?;
    }
    None
}

pub async fn act_claim(s: &AppState, session_id: &str) -> Option<Value> {
    let i = store::active_for_session(&s.db, session_id).await.ok().flatten()?;
    Some(json!({
        "sub": i.actor_id,
        "impersonation_id": i.id,
        "name": i.actor_name,
        "email": i.actor_email,
        "tenant_id": i.actor_tenant_id,
    }))
}

#[cfg(test)]
mod act_tests {
    use super::impersonation_act;
    use serde_json::json;

    #[test]
    fn finds_nested_impersonation() {
        let imp = json!({"sub": "admin", "impersonation_id": "i1"});
        assert_eq!(impersonation_act(&imp), Some(&imp));
        let delegated = json!({"sub": "svc", "client_id": "svc", "act": imp.clone()});
        assert_eq!(impersonation_act(&delegated), Some(&imp));
        assert_eq!(impersonation_act(&json!({"sub": "svc", "client_id": "svc"})), None);
        // Nesting is followed only so deep.
        let deep = (0..9).fold(imp.clone(), |inner, _| json!({"sub": "svc", "act": inner}));
        assert_eq!(impersonation_act(&deep), None);
    }
}
