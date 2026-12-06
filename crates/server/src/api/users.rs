//! Users of the tenant (administration). Self-service lives in `me.rs`.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use oauthz_authz::ObjectRef;
use oauthz_domain::{Principal, User, UserState};
use oauthz_store::credentials;
use oauthz_store::users::{self, NewUser, UserPatch};
use oauthz_zid::{CredentialId, SessionId, UserId};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/users", get(list).post(create))
        .route("/users/{id}", get(get_one).patch(update).delete(remove))
        .route("/users/{id}/password", put(set_password))
        .route("/users/{id}/invite", post(invite))
        .route("/users/{id}/state", put(set_state))
        .route("/users/{id}/sessions", get(sessions).delete(end_sessions))
        .route("/users/{id}/sessions/{sid}", delete(end_session))
        .route("/users/{id}/credentials", get(list_credentials))
        .route("/users/{id}/credentials/{cid}", delete(remove_credential))
        .route("/users/{id}/mfa", delete(reset_mfa))
        .route("/users/{id}/unlock", post(unlock))
        .route("/users/{id}/memberships", get(memberships))
        .route("/users/{id}/identities", get(identities))
        .route("/users/{id}/tokens", get(tokens))
        .route("/users/{id}/tokens/{tid}", delete(revoke_token))
}

#[derive(Deserialize)]
struct CreateUser {
    #[serde(flatten)]
    user: NewUser,
    password: Option<String>,
}

pub(crate) async fn hash_password(s: &AppState, tenant_id: oauthz_zid::TenantId, password: String) -> Result<String, ApiError> {
    crate::passwords::check(s, tenant_id, &password).await?;
    s.hash_password(password).await
}

/// Read access to another user's account details.
async fn admin_read(s: &AppState, auth: &Auth, id: UserId) -> Result<User, ApiError> {
    auth.require_tenant(s, "can_manage").await?;
    Ok(users::get(&s.db, auth.tenancy.tenant_id, id).await?)
}

/// Changes to another user's account. Super admins and platform
/// impersonators (default tenant) can only be changed by super admins:
/// otherwise a default-tenant administrator could reset a super admin's
/// password or MFA and take over the platform.
async fn admin(s: &AppState, auth: &Auth, id: UserId) -> Result<User, ApiError> {
    let u = admin_read(s, auth, id).await?;
    protect_platform_principal(s, auth, id).await?;
    Ok(u)
}

async fn protect_platform_principal(s: &AppState, auth: &Auth, id: UserId) -> Result<(), ApiError> {
    if auth.principal_zid() != id.untyped()
        && crate::confine::is_platform_principal(s, auth.tenancy.tenant_id, &ObjectRef::from_zid(id)).await?
        && auth.require_super_admin(s).await.is_err()
    {
        return Err(ApiError::forbidden("only super admins can change the accounts of platform administrators"));
    }
    Ok(())
}

async fn create(State(s): State<AppState>, auth: Auth, Json(req): Json<CreateUser>) -> Result<(StatusCode, Json<User>), ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    let phc = match req.password {
        Some(p) => Some(hash_password(&s, auth.tenancy.tenant_id, p).await?),
        None => None,
    };
    let mut tx = auth.begin(&s).await?;
    let user = users::create(&mut tx, &req.user, phc.as_deref()).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(user)))
}

#[derive(Deserialize)]
struct SetPassword {
    password: String,
    /// End the user's sessions (default true).
    #[serde(default = "yes")]
    end_sessions: bool,
}

fn yes() -> bool {
    true
}

async fn set_password(State(s): State<AppState>, auth: Auth, Path(id): Path<UserId>, Json(req): Json<SetPassword>) -> Result<StatusCode, ApiError> {
    auth.forbid_impersonation("setting passwords")?;
    admin(&s, &auth, id).await?;
    let phc = hash_password(&s, auth.tenancy.tenant_id, req.password).await?;
    let targets = if req.end_sessions { crate::oauth::logout_targets(&s, auth.tenancy.tenant_id, id).await? } else { vec![] };
    let mut tx = auth.begin(&s).await?;
    users::set_password(&mut tx, id, &phc).await?;
    if req.end_sessions {
        users::end_all_sessions(&mut tx, id).await?;
    }
    tx.commit().await?;
    crate::oauth::notify_logouts(&s, &auth.tenancy, id, targets).await;
    Ok(StatusCode::NO_CONTENT)
}

/// How long an invitation link stays valid.
const INVITE_TTL: time::Duration = time::Duration::days(7);

/// Emails the user a single-use link to set their password. A new invitation
/// revokes earlier pending ones.
async fn invite(State(s): State<AppState>, auth: Auth, Path(id): Path<UserId>) -> Result<Json<Value>, ApiError> {
    auth.forbid_impersonation("inviting users")?;
    let user = admin(&s, &auth, id).await?;
    if user.state != UserState::Active {
        return Err(ApiError::bad_request("only active users can be invited"));
    }
    let Some(email) = user.email.clone() else {
        return Err(ApiError::bad_request("the user has no email address"));
    };
    let token = crate::oauth::random_token();
    let expires_at = time::OffsetDateTime::now_utc() + INVITE_TTL;
    let mut tx = auth.begin(&s).await?;
    let iid = oauthz_store::invitations::create(&mut tx, id, &crate::oauth::hash(&token), expires_at).await?;
    let link = s.config.routes.public_url(&auth.tenancy.issuer, &format!("/ui/invite?token={token}"));
    let tenant = oauthz_store::tenants::get(&s.db, auth.tenancy.tenant_id).await?;
    // Send before committing: if delivery fails, no invitation is left behind.
    crate::providers::send_email(
        &s,
        auth.tenancy.tenant_id,
        &oauthz_authn::sender::EmailMessage {
            to: email,
            subject: format!("You're invited to {}", tenant.name),
            text: format!("You have been invited to {}. Set your password here (the link expires in 7 days):\n\n{link}\n", tenant.name),
            html: None,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"invitation_id": iid, "expires_at": expires_at.format(&time::format_description::well_known::Rfc3339).ok()})))
}

async fn get_one(State(s): State<AppState>, auth: Auth, Path(id): Path<UserId>) -> Result<Json<Value>, ApiError> {
    // Users may read themselves; otherwise tenant admins and tenant-level
    // impersonators (who need to find the user they help).
    if auth.principal_zid() != id.untyped() && !auth.can_tenant(&s, "can_impersonate").await? {
        auth.require_tenant(&s, "can_manage").await?;
    }
    let user = users::get(&s.db, auth.tenancy.tenant_id, id).await?;
    let (failed, locked_until) = users::lockout_state(&s.db, id).await?;
    let mut v = serde_json::to_value(&user).map_err(|e| ApiError::internal(e.to_string()))?;
    v["failed_logins"] = json!(failed);
    v["locked_until"] = json!(locked_until.and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok()));
    v["mfa"] = json!(credentials::kinds(&s.db, id).await?);
    Ok(Json(v))
}

async fn update(State(s): State<AppState>, auth: Auth, Path(id): Path<UserId>, Json(req): Json<UserPatch>) -> Result<Json<User>, ApiError> {
    admin(&s, &auth, id).await?;
    let mut tx = auth.begin(&s).await?;
    let u = users::update(&mut tx, id, &req).await?;
    tx.commit().await?;
    Ok(Json(u))
}

async fn remove(State(s): State<AppState>, auth: Auth, Path(id): Path<UserId>) -> Result<StatusCode, ApiError> {
    admin(&s, &auth, id).await?;
    if auth.principal_zid() == id.untyped() {
        return Err(ApiError::bad_request("you cannot delete yourself"));
    }
    let targets = crate::oauth::logout_targets(&s, auth.tenancy.tenant_id, id).await?;
    let mut tx = auth.begin(&s).await?;
    users::end_all_sessions(&mut tx, id).await?;
    users::delete(&mut tx, id).await?;
    tx.commit().await?;
    crate::oauth::notify_logouts(&s, &auth.tenancy, id, targets).await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct SetState {
    state: UserState,
}

async fn set_state(State(s): State<AppState>, auth: Auth, Path(id): Path<UserId>, Json(req): Json<SetState>) -> Result<StatusCode, ApiError> {
    admin(&s, &auth, id).await?;
    if auth.principal_zid() == id.untyped() && req.state != UserState::Active {
        return Err(ApiError::bad_request("you cannot deactivate yourself"));
    }
    let targets = if req.state != UserState::Active { crate::oauth::logout_targets(&s, auth.tenancy.tenant_id, id).await? } else { vec![] };
    let mut tx = auth.begin(&s).await?;
    users::set_state(&mut tx, id, req.state).await?;
    tx.commit().await?;
    crate::oauth::notify_logouts(&s, &auth.tenancy, id, targets).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Clears a temporary lockout after failed sign-ins.
async fn unlock(State(s): State<AppState>, auth: Auth, Path(id): Path<UserId>) -> Result<StatusCode, ApiError> {
    let u = admin(&s, &auth, id).await?;
    let mut tx = auth.begin(&s).await?;
    // set_state resets the failure counter and lock deadline.
    let state = if u.state == UserState::Locked { UserState::Active } else { u.state };
    users::set_state(&mut tx, id, state).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn sessions(State(s): State<AppState>, auth: Auth, Path(id): Path<UserId>) -> Result<Json<Value>, ApiError> {
    admin_read(&s, &auth, id).await?;
    Ok(Json(json!({"sessions": oauthz_store::oauth::user_sessions(&s.db, auth.tenancy.tenant_id, id).await?})))
}

async fn end_sessions(State(s): State<AppState>, auth: Auth, Path(id): Path<UserId>) -> Result<Json<Value>, ApiError> {
    admin(&s, &auth, id).await?;
    let targets = crate::oauth::logout_targets(&s, auth.tenancy.tenant_id, id).await?;
    let mut tx = auth.begin(&s).await?;
    let n = users::end_all_sessions(&mut tx, id).await?;
    tx.commit().await?;
    crate::oauth::notify_logouts(&s, &auth.tenancy, id, targets).await;
    Ok(Json(json!({"ended": n})))
}

async fn end_session(State(s): State<AppState>, auth: Auth, Path((id, sid)): Path<(UserId, SessionId)>) -> Result<StatusCode, ApiError> {
    admin(&s, &auth, id).await?;
    let mut tx = auth.begin(&s).await?;
    let sess = oauthz_store::oauth::live_session(tx.conn(), auth.tenancy.tenant_id, sid)
        .await?
        .filter(|x| x.user_id == id)
        .ok_or_else(|| ApiError::not_found("session not found"))?;
    let targets = oauthz_store::oauth::backchannel_targets(tx.conn(), sess.id).await?;
    oauthz_store::oauth::revoke_session(tx.conn(), auth.tenancy.tenant_id, sess.id).await?;
    tx.record(oauthz_store::Event::new(oauthz_store::EventType::SessionRevoked).resource(id).data(json!({"session_id": sid})));
    tx.commit().await?;
    crate::oauth::backchannel_logout(&s, &auth.tenancy, id, sid, targets).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_credentials(State(s): State<AppState>, auth: Auth, Path(id): Path<UserId>) -> Result<Json<Value>, ApiError> {
    admin_read(&s, &auth, id).await?;
    let has_password = users::password_hash(&s.db, id).await?.is_some();
    Ok(Json(json!({
        "password": has_password,
        "credentials": credentials::list_info(&s.db, auth.tenancy.tenant_id, id).await?,
    })))
}

async fn remove_credential(State(s): State<AppState>, auth: Auth, Path((id, cid)): Path<(UserId, CredentialId)>) -> Result<StatusCode, ApiError> {
    auth.forbid_impersonation("removing credentials")?;
    admin(&s, &auth, id).await?;
    let mut tx = auth.begin(&s).await?;
    credentials::remove(&mut tx, id, cid).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes all second factors (lost device). The user enrolls again at the
/// next sign-in if the tenant requires MFA.
async fn reset_mfa(State(s): State<AppState>, auth: Auth, Path(id): Path<UserId>) -> Result<Json<Value>, ApiError> {
    auth.forbid_impersonation("resetting MFA")?;
    admin(&s, &auth, id).await?;
    let mut tx = auth.begin(&s).await?;
    let n = credentials::reset_mfa(&mut tx, id).await?;
    tx.commit().await?;
    Ok(Json(json!({"removed": n})))
}

async fn memberships(State(s): State<AppState>, auth: Auth, Path(id): Path<UserId>) -> Result<Json<Value>, ApiError> {
    admin_read(&s, &auth, id).await?;
    Ok(Json(json!({"memberships": oauthz_store::members::of_principal(&s.db, auth.tenancy.tenant_id, &id.to_string()).await?})))
}

async fn identities(State(s): State<AppState>, auth: Auth, Path(id): Path<UserId>) -> Result<Json<Value>, ApiError> {
    admin_read(&s, &auth, id).await?;
    let rows: Vec<(String, String, String, time::OffsetDateTime)> = sqlx::query_as(
        "SELECT ui.idp_id, i.name, ui.external_sub, ui.created_at FROM user_identities ui
           JOIN identity_providers i ON i.id = ui.idp_id WHERE ui.user_id = $1 AND ui.tenant_id = $2",
    )
    .bind(id.to_string())
    .bind(auth.tenancy.tenant_id.to_string())
    .fetch_all(&s.db)
    .await?;
    let out: Vec<Value> = rows
        .into_iter()
        .map(|r| json!({"idp_id": r.0, "idp_name": r.1, "subject": r.2, "linked_at": r.3.format(&time::format_description::well_known::Rfc3339).ok()}))
        .collect();
    Ok(Json(json!({"identities": out})))
}

async fn tokens(State(s): State<AppState>, auth: Auth, Path(id): Path<UserId>) -> Result<Json<Value>, ApiError> {
    if auth.principal_zid() != id.untyped() {
        auth.require_tenant(&s, "can_manage").await?;
    }
    Ok(Json(json!({"tokens": oauthz_store::principals::list_pats(&s.db, auth.tenancy.tenant_id, Principal::User(id)).await?})))
}

async fn revoke_token(State(s): State<AppState>, auth: Auth, Path((id, tid)): Path<(UserId, oauthz_zid::PatId)>) -> Result<StatusCode, ApiError> {
    if auth.principal_zid() != id.untyped() {
        auth.require_tenant(&s, "can_manage").await?;
        protect_platform_principal(&s, &auth, id).await?;
    }
    let mut tx = auth.begin(&s).await?;
    oauthz_store::principals::revoke_pat(&mut tx, Principal::User(id), tid).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ListQuery {
    q: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn list(State(s): State<AppState>, auth: Auth, Query(q): Query<ListQuery>) -> Result<Json<Value>, ApiError> {
    if !auth.can_tenant(&s, "can_impersonate").await? {
        auth.require_tenant(&s, "can_manage").await?;
    }
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let offset = q.offset.unwrap_or(0).max(0);
    let (users, total) = users::search(&s.db, auth.tenancy.tenant_id, q.q.as_deref(), limit, offset).await?;
    Ok(Json(json!({"users": users, "total": total, "limit": limit, "offset": offset})))
}
