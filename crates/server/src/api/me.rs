//! Self-service for the signed-in user (`/api/v1/me`): profile, password,
//! second factors (TOTP, passkeys, recovery codes), email/phone
//! verification, sessions, consents and linked identities.
//!
//! Adding or removing credentials and changing the password require a
//! recent sign-in when authenticated by the browser session
//! ([`RECENT_AUTH_SECS`]); the hosted UI then sends the user through
//! `/login/start?prompt=login`.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use oauthz_authn::otp::{Channel, Purpose};
use oauthz_authn::passkey::{PasskeyRegistration, RegisterPublicKeyCredential};
use oauthz_authn::totp::Totp;
use oauthz_authz::ObjectRef;
use oauthz_domain::User;
use oauthz_store::credentials::{self, Kind, NewCredential};
use oauthz_store::oauth::{self, Workspace};
use oauthz_store::users::{self, UserPatch};
use oauthz_store::{Event, EventType};
use oauthz_zid::{AppId, CredentialId, OtpId, SessionId};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::credentials as creds;
use crate::error::ApiError;
use crate::error::Internal as _;
use crate::state::AppState;

/// Sensitive changes need a sign-in step younger than this (session auth).
pub const RECENT_AUTH_SECS: i64 = 15 * 60;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/me", get(me).patch(update))
        .route("/me/workspace", put(set_workspace))
        .route("/me/password", put(change_password))
        .route("/me/credentials", get(list_credentials))
        .route("/me/credentials/{id}", delete(remove_credential))
        .route("/me/totp", post(totp_start))
        .route("/me/totp/{id}/confirm", post(totp_confirm))
        .route("/me/passkeys", post(passkey_start))
        .route("/me/passkeys/{id}", post(passkey_finish))
        .route("/me/recovery-codes", post(regenerate_recovery))
        .route("/me/verify/{channel}", post(verify_send))
        .route("/me/verify/{channel}/confirm", post(verify_confirm))
        .route("/me/sessions", get(sessions).delete(end_other_sessions))
        .route("/me/sessions/{id}", delete(end_session))
        .route("/me/devices", get(devices))
        .route("/me/devices/{id}", delete(remove_device))
        .route("/me/consents", get(consents))
        .route("/me/consents/{app}", delete(revoke_consent))
        .route("/me/identities", get(identities))
        .route("/me/identities/{idp}", delete(unlink_identity))
        .route("/me/audit", get(my_audit))
}

async fn current(s: &AppState, auth: &Auth) -> Result<User, ApiError> {
    Ok(users::get(&s.db, auth.tenancy.tenant_id, auth.user_id()?).await?)
}

/// For cookie sessions: the newest authentication step must be recent.
/// Access tokens qualify through their `auth_time`; personal access tokens
/// never do (credential changes need the person, not a stored token).
pub(crate) async fn require_recent_auth(s: &AppState, auth: &Auth) -> Result<(), ApiError> {
    let stale = || ApiError::new(StatusCode::UNAUTHORIZED, "reauthentication_required", "sign in again to make this change");
    let sid = match &auth.cred {
        crate::auth::Credential::Session { session_id, .. } => *session_id,
        crate::auth::Credential::AccessToken { auth_time, .. } => {
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            return if auth_time.is_some_and(|t| now - t <= RECENT_AUTH_SECS) { Ok(()) } else { Err(stale()) };
        }
        crate::auth::Credential::Pat(_) => {
            return Err(ApiError::forbidden("this change needs an interactive sign-in; personal access tokens cannot make it"));
        }
    };
    let mut conn = s.db.acquire().await?;
    // A session that ended since this request was authenticated has no
    // recent sign-in either.
    let events = oauthz_store::oauth::live_session(&mut conn, auth.tenancy.tenant_id, sid).await?.map(|s| s.auth_events).unwrap_or_default();
    let newest = events.iter().map(|e| e.at).max();
    let fresh = newest.is_some_and(|t| (time::OffsetDateTime::now_utc() - t).whole_seconds() <= RECENT_AUTH_SECS);
    if fresh { Ok(()) } else { Err(stale()) }
}

fn credential_json(auth: &Auth) -> Value {
    match &auth.cred {
        crate::auth::Credential::Pat(p) => json!({"type": "pat", "id": p.pat_id, "scopes": p.scopes, "org_id": p.org_id}),
        crate::auth::Credential::Session { session_id, .. } => json!({"type": "session", "id": session_id}),
        crate::auth::Credential::AccessToken { jti, client_id, .. } => {
            json!({"type": "access_token", "jti": jti, "client_id": client_id, "org_id": auth.org_scope})
        }
    }
}

/// The caller, with what they may administer (drives the hosted console).
async fn me(State(s): State<AppState>, auth: Auth) -> Result<Json<Value>, ApiError> {
    let tenant_admin = auth.can(&s, &ObjectRef::from_zid(auth.tenancy.tenant_id), "can_manage").await?;
    let audit = auth.can(&s, &ObjectRef::from_zid(auth.tenancy.tenant_id), "can_view_audit").await?;
    let super_admin = auth.require_super_admin(&s).await.is_ok();
    let impersonate = crate::impersonation::may_impersonate_someone(&s, &auth).await?;
    let platform_impersonate = auth.impersonation.is_none() && crate::impersonation::platform_impersonator(&s, &auth).await?;
    let impersonate_tenant = auth.impersonation.is_none() && auth.can_tenant(&s, "can_impersonate").await?;
    let oauthz_domain::Principal::User(_) = auth.principal else {
        return Ok(Json(json!({
            "principal": auth.principal(),
            "tenant_id": auth.tenancy.tenant_id,
            "token": credential_json(&auth),
            "permissions": {"tenant_admin": tenant_admin, "audit": audit, "super_admin": super_admin},
        })));
    };
    let user = current(&s, &auth).await?;
    let tenant = oauthz_store::tenants::get(&s.db, auth.tenancy.tenant_id).await?;
    let memberships = oauthz_store::members::of_principal(&s.db, auth.tenancy.tenant_id, &user.id.to_string()).await?;
    let mut orgs = Vec::new();
    for m in memberships {
        let Ok(oid) = m.org_id.parse::<oauthz_zid::OrgId>() else { continue };
        let org = oauthz_store::orgs::get(&s.db, auth.tenancy.tenant_id, oid).await.ok();
        let admin = auth.can(&s, &ObjectRef::from_zid(oid), "can_manage").await?;
        orgs.push(json!({"id": oid, "name": org.as_ref().map(|o| o.name.clone()), "slug": org.map(|o| o.slug), "roles": m.roles, "admin": admin}));
    }
    let kinds = credentials::kinds(&s.db, user.id).await?;
    let impersonation = auth.impersonation.as_ref().map(|i| crate::impersonation::banner(i, &user));
    Ok(Json(json!({
        "principal": auth.principal(),
        "tenant_id": auth.tenancy.tenant_id,
        "token": credential_json(&auth),
        "user": user,
        "tenant": {"id": tenant.id, "slug": tenant.slug, "name": tenant.name, "is_default": tenant.is_default},
        "permissions": {
            "tenant_admin": tenant_admin, "audit": audit, "super_admin": super_admin,
            "impersonate": impersonate, "impersonate_tenant": impersonate_tenant, "platform_impersonate": platform_impersonate,
        },
        "impersonation": impersonation,
        "orgs": orgs,
        "mfa": {
            "totp": kinds.contains(&Kind::Totp),
            "passkey": kinds.contains(&Kind::Passkey),
            "recovery_codes": kinds.contains(&Kind::RecoveryCodes),
            "password": kinds.contains(&Kind::Password),
        },
        "session_id": auth.session_id(),
        "workspace": auth.workspace,
    })))
}

/// Select or clear the working organization and optional project of this browser session.
async fn set_workspace(State(s): State<AppState>, auth: Auth, Json(workspace): Json<Workspace>) -> Result<StatusCode, ApiError> {
    auth.forbid_impersonation("changing the workspace")?;
    let sid = auth.session_id().ok_or_else(|| ApiError::forbidden("workspace selection requires a browser session"))?;
    if let Some(org) = workspace.org_id {
        auth.require(&s, &ObjectRef::from_zid(org), "member").await?;
        if let Some(project) = workspace.project_id {
            let p = oauthz_store::projects::get(&s.db, auth.tenancy.tenant_id, project).await?;
            if p.org_id != org {
                return Err(ApiError::bad_request("the project must belong to the selected organization"));
            }
            auth.require(&s, &ObjectRef::from_zid(project), "can_view").await?;
        }
    } else if workspace.project_id.is_some() {
        return Err(ApiError::bad_request("select an organization before selecting a project"));
    }
    let mut tx = auth.begin(&s).await?;
    oauth::set_workspace(&mut tx, sid, workspace).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn update(State(s): State<AppState>, auth: Auth, Json(p): Json<UserPatch>) -> Result<Json<User>, ApiError> {
    auth.forbid_impersonation("changing the profile")?;
    if !p.self_service() {
        return Err(ApiError::forbidden("you may change your name, locale and picture; ask an administrator for other changes"));
    }
    let uid = auth.user_id()?;
    let mut tx = auth.begin(&s).await?;
    let user = users::update(&mut tx, uid, &p).await?;
    tx.commit().await?;
    Ok(Json(user))
}

#[derive(Deserialize)]
struct PasswordChange {
    current_password: Option<String>,
    new_password: String,
}

async fn change_password(State(s): State<AppState>, auth: Auth, Json(req): Json<PasswordChange>) -> Result<StatusCode, ApiError> {
    auth.forbid_impersonation("changing the password")?;
    let uid = auth.user_id()?;
    require_recent_auth(&s, &auth).await?;
    if let Some(phc) = users::password_hash(&s.db, uid).await? {
        let cur = req.current_password.clone().unwrap_or_default();
        let ok = s.verify_password(cur, Some(phc)).await;
        if !ok {
            return Err(ApiError::new(StatusCode::UNAUTHORIZED, "bad_password", "the current password is wrong"));
        }
    }
    crate::passwords::check(&s, auth.tenancy.tenant_id, &req.new_password).await?;
    let pw = req.new_password.clone();
    let phc = s.hash_password(pw).await?;
    let mut tx = auth.begin(&s).await?;
    users::set_password(&mut tx, uid, &phc).await?;
    // Other sessions end, and their apps hear of it; the current one stays.
    let keep = auth.session_id();
    let mut ended = Vec::new();
    for sid in oauthz_store::oauth::user_session_ids(tx.conn(), auth.tenancy.tenant_id, uid).await? {
        if Some(sid) != keep {
            ended.push((sid, oauthz_store::oauth::backchannel_targets(tx.conn(), sid).await?));
            oauthz_store::oauth::revoke_session(tx.conn(), auth.tenancy.tenant_id, sid).await?;
        }
    }
    tx.commit().await?;
    crate::oauth::notify_logouts(&s, &auth.tenancy, uid, ended).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_credentials(State(s): State<AppState>, auth: Auth) -> Result<Json<Value>, ApiError> {
    let uid = auth.user_id()?;
    Ok(Json(json!({"credentials": credentials::list_info(&s.db, auth.tenancy.tenant_id, uid).await?})))
}

async fn remove_credential(State(s): State<AppState>, auth: Auth, Path(id): Path<CredentialId>) -> Result<StatusCode, ApiError> {
    auth.forbid_impersonation("removing a credential")?;
    let uid = auth.user_id()?;
    require_recent_auth(&s, &auth).await?;
    // Never remove the last way to sign in.
    let user = current(&s, &auth).await?;
    let all = credentials::of_user(&s.db, auth.tenancy.tenant_id, uid, None).await?;
    let target = all.iter().find(|c| c.id == id).ok_or_else(|| ApiError::not_found("credential not found"))?;
    let first_factors = all.iter().filter(|c| matches!(c.kind, Kind::Password | Kind::Passkey) && c.id != id).count();
    let linked: (i64,) = sqlx::query_as("SELECT count(*) FROM user_identities WHERE user_id = $1").bind(uid.to_string()).fetch_one(&s.db).await?;
    if target.kind == Kind::Passkey && first_factors == 0 && linked.0 == 0 && !user.email_verified {
        return Err(ApiError::bad_request("this is your only way to sign in"));
    }
    let mut tx = auth.begin(&s).await?;
    credentials::remove(&mut tx, uid, id).await?;
    // Without any second factor left, recovery codes are pointless.
    let remaining = credentials::of_user(&s.db, auth.tenancy.tenant_id, uid, None).await?;
    let has_mfa = remaining.iter().any(|c| c.id != id && matches!(c.kind, Kind::Totp | Kind::Passkey));
    if !has_mfa && let Some(rc) = remaining.iter().find(|c| c.kind == Kind::RecoveryCodes && c.id != id) {
        credentials::remove(&mut tx, uid, rc.id).await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn issuer_label(s: &AppState, auth: &Auth) -> String {
    crate::routes::effective_branding(s, &auth.tenancy).await.ok().and_then(|b| b.display_name).unwrap_or_else(|| auth.tenancy.tenant_slug.clone())
}

#[derive(Deserialize, Default)]
struct NameReq {
    name: Option<String>,
}

async fn totp_start(State(s): State<AppState>, auth: Auth, body: Option<Json<NameReq>>) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.forbid_impersonation("enrolling an authenticator")?;
    let uid = auth.user_id()?;
    require_recent_auth(&s, &auth).await?;
    let user = current(&s, &auth).await?;
    let totp = Totp::generate();
    let name = body.and_then(|b| b.0.name).unwrap_or_else(|| "Authenticator app".into());
    let mut tx = auth.begin(&s).await?;
    let cid = credentials::add(
        &mut tx,
        NewCredential { user_id: uid, kind: Kind::Totp, name: Some(&name), lookup_key: None, data: creds::seal_totp(&s, uid, &totp), confirmed: false },
    )
    .await?;
    tx.commit().await?;
    let account = user.email.clone().or(user.username.clone()).unwrap_or_default();
    Ok((StatusCode::CREATED, Json(json!({"id": cid, "secret": totp.secret_base32(), "uri": totp.provisioning_uri(&issuer_label(&s, &auth).await, &account)}))))
}

#[derive(Deserialize)]
struct CodeReq {
    code: String,
}

/// Recovery codes are issued with the first second factor.
async fn maybe_recovery_codes(s: &AppState, tx: &mut oauthz_store::AuditedTx, auth: &Auth) -> Result<Option<Vec<String>>, ApiError> {
    let uid = auth.user_id()?;
    let settings = oauthz_store::tenants::settings(&s.db, auth.tenancy.tenant_id).await?;
    if !settings.login.recovery_codes || !credentials::of_user(&s.db, auth.tenancy.tenant_id, uid, Some(Kind::RecoveryCodes)).await?.is_empty() {
        return Ok(None);
    }
    let (plain, data) = creds::new_recovery_codes(s, uid);
    credentials::add(tx, NewCredential { user_id: uid, kind: Kind::RecoveryCodes, name: None, lookup_key: None, data, confirmed: true }).await?;
    Ok(Some(plain))
}

async fn totp_confirm(State(s): State<AppState>, auth: Auth, Path(id): Path<CredentialId>, Json(req): Json<CodeReq>) -> Result<Json<Value>, ApiError> {
    auth.forbid_impersonation("enrolling an authenticator")?;
    let uid = auth.user_id()?;
    let c = credentials::get(&s.db, auth.tenancy.tenant_id, id).await?;
    if c.user_id != uid || c.kind != Kind::Totp || c.confirmed {
        return Err(ApiError::not_found("no pending authenticator enrollment"));
    }
    let totp = creds::open_totp(&s, &c)?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp().max(0) as u64;
    let step = totp
        .verify(req.code.trim(), now, None)
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "bad_code", "that code is not valid; check your device's clock"))?;
    let mut tx = auth.begin(&s).await?;
    credentials::confirm(&mut tx, uid, id, Some(step as i64)).await?;
    let codes = maybe_recovery_codes(&s, &mut tx, &auth).await?;
    tx.commit().await?;
    Ok(Json(json!({"confirmed": true, "recovery_codes": codes})))
}

async fn passkey_start(State(s): State<AppState>, auth: Auth, body: Option<Json<NameReq>>) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.forbid_impersonation("registering a passkey")?;
    let uid = auth.user_id()?;
    require_recent_auth(&s, &auth).await?;
    let user = current(&s, &auth).await?;
    let svc = creds::passkey_service(&s, &auth.tenancy).await?;
    let existing: Vec<_> = creds::user_passkeys(&s, auth.tenancy.tenant_id, uid).await?.into_iter().map(|(_, p)| p).collect();
    let login = user.email.clone().or(user.username.clone()).unwrap_or_else(|| uid.to_string());
    let display = user.display_name.clone().unwrap_or_else(|| login.clone());
    let (options, state) = svc.start_registration(creds::user_handle(uid), &login, &display, &existing).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let name = body.and_then(|b| b.0.name).unwrap_or_else(|| "Passkey".into());
    let mut tx = auth.begin(&s).await?;
    let cid = credentials::add(
        &mut tx,
        NewCredential { user_id: uid, kind: Kind::Passkey, name: Some(&name), lookup_key: None, data: json!({"registration": state}), confirmed: false },
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(json!({"id": cid, "options": options}))))
}

#[derive(Deserialize)]
struct PasskeyFinish {
    credential: RegisterPublicKeyCredential,
}

async fn passkey_finish(State(s): State<AppState>, auth: Auth, Path(id): Path<CredentialId>, Json(req): Json<PasskeyFinish>) -> Result<Json<Value>, ApiError> {
    auth.forbid_impersonation("registering a passkey")?;
    let uid = auth.user_id()?;
    let c = credentials::get(&s.db, auth.tenancy.tenant_id, id).await?;
    if c.user_id != uid || c.kind != Kind::Passkey || c.confirmed {
        return Err(ApiError::not_found("no pending passkey registration"));
    }
    let state: PasskeyRegistration = serde_json::from_value(c.data.get("registration").cloned().unwrap_or_default()).internal_ctx("registration state")?;
    let svc = creds::passkey_service(&s, &auth.tenancy).await?;
    let pk = svc.finish_registration(&req.credential, &state).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let lookup = creds::passkey_lookup(pk.cred_id());
    let mut tx = auth.begin(&s).await?;
    sqlx::query("UPDATE credentials SET data = $2, lookup_key = $3 WHERE id = $1")
        .bind(id.to_string())
        .bind(creds::passkey_data(&pk))
        .bind(&lookup)
        .execute(tx.conn())
        .await?;
    credentials::confirm(&mut tx, uid, id, None).await?;
    let codes = maybe_recovery_codes(&s, &mut tx, &auth).await?;
    tx.commit().await?;
    Ok(Json(json!({"confirmed": true, "recovery_codes": codes})))
}

async fn regenerate_recovery(State(s): State<AppState>, auth: Auth) -> Result<Json<Value>, ApiError> {
    auth.forbid_impersonation("generating recovery codes")?;
    let uid = auth.user_id()?;
    require_recent_auth(&s, &auth).await?;
    let kinds = credentials::kinds(&s.db, uid).await?;
    if !kinds.iter().any(|k| matches!(k, Kind::Totp | Kind::Passkey)) {
        return Err(ApiError::bad_request("set up an authenticator app or passkey first"));
    }
    let (plain, data) = creds::new_recovery_codes(&s, uid);
    let mut tx = auth.begin(&s).await?;
    credentials::add(&mut tx, NewCredential { user_id: uid, kind: Kind::RecoveryCodes, name: None, lookup_key: None, data, confirmed: true }).await?;
    tx.commit().await?;
    Ok(Json(json!({"recovery_codes": plain})))
}

fn channel_of(c: &str) -> Result<(Channel, Purpose), ApiError> {
    match c {
        "email" => Ok((Channel::Email, Purpose::VerifyEmail)),
        "phone" => Ok((Channel::Sms, Purpose::VerifyPhone)),
        _ => Err(ApiError::not_found("verify email or phone")),
    }
}

async fn verify_send(State(s): State<AppState>, auth: Auth, Path(channel): Path<String>) -> Result<Json<Value>, ApiError> {
    auth.forbid_impersonation("verifying contact details")?;
    let (ch, purpose) = channel_of(&channel)?;
    let user = current(&s, &auth).await?;
    let dest = match ch {
        Channel::Email if !user.email_verified => user.email.clone(),
        Channel::Sms if !user.phone_verified => user.phone.clone(),
        _ => None,
    }
    .ok_or_else(|| ApiError::bad_request(format!("no unverified {channel} on your account")))?;
    let oid = creds::send_code(&s, &auth.tenancy, Some(&user), ch, purpose, &dest, None, None).await?;
    Ok(Json(json!({"challenge_id": oid})))
}

#[derive(Deserialize)]
struct VerifyConfirm {
    challenge_id: OtpId,
    code: String,
}

async fn verify_confirm(State(s): State<AppState>, auth: Auth, Path(channel): Path<String>, Json(req): Json<VerifyConfirm>) -> Result<StatusCode, ApiError> {
    auth.forbid_impersonation("verifying contact details")?;
    channel_of(&channel)?;
    let uid = auth.user_id()?;
    let ok = creds::verify_code(&s, &auth.tenancy, req.challenge_id, &req.code).await?;
    let expected = if channel == "email" { "verify_email" } else { "verify_phone" };
    match ok {
        Some((Some(u), purpose, _)) if u == uid && purpose == expected => {}
        _ => return Err(ApiError::new(StatusCode::BAD_REQUEST, "bad_code", "that code is not valid")),
    }
    let mut tx = auth.begin(&s).await?;
    users::set_verified(&mut tx, uid, channel == "email", channel == "phone").await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn sessions(State(s): State<AppState>, auth: Auth) -> Result<Json<Value>, ApiError> {
    let uid = auth.user_id()?;
    let list = oauthz_store::oauth::user_sessions(&s.db, auth.tenancy.tenant_id, uid).await?;
    Ok(Json(json!({"sessions": list, "current": auth.session_id()})))
}

async fn end_session(State(s): State<AppState>, auth: Auth, Path(id): Path<SessionId>) -> Result<StatusCode, ApiError> {
    let uid = auth.user_id()?;
    let mut conn = s.db.acquire().await?;
    let sess = oauthz_store::oauth::live_session(&mut conn, auth.tenancy.tenant_id, id)
        .await?
        .filter(|x| x.user_id == uid)
        .ok_or_else(|| ApiError::not_found("session not found"))?;
    drop(conn);
    crate::oauth::end_session(&s, &auth.tenancy, &sess, &auth.audit.meta).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The browsers the user has signed in from (sign-in risk signals).
async fn devices(State(s): State<AppState>, auth: Auth) -> Result<Json<Value>, ApiError> {
    let uid = auth.user_id()?;
    let list = oauthz_store::known_devices::list(&s.db, auth.tenancy.tenant_id, uid).await?;
    Ok(Json(json!({"devices": list})))
}

/// Forgets a known device: the next sign-in from it counts as new.
async fn remove_device(State(s): State<AppState>, auth: Auth, Path(id): Path<oauthz_zid::DeviceId>) -> Result<StatusCode, ApiError> {
    auth.forbid_impersonation("removing the user's devices")?;
    let uid = auth.user_id()?;
    let mut tx = auth.begin(&s).await?;
    if !oauthz_store::known_devices::remove(&mut tx, uid, id).await? {
        return Err(ApiError::not_found("device not found"));
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn end_other_sessions(State(s): State<AppState>, auth: Auth) -> Result<Json<Value>, ApiError> {
    auth.forbid_impersonation("ending the user's other sessions")?;
    let uid = auth.user_id()?;
    let keep = auth.session_id();
    let mut n = 0;
    for info in oauthz_store::oauth::user_sessions(&s.db, auth.tenancy.tenant_id, uid).await? {
        if Some(info.id) == keep {
            continue;
        }
        let mut conn = s.db.acquire().await?;
        if let Some(sess) = oauthz_store::oauth::live_session(&mut conn, auth.tenancy.tenant_id, info.id).await? {
            drop(conn);
            crate::oauth::end_session(&s, &auth.tenancy, &sess, &auth.audit.meta).await?;
            n += 1;
        }
    }
    Ok(Json(json!({"ended": n})))
}

async fn consents(State(s): State<AppState>, auth: Auth) -> Result<Json<Value>, ApiError> {
    let uid = auth.user_id()?;
    let rows: Vec<(String, String, Vec<String>, time::OffsetDateTime)> = sqlx::query_as(
        "SELECT c.app_id, a.name, c.scopes, c.granted_at FROM consents c JOIN apps a ON a.id = c.app_id
          WHERE c.user_id = $1 AND c.tenant_id = $2 ORDER BY c.granted_at DESC",
    )
    .bind(uid.to_string())
    .bind(auth.tenancy.tenant_id.to_string())
    .fetch_all(&s.db)
    .await?;
    let list: Vec<Value> = rows
        .into_iter()
        .map(|(id, name, scopes, at)| json!({"app_id": id, "app_name": name, "scopes": scopes, "granted_at": at.format(&time::format_description::well_known::Rfc3339).unwrap_or_default()}))
        .collect();
    Ok(Json(json!({"consents": list})))
}

/// Revokes a consent and every refresh token the app holds for the user.
async fn revoke_consent(State(s): State<AppState>, auth: Auth, Path(app): Path<AppId>) -> Result<StatusCode, ApiError> {
    auth.forbid_impersonation("revoking app access")?;
    let uid = auth.user_id()?;
    let mut tx = auth.begin(&s).await?;
    let n = sqlx::query("DELETE FROM consents WHERE user_id = $1 AND app_id = $2")
        .bind(uid.to_string())
        .bind(app.to_string())
        .execute(tx.conn())
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found("no consent for this application"));
    }
    sqlx::query("UPDATE refresh_tokens SET revoked_at = now() WHERE subject_id = $1 AND app_id = $2 AND revoked_at IS NULL")
        .bind(uid.to_string())
        .bind(app.to_string())
        .execute(tx.conn())
        .await?;
    tx.record(Event::new(EventType::ConsentRevoked).resource(uid).data(json!({"client_id": app})));
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn identities(State(s): State<AppState>, auth: Auth) -> Result<Json<Value>, ApiError> {
    let uid = auth.user_id()?;
    let rows: Vec<(String, String, String, time::OffsetDateTime)> = sqlx::query_as(
        "SELECT ui.idp_id, i.name, i.kind, ui.created_at FROM user_identities ui JOIN identity_providers i ON i.id = ui.idp_id
          WHERE ui.user_id = $1 ORDER BY ui.created_at",
    )
    .bind(uid.to_string())
    .fetch_all(&s.db)
    .await?;
    let list: Vec<Value> = rows
        .into_iter()
        .map(|(id, name, kind, at)| json!({"idp_id": id, "name": name, "kind": kind, "linked_at": at.format(&time::format_description::well_known::Rfc3339).unwrap_or_default()}))
        .collect();
    Ok(Json(json!({"identities": list})))
}

async fn unlink_identity(State(s): State<AppState>, auth: Auth, Path(idp): Path<oauthz_zid::IdpId>) -> Result<StatusCode, ApiError> {
    auth.forbid_impersonation("unlinking an identity")?;
    let uid = auth.user_id()?;
    require_recent_auth(&s, &auth).await?;
    let kinds = credentials::kinds(&s.db, uid).await?;
    let (others,): (i64,) = sqlx::query_as("SELECT count(*) FROM user_identities WHERE user_id = $1 AND idp_id <> $2")
        .bind(uid.to_string())
        .bind(idp.to_string())
        .fetch_one(&s.db)
        .await?;
    let user = current(&s, &auth).await?;
    if !kinds.iter().any(|k| matches!(k, Kind::Password | Kind::Passkey)) && others == 0 && !user.email_verified {
        return Err(ApiError::bad_request("this is your only way to sign in"));
    }
    let mut tx = auth.begin(&s).await?;
    let n = sqlx::query("DELETE FROM user_identities WHERE user_id = $1 AND idp_id = $2")
        .bind(uid.to_string())
        .bind(idp.to_string())
        .execute(tx.conn())
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found("not linked"));
    }
    tx.record(Event::new(EventType::CredentialRemoved).resource(uid).data(json!({"kind": "identity", "idp_id": idp})));
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The user's own recent security activity.
async fn my_audit(State(s): State<AppState>, auth: Auth) -> Result<Json<Value>, ApiError> {
    let uid = auth.user_id()?;
    let q = oauthz_store::audit::AuditQuery { resource_id: Some(uid.to_string()), limit: Some(50), ..Default::default() };
    let events = oauthz_store::audit::query(&s.db, auth.tenancy.tenant_id, &q).await?;
    Ok(Json(json!({"events": events})))
}
