//! Device authorization grant (RFC 8628), for input-constrained devices.
//!
//! The device asks `/oauth/device_authorization` for a device code and a
//! short user code, shows the user code, and polls the token endpoint. The
//! user opens `/ui/device` in a browser where they are signed in, checks
//! what is asked, and approves or denies (`/oauth/device/lookup`,
//! `/oauth/device/decide`, session cookie plus CSRF header). Approval is
//! held to the same rules as an authorization request: active account,
//! the client's org restriction, org membership and the org's policy.

use axum::Json;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use oauthz_authz::ObjectRef;
use oauthz_domain::SessionContext;
use oauthz_domain::UserState;
use oauthz_oidc::{OAuthError, OAuthErrorCode, scope};
use oauthz_store::apps::{self, AppRecord};
use oauthz_store::device::{self as store, Decision, NewDeviceCode};
use oauthz_store::{AuditCtx, AuditedTx, Event, EventType, RequestMeta};
use oauthz_zid::{AppId, OrgId};
use rand::Rng;
use serde::Deserialize;
use serde_json::{Value, json};

use super::authorize::{auth_time, check_allowed_org, current_session, effective_policy};
use super::issue::{Grant, prepare};
use super::token::{OAuthReply, TokenForm, authenticate_client};
use super::{hash, now, random_token};
use crate::auth::Meta;
use crate::client_cert::{ClientCert, Presented};
use crate::error::ApiError;
use crate::state::AppState;
use crate::tenancy::Tenancy;

pub const DEVICE_CODE_TTL_SECS: i64 = 600;
pub const POLL_INTERVAL_SECS: i32 = 5;
/// No vowels (no words) and no look-alikes; 20^8 ≈ 2.6·10^10 codes.
const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";

fn user_code() -> String {
    let mut rng = rand::rng();
    (0..8).map(|_| USER_CODE_ALPHABET[rng.random_range(0..USER_CODE_ALPHABET.len())] as char).collect()
}

/// `BCDF-GHJK` for display; any case, spacing or dashes on input.
fn normalize(code: &str) -> String {
    code.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_uppercase()).collect()
}

fn display(code: &str) -> String {
    format!("{}-{}", &code[..4], &code[4..])
}

/// `POST /oauth/device_authorization`
pub async fn device_authorization(State(s): State<AppState>, t: Tenancy, Presented(cert): Presented, headers: HeaderMap, Form(f): Form<TokenForm>) -> Response {
    match start(&s, &t, &headers, &f, cert.as_ref()).await {
        Ok(v) => (StatusCode::OK, [(axum::http::header::CACHE_CONTROL, "no-store")], Json(v)).into_response(),
        Err(e) => OAuthReply(e).into_response(),
    }
}

async fn start(s: &AppState, t: &Tenancy, headers: &HeaderMap, f: &TokenForm, cert: Option<&ClientCert>) -> Result<Value, OAuthError> {
    let app = authenticate_client(s, t, headers, f, cert).await?;
    if !app.app.grant_types.iter().any(|g| g == apps::DEVICE_CODE) {
        return Err(OAuthError::new(OAuthErrorCode::UnauthorizedClient, "client may not use the device authorization grant"));
    }
    if f.authorization_details.is_some() {
        return Err(super::rar::unsupported());
    }
    let requested = scope::parse(f.scope.as_deref().unwrap_or_default()).map_err(OAuthError::invalid_scope)?;
    let scopes = scope::grant(&requested, &app.app.allowed_scopes);
    // An app's own management access needs the browser consent screen.
    if scopes.iter().any(|x| x == crate::auth::API_SCOPE) {
        return Err(OAuthError::invalid_scope(format!("{} cannot be requested with the device grant", crate::auth::API_SCOPE)));
    }
    let org_id = match (t.org_id, f.org_id.as_deref()) {
        (Some(o), _) => Some(o),
        (None, Some(raw)) => match raw.parse::<OrgId>() {
            Ok(o) if oauthz_store::orgs::get(&s.db, t.tenant_id, o).await.is_ok() => Some(o),
            _ => return Err(OAuthError::invalid_request("unknown org_id")),
        },
        (None, None) => app.app.org_id,
    };
    check_allowed_org(s, t, &app, org_id).await?;
    let device_code = random_token();
    let device_hash = hash(&device_code);
    let org = org_id.map(|o| o.to_string());
    let expires_at = now() + time::Duration::seconds(DEVICE_CODE_TTL_SECS);
    for _ in 0..5 {
        let code = user_code();
        let row = NewDeviceCode {
            app_id: &app.app.id.to_string(),
            device_code_hash: &device_hash,
            user_code: &code,
            scopes: &scopes,
            org_id: org.as_deref(),
            interval_secs: POLL_INTERVAL_SECS,
            expires_at,
        };
        if store::create(&s.db, t.tenant_id, &row).await.map_err(server_error)? {
            let uri = s.config.routes.public_url(&t.issuer, "/ui/device");
            return Ok(json!({
                "device_code": device_code,
                "user_code": display(&code),
                "verification_uri": uri,
                "verification_uri_complete": format!("{uri}?user_code={}", display(&code)),
                "expires_in": DEVICE_CODE_TTL_SECS,
                "interval": POLL_INTERVAL_SECS,
            }));
        }
    }
    Err(OAuthError::server_error("could not allocate a user code"))
}

fn server_error(e: impl std::fmt::Display) -> OAuthError {
    tracing::error!(error = %e, "device authorization storage error");
    OAuthError::server_error("internal error")
}

/// The `urn:ietf:params:oauth:grant-type:device_code` grant.
pub async fn device_grant(
    s: &AppState,
    t: &Tenancy,
    ctx: AuditCtx,
    app: &AppRecord,
    device_code: Option<&str>,
    bind: super::issue::Binding<'_>,
) -> Result<Value, OAuthError> {
    let code = device_code.ok_or_else(|| OAuthError::invalid_request("device_code is required"))?;
    let code_hash = hash(code);
    // Each attempt either settles the redemption (a body or an error) or
    // finds that the row changed after it was read and starts over.
    let mut issued = None;
    let mut attempts = 0;
    while issued.is_none() && attempts < super::token::REDEEM_ATTEMPTS {
        attempts += 1;
        let attempt: Result<Option<Value>, OAuthError> = {
            let row = store::get(&s.db, t.tenant_id, &code_hash).await.map_err(server_error)?;
            let Some(row) = row.filter(|r| r.app_id == app.app.id.to_string()) else {
                return Err(OAuthError::invalid_grant("invalid device code"));
            };
            if row.expires_at <= now() {
                return Err(OAuthError::new(OAuthErrorCode::ExpiredToken, "the device code has expired"));
            }
            match row.status.as_str() {
                "pending" => {
                    // Polls are not audited. The store tells a poll that came too
                    // early from the row as it updates it, after any concurrent poll.
                    let mut c = s.db.acquire().await.map_err(server_error)?;
                    let early = store::polled(&mut c, &row.id).await.map_err(server_error)?;
                    Err(if early {
                        OAuthError::new(OAuthErrorCode::SlowDown, "polling too fast; wait longer between requests")
                    } else {
                        OAuthError::new(OAuthErrorCode::AuthorizationPending, "the user has not approved the request yet")
                    })
                }
                "denied" => Err(OAuthError::new(OAuthErrorCode::AccessDenied, "the user denied the request")),
                "approved" => {
                    let (Some(uid), Some(sid)) = (row.user_id.as_deref(), row.session_id.clone()) else {
                        return Err(OAuthError::invalid_grant("invalid device code"));
                    };
                    let user = oauthz_store::users::get(&s.db, t.tenant_id, uid.parse().map_err(server_error)?)
                        .await
                        .ok()
                        .filter(|u| u.state == UserState::Active)
                        .ok_or_else(|| OAuthError::invalid_grant("user is no longer active"))?;
                    if !oauthz_store::oauth::session_live(&s.db, t.tenant_id, &sid).await.map_err(server_error)? {
                        return Err(OAuthError::invalid_grant("the session has ended"));
                    }
                    // As for authorization codes (REQ-CMB-09-1): removed from the
                    // org since approving, no org-bound tokens.
                    if !super::token::grant_workspace_allowed(s, t, row.org_id.as_deref(), None, user.id).await {
                        return Err(OAuthError::invalid_grant("no longer a member of the organization"));
                    }
                    let family = row.scopes.iter().any(|x| x == "offline_access").then(|| uuid::Uuid::new_v4().to_string());
                    let prepared = prepare(
                        s,
                        t,
                        Grant {
                            app: &app.app,
                            grant_type: apps::DEVICE_CODE,
                            user: Some(&user),
                            scopes: row.scopes.clone(),
                            session_id: Some(sid.clone()),
                            org_id: row.org_id.clone(),
                            project_id: None,
                            auth_time: row.auth_time,
                            amr: row.amr.clone(),
                            nonce: None,
                            refresh_family: family,
                            dpop_jkt: bind.jkt.map(str::to_owned),
                            x5t_s256: bind.x5t.map(str::to_owned),
                            audience: None,
                            act: None,
                            not_after: None,
                            authorization_details: Vec::new(),
                            granted_details: Vec::new(),
                        },
                    )
                    .await;
                    if !super::token::grant_workspace_allowed(s, t, row.org_id.as_deref(), None, user.id).await {
                        return Err(OAuthError::invalid_grant("no longer a member of the organization"));
                    }
                    let mut tx = AuditedTx::begin(&s.db, ctx.clone()).await.map_err(server_error)?;
                    if store::lock(tx.conn(), t.tenant_id, &code_hash).await.map_err(server_error)?.as_ref() != Some(&row) {
                        continue;
                    }
                    if row.expires_at <= now() {
                        return Err(OAuthError::new(OAuthErrorCode::ExpiredToken, "the device code has expired"));
                    }
                    let prepared = prepared?;
                    store::consume(tx.conn(), &row.id).await.map_err(server_error)?;
                    let issued = prepared.store(&mut tx, t.tenant_id).await?;
                    oauthz_store::oauth::note_session_client(tx.conn(), &sid, &row.app_id).await.map_err(server_error)?;
                    tx.commit().await.map_err(server_error)?;
                    Ok(Some(issued.body))
                }
                _ => Err(OAuthError::invalid_grant("the device code was already used")),
            }
        };
        issued = attempt?;
    }
    issued.ok_or_else(super::token::changed)
}

// ---------------------------------------------------------------------------
// User approval (hosted UI)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct Lookup {
    user_code: String,
}

#[derive(Deserialize)]
pub struct Decide {
    user_code: String,
    approve: bool,
}

/// The signed-in session of the hosted UI (cookie plus CSRF header).
pub(super) async fn browser_session(s: &AppState, t: &Tenancy, headers: &HeaderMap) -> Result<oauthz_store::oauth::Session, ApiError> {
    if !crate::auth::has_csrf_header(headers) {
        return Err(ApiError::forbidden("cookie-authenticated requests need the X-OAuthz-CSRF header"));
    }
    current_session(s, t, headers).await.ok_or_else(|| ApiError::unauthorized("sign in to continue"))
}

async fn pending(s: &AppState, t: &Tenancy, code: &str) -> Result<(store::DeviceCode, AppRecord), ApiError> {
    let not_found = || ApiError::new(StatusCode::NOT_FOUND, "invalid_user_code", "this code is invalid or has expired");
    let row = store::pending(&s.db, t.tenant_id, &normalize(code)).await?.ok_or_else(not_found)?;
    let app_id: AppId = row.app_id.parse().map_err(|_| not_found())?;
    let app = apps::get(&s.db, t.tenant_id, app_id).await.map_err(|_| not_found())?;
    Ok((row, app))
}

/// `POST /oauth/device/lookup`: what the device asks for.
pub async fn lookup(State(s): State<AppState>, t: Tenancy, headers: HeaderMap, Json(l): Json<Lookup>) -> Result<Json<Value>, ApiError> {
    browser_session(&s, &t, &headers).await?;
    let (row, app) = pending(&s, &t, &l.user_code).await?;
    Ok(Json(json!({
        "client_id": app.app.id,
        "client_name": app.app.name,
        "scopes": row.scopes,
        "org_id": row.org_id,
        "expires_at": row.expires_at.unix_timestamp(),
    })))
}

/// `POST /oauth/device/decide`: approve or deny.
pub async fn decide(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Json(d): Json<Decide>) -> Result<StatusCode, ApiError> {
    let session = browser_session(&s, &t, &headers).await?;
    let (row, app) = pending(&s, &t, &d.user_code).await?;
    let user = oauthz_store::users::get(&s.db, t.tenant_id, session.user_id).await?;
    if user.state != UserState::Active {
        return Err(ApiError::forbidden("account is not active"));
    }
    // Someone acting as the user must not sign devices in on their behalf.
    if session.impersonation_id.is_some() {
        return Err(ApiError::forbidden("devices cannot be approved while impersonating"));
    }
    if d.approve {
        check_org(&s, &t, row.org_id.as_deref(), &session, &user, &meta).await?;
    }
    let at = auth_time(&session.auth_events).ok_or_else(|| ApiError::unauthorized("sign in again"))?;
    let actor = oauthz_store::Actor { kind: oauthz_store::ActorKind::User, id: Some(user.id.into()), cred_id: None, impersonator: None };
    let audit = AuditCtx { tenant_id: t.tenant_id, actor, meta };
    let mut tx = AuditedTx::begin(&s.db, audit).await?;
    let decided = store::decide(
        tx.conn(),
        t.tenant_id,
        &row.id,
        &Decision {
            approve: d.approve,
            user_id: &user.id.to_string(),
            session_id: &session.id.to_string(),
            auth_time: at,
            amr: &super::issue::amr(&session.auth_events),
        },
    )
    .await?;
    // Decided by a concurrent request since `pending` read it.
    decided.then_some(()).ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "invalid_user_code", "this code is invalid or has expired"))?;
    tx.record(Event::new(EventType::DeviceAuthorizationDecided).resource(user.id).data(json!({
        "client_id": app.app.id, "approved": d.approve, "scopes": row.scopes, "org_id": row.org_id,
    })));
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Approving a request made in an org's context: the user must be a member
/// and meet the org's sign-in policy.
pub(super) async fn check_org(
    s: &AppState,
    t: &Tenancy,
    org: Option<&str>,
    session: &oauthz_store::oauth::Session,
    user: &oauthz_domain::User,
    meta: &RequestMeta,
) -> Result<(), ApiError> {
    let Some(org) = org else { return Ok(()) };
    let org_id: OrgId = org.parse().map_err(|_| ApiError::bad_request("bad org"))?;
    let member = s.authz(t.tenant_id).check(&ObjectRef::from_zid(org_id), "member", &ObjectRef::from_zid(user.id).subject()).await?;
    if !member {
        return Err(ApiError::forbidden("you are not a member of the organization this request is for"));
    }
    let unmet = effective_policy(s, t, org_id).await?.evaluate(&SessionContext {
        events: &session.auth_events,
        email: user.email.as_deref(),
        email_verified: user.email_verified,
        ip: meta.ip,
        now: now(),
    });
    if !unmet.is_empty() {
        let detail = serde_json::to_string(&unmet).unwrap_or_default();
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "policy_not_satisfied",
            format!("the organization's sign-in policy is not met; sign in again with the required methods ({detail})"),
        ));
    }
    Ok(())
}
