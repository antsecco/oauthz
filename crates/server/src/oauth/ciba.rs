//! Client-initiated backchannel authentication (OpenID CIBA Core 1.0), poll
//! and ping modes.
//!
//! A confidential client names a user at `/oauth/bc-authorize` (by
//! `login_hint` or `id_token_hint`) and gets an `auth_req_id`. The user is
//! asked to approve, by email, SMS or (with the tenant's Actions) a webhook
//! on the `user.ciba_requested` event, through a link to `/ui/ciba` where
//! they must be signed in as that user (`/oauth/ciba/lookup`,
//! `/oauth/ciba/decide`). The client polls the token endpoint with the
//! `auth_req_id`, or, in ping mode, is called back when the user decided.
//! Approval is held to the same rules as the device grant: active account,
//! not impersonating, the client's org restriction, org membership and the
//! org's policy.

use axum::Json;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use oauthz_authn::sender::{EmailMessage, SmsMessage};
use oauthz_domain::{CibaNotify, User, UserState};
use oauthz_oidc::jwt::{self, Validation};
use oauthz_oidc::{OAuthError, OAuthErrorCode, scope};
use oauthz_store::apps::{self, AppRecord};
use oauthz_store::ciba::{self as store, CibaRequest, NewRequest};
use oauthz_store::device::Decision;
use oauthz_store::{AuditCtx, AuditedTx, Event, EventType, RequestMeta};
use oauthz_zid::{AppId, SessionId, UserId};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::authorize::{auth_time, html_escape};
use super::device::{browser_session, check_org, request_org};
use super::issue::{Grant, issue};
use super::token::{OAuthReply, TokenForm, audit_ctx, authenticate_client};
use super::{hash, now, random_token};
use crate::auth::Meta;
use crate::error::ApiError;
use crate::state::AppState;
use crate::tenancy::Tenancy;

/// How long a request waits for the user when the client asks for no
/// particular `requested_expiry`, and the most it may ask for.
pub const DEFAULT_EXPIRY_SECS: i64 = 300;
pub const MAX_EXPIRY_SECS: i64 = 600;
pub const POLL_INTERVAL_SECS: i32 = 5;
/// Undecided requests one client may have for one user: bounds how many
/// notifications a client can make a user receive.
pub const MAX_PENDING: i64 = 5;
const MAX_BINDING_MESSAGE: usize = 100;
const MAX_NOTIFICATION_TOKEN: usize = 1024;

/// What ping clients are called back with, sealed at rest.
#[derive(Serialize, Deserialize)]
struct Ping {
    auth_req_id: String,
    token: String,
    /// Where the client asked to be called back when it made the request.
    endpoint: String,
}

fn ping_context(id: &str) -> String {
    format!("ciba_ping:{id}")
}

fn server_error(e: impl std::fmt::Display) -> OAuthError {
    tracing::error!(error = %e, "backchannel authentication storage error");
    OAuthError::server_error("internal error")
}

/// `POST /oauth/bc-authorize`
pub async fn backchannel_authentication(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Form(f): Form<TokenForm>) -> Response {
    match start(&s, &t, meta, &headers, &f).await {
        Ok(v) => (StatusCode::OK, [(axum::http::header::CACHE_CONTROL, "no-store")], Json(v)).into_response(),
        Err(e) => OAuthReply(e).into_response(),
    }
}

/// A binding message is shown on both devices for the user to compare:
/// short, one line, printable.
fn binding_message(m: Option<&str>) -> Result<Option<String>, OAuthError> {
    let Some(m) = m else { return Ok(None) };
    let m = m.trim();
    if m.is_empty() || m.chars().count() > MAX_BINDING_MESSAGE || m.chars().any(char::is_control) {
        return Err(OAuthError::new(
            OAuthErrorCode::InvalidBindingMessage,
            format!("binding_message must be 1-{MAX_BINDING_MESSAGE} printable characters on one line"),
        ));
    }
    Ok(Some(m.to_owned()))
}

/// The request's lifetime: `requested_expiry` seconds, at most
/// [`MAX_EXPIRY_SECS`].
fn expiry(requested: Option<&str>) -> Result<i64, OAuthError> {
    match requested {
        None => Ok(DEFAULT_EXPIRY_SECS),
        Some(r) => match r.trim().parse::<i64>() {
            Ok(n) if n > 0 => Ok(n.min(MAX_EXPIRY_SECS)),
            _ => Err(OAuthError::invalid_request("requested_expiry must be a positive number of seconds")),
        },
    }
}

/// The user a hint names, if they exist and are active.
async fn hinted_user(s: &AppState, t: &Tenancy, app: &AppRecord, f: &TokenForm) -> Result<User, OAuthError> {
    let unknown = || OAuthError::new(OAuthErrorCode::UnknownUserId, "no active user matches the hint");
    let hints = [f.login_hint.is_some(), f.id_token_hint.is_some(), f.login_hint_token.is_some()].iter().filter(|h| **h).count();
    if hints != 1 {
        return Err(OAuthError::invalid_request("send exactly one of login_hint, id_token_hint or login_hint_token"));
    }
    if f.login_hint_token.is_some() {
        return Err(OAuthError::invalid_request("login_hint_token is not supported; use login_hint or id_token_hint"));
    }
    let user = if let Some(hint) = &f.id_token_hint {
        // An ID token (not an access token, `at+jwt`) issued to this
        // client; it may have expired (CIBA §7.1).
        let jwks = oauthz_store::keys::published_jwks(&s.db, t.tenant_id).await.map_err(server_error)?;
        let v = Validation { issuer: &t.issuer, typ: Some("JWT"), now: i64::MIN, leeway: 0 };
        let claims = jwt::verify(hint, &jwks, &v).map_err(|_| OAuthError::invalid_request("invalid id_token_hint"))?;
        // oauthz's ID tokens have the client as their single audience.
        if claims.get("aud").and_then(Value::as_str) != Some(app.app.id.to_string().as_str()) {
            return Err(OAuthError::invalid_request("id_token_hint was not issued to this client"));
        }
        let sub = claims.get("sub").and_then(Value::as_str).and_then(|x| x.parse::<UserId>().ok()).ok_or_else(unknown)?;
        match oauthz_store::users::get(&s.db, t.tenant_id, sub).await {
            Ok(u) => Some(u),
            Err(oauthz_store::StoreError::NotFound) => None,
            Err(e) => return Err(server_error(e)),
        }
    } else {
        // A user id (the `sub` the client knows), a username or an email.
        let hint = f.login_hint.as_deref().unwrap_or_default().trim();
        match hint.parse::<UserId>() {
            Ok(id) => match oauthz_store::users::get(&s.db, t.tenant_id, id).await {
                Ok(u) => Some(u),
                Err(oauthz_store::StoreError::NotFound) => None,
                Err(e) => return Err(server_error(e)),
            },
            Err(_) => oauthz_store::users::find_by_login(&s.db, t.tenant_id, hint).await.map_err(server_error)?,
        }
    };
    user.filter(|u| u.state == UserState::Active).ok_or_else(unknown)
}

async fn start(s: &AppState, t: &Tenancy, meta: RequestMeta, headers: &HeaderMap, f: &TokenForm) -> Result<Value, OAuthError> {
    let app = authenticate_client(s, t, headers, f).await?;
    if !apps::may_use_grant(&app.app, apps::CIBA) {
        return Err(OAuthError::new(OAuthErrorCode::UnauthorizedClient, "client may not use backchannel authentication"));
    }
    if f.request.is_some() {
        return Err(OAuthError::invalid_request("signed authentication requests are not supported"));
    }
    if f.user_code.is_some() {
        return Err(OAuthError::invalid_request("user_code is not supported"));
    }
    if f.authorization_details.is_some() {
        return Err(super::rar::unsupported());
    }
    let requested = scope::parse(f.scope.as_deref().unwrap_or_default()).map_err(OAuthError::invalid_scope)?;
    let scopes = scope::grant(&requested, &app.app.allowed_scopes);
    // Checked after the app's scope filter: the grant must end in an ID token.
    if !scopes.iter().any(|x| x == "openid") {
        return Err(OAuthError::invalid_scope("scope must include openid, and the app must be allowed it"));
    }
    if scopes.iter().any(|x| x == crate::auth::API_SCOPE) {
        return Err(OAuthError::invalid_scope(format!("{} cannot be requested with backchannel authentication", crate::auth::API_SCOPE)));
    }
    let message = binding_message(f.binding_message.as_deref())?;
    let ttl = expiry(f.requested_expiry.as_deref())?;
    let ping = app.app.backchannel_token_delivery_mode.as_deref() == Some("ping");
    let notification_token = match (ping, f.client_notification_token.as_deref()) {
        (false, _) => None,
        (true, Some(tok)) if tok.len() <= MAX_NOTIFICATION_TOKEN && is_b64token(tok) => Some(tok),
        (true, _) => {
            return Err(OAuthError::invalid_request(format!(
                "ping clients must send a client_notification_token: a bearer token (RFC 6750) of 1-{MAX_NOTIFICATION_TOKEN} characters"
            )));
        }
    };
    let org_id = request_org(s, t, &app, f).await?;
    let user = hinted_user(s, t, &app, f).await?;
    let client_id = app.app.id.to_string();
    let settings = oauthz_store::tenants::settings(&s.db, t.tenant_id).await.map_err(server_error)?;
    let notify = settings.ciba.notify;
    let reachable = match notify {
        CibaNotify::Email => user.email_verified && user.email.is_some(),
        CibaNotify::Sms => user.phone_verified && user.phone.is_some(),
        CibaNotify::Actions => true,
    };
    if !reachable {
        return Err(OAuthError::invalid_request("the user has no verified address to be asked at"));
    }

    let id = random_token();
    let auth_req_id = random_token();
    let ping_sealed = notification_token.map(|tok| {
        let p = Ping {
            auth_req_id: auth_req_id.clone(),
            token: tok.to_owned(),
            endpoint: app.app.backchannel_client_notification_endpoint.clone().unwrap_or_default(),
        };
        s.sealer.seal(&ping_context(&id), &serde_json::to_vec(&p).unwrap_or_default())
    });
    let expires_at = now() + time::Duration::seconds(ttl);
    let approval_url = format!("{}?request={id}", s.config.routes.public_url(&t.issuer, "/ui/ciba"));
    let org = org_id.map(|o| o.to_string());
    let mut tx = AuditedTx::begin(&s.db, audit_ctx(t, &app, meta)).await.map_err(server_error)?;
    let created = store::create(
        &mut tx,
        &NewRequest {
            id: &id,
            app_id: &client_id,
            auth_req_id_hash: &hash(&auth_req_id),
            user_id: user.id,
            scopes: &scopes,
            org_id: org.as_deref(),
            binding_message: message.as_deref(),
            interval_secs: POLL_INTERVAL_SECS,
            ping_sealed: ping_sealed.as_deref(),
            announced: notify == CibaNotify::Actions,
            expires_at,
        },
        MAX_PENDING,
        // What an Actions webhook needs to ask the user itself. The link is
        // only in the event when a webhook is how the user is asked: an email
        // or SMS that fails withdraws the request, and a webhook must not
        // deliver a link to it.
        {
            let mut data = json!({
                "request_id": id, "client_id": client_id, "client_name": app.app.name, "scopes": scopes, "org_id": org,
                "binding_message": message, "expires_at": expires_at.unix_timestamp(),
            });
            if notify == CibaNotify::Actions {
                data["approval_url"] = json!(approval_url);
            }
            data
        },
    )
    .await
    .map_err(server_error)?;
    if !created {
        return Err(OAuthError::invalid_request("this user already has too many pending requests from this client"));
    }
    tx.commit().await.map_err(server_error)?;
    // Delivery happens outside the transaction (it may be slow). Only a
    // request the user was told about in time is opened to their answer;
    // any other is withdrawn, and stays unanswerable if that fails too. An
    // Actions request is open from its commit (the event asks the user), so
    // it may already be answered here and is neither opened nor withdrawn.
    let sent = notify_user(s, t, notify, &user, &app.app.name, message.as_deref(), &approval_url).await;
    // Whole seconds left, rounded up: a prompt delivery reports the full lifetime.
    let left = (expires_at - now()).as_seconds_f64().ceil() as i64;
    let opened = sent.is_ok()
        && left > 0
        && (notify == CibaNotify::Actions
            || store::announce(&s.db, t.tenant_id, &id)
                .await
                .inspect_err(|e| tracing::error!(error = %e, "backchannel authentication request not opened"))
                .unwrap_or(false));
    if !opened {
        let _ = store::withdraw(&s.db, t.tenant_id, &id).await.inspect_err(|e| tracing::error!(error = %e, "backchannel authentication request not withdrawn"));
        return Err(OAuthError::server_error("the user could not be notified"));
    }
    // Counted again once opened, so a slow opening is not reported as lifetime
    // the request no longer has. Opening succeeded only before expiry, and an
    // open request is never withdrawn, so it is reported with at least a second.
    let left = ((expires_at - now()).as_seconds_f64().ceil() as i64).max(1);
    let mut v = json!({"auth_req_id": auth_req_id, "expires_in": left});
    if !ping {
        v["interval"] = json!(POLL_INTERVAL_SECS);
    }
    Ok(v)
}

/// RFC 6750 §2.1 `b64token`: the token is sent back as a bearer credential
/// (CIBA §7.1), so it must be one a receiver will accept.
fn is_b64token(tok: &str) -> bool {
    let body = tok.trim_end_matches('=');
    !body.is_empty() && body.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
}

/// Sends the approval link by email or SMS (Actions deliver the event).
async fn notify_user(s: &AppState, t: &Tenancy, notify: CibaNotify, user: &User, client: &str, message: Option<&str>, url: &str) -> Result<(), ()> {
    let brand = crate::routes::effective_branding(s, t).await.ok().and_then(|b| b.display_name).unwrap_or_else(|| "oauthz".into());
    let check = message.map(|m| format!(" Check that it shows: {m}")).unwrap_or_default();
    let sent = match notify {
        CibaNotify::Actions => return Ok(()),
        CibaNotify::Sms => {
            let to = user.phone.clone().unwrap_or_default();
            crate::providers::send_sms(
                s,
                t.tenant_id,
                &SmsMessage { to, text: format!("{client} asks to sign you in to {brand}.{check} Approve or deny: {url}") },
            )
            .await
        }
        CibaNotify::Email => {
            let to = user.email.clone().unwrap_or_default();
            let msg = EmailMessage {
                to,
                subject: format!("{client} asks to sign you in to {brand}"),
                text: format!("{client} asks to sign you in to your {brand} account.{check}\n\nApprove or deny: {url}\n\nIf you did not expect this, deny it."),
                html: Some(format!(
                    "<p>{c} asks to sign you in to your {b} account.</p>{m}<p><a href=\"{u}\">Approve or deny</a></p><p>If you did not expect this, deny it.</p>",
                    c = html_escape(client),
                    b = html_escape(&brand),
                    m = message.map(|m| format!("<p>Check that it shows: <strong>{}</strong></p>", html_escape(m))).unwrap_or_default(),
                    u = html_escape(url),
                )),
            };
            crate::providers::send_email(s, t.tenant_id, &msg).await
        }
    };
    sent.map_err(|e| tracing::warn!(error = %e.detail, "backchannel authentication notification not sent"))
}

/// The `urn:openid:params:grant-type:ciba` grant.
pub async fn ciba_grant(s: &AppState, t: &Tenancy, ctx: AuditCtx, app: &AppRecord, auth_req_id: Option<&str>, dpop: Option<&str>) -> Result<Value, OAuthError> {
    let id = auth_req_id.ok_or_else(|| OAuthError::invalid_request("auth_req_id is required"))?;
    let mut tx = AuditedTx::begin(&s.db, ctx).await.map_err(server_error)?;
    let row = store::lock(tx.conn(), t.tenant_id, &hash(id)).await.map_err(server_error)?;
    let Some(row) = row.filter(|r| r.app_id == app.app.id.to_string()) else {
        return Err(OAuthError::invalid_grant("invalid auth_req_id"));
    };
    let now = now();
    if row.expires_at <= now {
        return Err(OAuthError::new(OAuthErrorCode::ExpiredToken, "the request has expired"));
    }
    match row.status.as_str() {
        "pending" => {
            // Polls are not audited: recorded outside the transaction.
            drop(tx);
            let early = store::polled(&s.db, t.tenant_id, &row.id).await.map_err(server_error)?;
            Err(if early {
                OAuthError::new(OAuthErrorCode::SlowDown, "polling too fast; wait longer between requests")
            } else {
                OAuthError::new(OAuthErrorCode::AuthorizationPending, "the user has not approved the request yet")
            })
        }
        "denied" => Err(OAuthError::new(OAuthErrorCode::AccessDenied, "the user denied the request")),
        "approved" => {
            let Some(sid) = row.session_id.clone() else {
                return Err(OAuthError::invalid_grant("invalid auth_req_id"));
            };
            let user = oauthz_store::users::get(&s.db, t.tenant_id, row.user_id.parse().map_err(server_error)?)
                .await
                .ok()
                .filter(|u| u.state == UserState::Active)
                .ok_or_else(|| OAuthError::invalid_grant("user is no longer active"))?;
            let session: SessionId = sid.parse().map_err(server_error)?;
            if oauthz_store::oauth::live_session(tx.conn(), t.tenant_id, session).await.map_err(server_error)?.is_none() {
                return Err(OAuthError::invalid_grant("the session has ended"));
            }
            // As for authorization codes (REQ-CMB-09-1): removed from the
            // org since approving, no org-bound tokens.
            if !super::token::grant_workspace_allowed(s, t, row.org_id.as_deref(), None, user.id).await {
                return Err(OAuthError::invalid_grant("no longer a member of the organization"));
            }
            store::consume(tx.conn(), t.tenant_id, &row.id).await.map_err(server_error)?;
            let family = row.scopes.iter().any(|x| x == "offline_access").then(|| uuid::Uuid::new_v4().to_string());
            let issued = issue(
                s,
                t,
                &mut tx,
                Grant {
                    app: &app.app,
                    grant_type: apps::CIBA,
                    user: Some(&user),
                    scopes: row.scopes.clone(),
                    session_id: Some(sid.clone()),
                    org_id: row.org_id.clone(),
                    project_id: None,
                    auth_time: row.auth_time,
                    amr: row.amr.clone(),
                    nonce: None,
                    refresh_family: family,
                    dpop_jkt: dpop.map(str::to_owned),
                    audience: None,
                    act: None,
                    not_after: None,
                    authorization_details: Vec::new(),
                    granted_details: Vec::new(),
                },
            )
            .await?;
            oauthz_store::oauth::note_session_client(tx.conn(), &sid, &row.app_id).await.map_err(server_error)?;
            tx.commit().await.map_err(server_error)?;
            Ok(issued.body)
        }
        _ => Err(OAuthError::invalid_grant("the auth_req_id was already used")),
    }
}

// ---------------------------------------------------------------------------
// User approval (hosted UI)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct Lookup {
    request: String,
}

#[derive(Deserialize)]
pub struct Decide {
    request: String,
    approve: bool,
}

fn not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "invalid_request_id", "this request is invalid, has expired or was already answered")
}

/// The pending request and its client, for the signed-in user it names.
async fn pending(s: &AppState, t: &Tenancy, id: &str, user: UserId) -> Result<(CibaRequest, AppRecord), ApiError> {
    let row = store::pending(&s.db, t.tenant_id, id).await?.ok_or_else(not_found)?;
    if row.user_id != user.to_string() {
        return Err(ApiError::forbidden("this request is for another account; sign in with that account to answer it"));
    }
    let app_id: AppId = row.app_id.parse().map_err(|_| not_found())?;
    let app = apps::get(&s.db, t.tenant_id, app_id).await.map_err(|_| not_found())?;
    Ok((row, app))
}

/// The pending request, its client and the user, if this session may
/// answer it: the named user's own (not an impersonation), still active and
/// allowed in the request's org. Lookup and both answers check the same.
async fn answerable(
    s: &AppState,
    t: &Tenancy,
    headers: &HeaderMap,
    meta: &RequestMeta,
    id: &str,
) -> Result<(CibaRequest, AppRecord, oauthz_store::oauth::Session, User), ApiError> {
    let session = browser_session(s, t, headers).await?;
    let (row, app) = pending(s, t, id, session.user_id).await?;
    let user = oauthz_store::users::get(&s.db, t.tenant_id, session.user_id).await?;
    if user.state != UserState::Active {
        return Err(ApiError::forbidden("account is not active"));
    }
    // Someone acting as the user must not sign apps in on their behalf.
    if session.impersonation_id.is_some() {
        return Err(ApiError::forbidden("requests cannot be answered while impersonating"));
    }
    check_org(s, t, row.org_id.as_deref(), &session, &user, meta, "this app asks for").await?;
    Ok((row, app, session, user))
}

/// `POST /oauth/ciba/lookup`: what the client asks for.
pub async fn lookup(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Json(l): Json<Lookup>) -> Result<Json<Value>, ApiError> {
    let (row, app, _, _) = answerable(&s, &t, &headers, &meta, &l.request).await?;
    Ok(Json(json!({
        "client_id": app.app.id,
        "client_name": app.app.name,
        "scopes": row.scopes,
        "org_id": row.org_id,
        "binding_message": row.binding_message,
        "expires_at": row.expires_at.unix_timestamp(),
    })))
}

/// `POST /oauth/ciba/decide`: approve or deny.
pub async fn decide(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Json(d): Json<Decide>) -> Result<StatusCode, ApiError> {
    let (row, app, session, user) = answerable(&s, &t, &headers, &meta, &d.request).await?;
    let at = auth_time(&session.auth_events).ok_or_else(|| ApiError::unauthorized("sign in again"))?;
    let actor = oauthz_store::Actor { kind: oauthz_store::ActorKind::User, id: Some(user.id.into()), cred_id: None, impersonator: None };
    let mut tx = AuditedTx::begin(&s.db, AuditCtx { tenant_id: t.tenant_id, actor, meta }).await?;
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
    // Answered by a concurrent request since `pending` read it.
    decided.then_some(()).ok_or_else(not_found)?;
    tx.record(Event::new(EventType::CibaDecided).resource(user.id).org_opt(row.org_id.as_deref().and_then(|o| o.parse().ok())).data(json!({
        "request_id": row.id, "client_id": app.app.id, "approved": d.approve, "scopes": row.scopes, "org_id": row.org_id,
    })));
    tx.commit().await?;
    ping(&s, &row, &app);
    Ok(StatusCode::NO_CONTENT)
}

/// Ping mode (CIBA §10.2): tells the client the request was answered, so
/// it can redeem it (fire and forget, bounded time; the client may still
/// poll).
fn ping(s: &AppState, row: &CibaRequest, app: &AppRecord) {
    let (Some(sealed), Some(current)) = (&row.ping_sealed, app.app.backchannel_client_notification_endpoint.as_deref()) else { return };
    let opened = s.sealer.open(&ping_context(&row.id), sealed).ok().and_then(|b| serde_json::from_slice::<Ping>(&b).ok());
    let Some(p) = opened else {
        tracing::warn!(request = %row.id, "backchannel authentication ping secret could not be opened");
        return;
    };
    // The token goes only where the client asked for it: an endpoint changed
    // while the request was pending may belong to someone else.
    if p.endpoint != current {
        tracing::warn!(request = %row.id, "client notification endpoint changed since the request; not pinged");
        return;
    }
    let uri = p.endpoint.clone();
    let s2 = s.clone();
    tokio::spawn(async move {
        if crate::outbound::check_url(&s2.config, &uri).await.is_err() {
            tracing::warn!(uri = %super::redacted_uri(&uri), "client notification endpoint refused by outbound policy");
            return;
        }
        let r = s2.http.post(&uri).timeout(std::time::Duration::from_secs(5)).bearer_auth(&p.token).json(&json!({"auth_req_id": p.auth_req_id})).send().await;
        if let Err(e) = r.and_then(|r| r.error_for_status()) {
            tracing::warn!(uri = %super::redacted_uri(&uri), error = %e.without_url(), "client notification delivery failed");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{expiry, is_b64token};

    #[test]
    fn requests_wait_as_asked_up_to_ten_minutes() {
        assert_eq!(expiry(None).ok(), Some(300));
        assert_eq!(expiry(Some(" 30 ")).ok(), Some(30));
        assert_eq!(expiry(Some("9999")).ok(), Some(600));
        assert!(expiry(Some("0")).is_err() && expiry(Some("soon")).is_err());
    }

    #[test]
    fn notification_tokens_are_bearer_tokens() {
        assert!(is_b64token("Tok-1.2_3~4+5/6==") && is_b64token("a"));
        assert!(!is_b64token("") && !is_b64token("==") && !is_b64token("has:colon") && !is_b64token("pad=ding") && !is_b64token("a b"));
    }
}
