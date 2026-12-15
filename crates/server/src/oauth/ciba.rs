//! Client-initiated backchannel authentication (OpenID Connect CIBA Core
//! 1.0), poll and ping modes.
//!
//! A confidential client names a user at `/oauth/bc-authorize` (a login
//! hint or an ID token it was issued) and gets an `auth_req_id`. The user
//! hears of the request by email, SMS or the audited
//! `user.backchannel_authentication_requested` event (which an Actions
//! execution can deliver), opens the approval link on the hosted UI,
//! signs in, and approves or denies (`/oauth/ciba/lookup`,
//! `/oauth/ciba/decide`, session cookie plus CSRF header). Only the named
//! user can decide, under the same rules as a device approval: an active
//! account, the client's org restriction, org membership and the org's
//! policy, and never while impersonating. The client polls the token
//! endpoint with the CIBA grant; in ping mode it is also told at its
//! notification endpoint once the user has decided.

use axum::Json;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use oauthz_authn::sender::{EmailMessage, SmsMessage};
use oauthz_domain::{User, UserState};
use oauthz_oidc::jwt::{self, Validation};
use oauthz_oidc::{OAuthError, OAuthErrorCode, scope};
use oauthz_store::apps::{self, AppRecord};
use oauthz_store::ciba::{self as store, Decision, NewRequest, Ping};
use oauthz_store::{AuditCtx, AuditedTx, Event, EventType};
use oauthz_zid::{AppId, OrgId, UserId};
use serde::Deserialize;
use serde_json::{Value, json};

use super::authorize::{auth_time, check_allowed_org, html_escape};
use super::device::{browser_session, check_org};
use super::issue::{Grant, prepare};
use super::token::{OAuthReply, TokenForm, authenticate_client};
use super::{hash, now, random_token};
use crate::auth::Meta;
use crate::client_cert::{ClientCert, Presented};
use crate::error::ApiError;
use crate::state::AppState;
use crate::tenancy::Tenancy;

/// How long a request lives unless the client asks for less.
pub const DEFAULT_EXPIRY_SECS: i64 = 600;
/// The longest `requested_expiry` honoured.
pub const MAX_EXPIRY_SECS: i64 = 1800;
pub const POLL_INTERVAL_SECS: i32 = 5;
/// Shown to the user on their phone or in a short message: kept short.
pub const MAX_BINDING_MESSAGE: usize = 100;
/// CIBA §7.1: a bearer token; bounded to keep stored requests small.
pub const MAX_NOTIFICATION_TOKEN: usize = 1024;

fn server_error(e: impl std::fmt::Display) -> OAuthError {
    tracing::error!(error = %e, "backchannel authentication storage error");
    OAuthError::server_error("internal error")
}

/// `POST /oauth/bc-authorize`
pub async fn bc_authorize(
    State(s): State<AppState>,
    t: Tenancy,
    Meta(meta): Meta,
    Presented(cert): Presented,
    headers: HeaderMap,
    Form(f): Form<TokenForm>,
) -> Response {
    match start(&s, &t, meta, &headers, &f, cert.as_ref()).await {
        Ok(v) => (StatusCode::OK, [(axum::http::header::CACHE_CONTROL, "no-store")], Json(v)).into_response(),
        Err(e) => OAuthReply(e).into_response(),
    }
}

/// The user a hint names, if they exist and are active.
async fn hinted_user(s: &AppState, t: &Tenancy, app: &AppRecord, f: &TokenForm) -> Result<User, OAuthError> {
    let hints = [f.login_hint.is_some(), f.id_token_hint.is_some(), f.login_hint_token.is_some()].iter().filter(|h| **h).count();
    if hints != 1 {
        return Err(OAuthError::invalid_request("send exactly one of login_hint, id_token_hint and login_hint_token"));
    }
    if f.login_hint_token.is_some() {
        return Err(OAuthError::invalid_request("login_hint_token is not supported; use login_hint or id_token_hint"));
    }
    let unknown = || OAuthError::new(OAuthErrorCode::UnknownUserId, "no active user matches the hint");
    let user = if let Some(hint) = &f.id_token_hint {
        // An ID token this client was issued (CIBA §7.1); expiry is ignored,
        // as for logout.
        let jwks = oauthz_store::keys::published_jwks(&s.db, t.tenant_id).await.map_err(server_error)?;
        let v = Validation { issuer: &t.issuer, typ: Some("JWT"), now: i64::MIN, leeway: 0 };
        let claims = jwt::verify(hint, &jwks, &v).map_err(|_| OAuthError::invalid_request("invalid id_token_hint"))?;
        if claims.get("aud").and_then(Value::as_str) != Some(app.app.id.to_string().as_str()) {
            return Err(OAuthError::invalid_request("the id_token_hint was not issued to this client"));
        }
        let Some(uid) = claims.get("sub").and_then(Value::as_str).and_then(|s| s.parse::<UserId>().ok()) else { return Err(unknown()) };
        oauthz_store::users::get(&s.db, t.tenant_id, uid).await.ok()
    } else {
        // A user id, a username, or a verified email address.
        let hint = f.login_hint.as_deref().unwrap_or_default().trim();
        match hint.parse::<UserId>() {
            Ok(uid) => oauthz_store::users::get(&s.db, t.tenant_id, uid).await.ok(),
            Err(_) => oauthz_store::users::find_by_login(&s.db, t.tenant_id, hint).await.map_err(server_error)?,
        }
    };
    user.filter(|u| u.state == UserState::Active).ok_or_else(unknown)
}

/// CIBA §7.1: shown to the user to tie the request to what they see on the
/// consumption device: short, printable, one line.
fn binding_message(f: &TokenForm) -> Result<Option<&str>, OAuthError> {
    let Some(m) = f.binding_message.as_deref() else { return Ok(None) };
    if m.trim().is_empty() || m.chars().count() > MAX_BINDING_MESSAGE || m.chars().any(char::is_control) {
        return Err(OAuthError::new(
            OAuthErrorCode::InvalidBindingMessage,
            format!("binding_message must be 1 to {MAX_BINDING_MESSAGE} printable characters on one line"),
        ));
    }
    Ok(Some(m))
}

fn expiry(f: &TokenForm) -> Result<i64, OAuthError> {
    match f.requested_expiry.as_deref() {
        None => Ok(DEFAULT_EXPIRY_SECS),
        Some(raw) => match raw.parse::<i64>() {
            Ok(n) if n > 0 => Ok(n.min(MAX_EXPIRY_SECS)),
            _ => Err(OAuthError::invalid_request("requested_expiry must be a positive number of seconds")),
        },
    }
}

async fn start(
    s: &AppState,
    t: &Tenancy,
    meta: oauthz_store::RequestMeta,
    headers: &HeaderMap,
    f: &TokenForm,
    cert: Option<&ClientCert>,
) -> Result<Value, OAuthError> {
    let app = authenticate_client(s, t, headers, f, cert).await?;
    if !apps::may_use_grant(&app.app, apps::CIBA) {
        return Err(OAuthError::new(OAuthErrorCode::UnauthorizedClient, "client may not use backchannel authentication"));
    }
    if f.authorization_details.is_some() {
        return Err(super::rar::unsupported());
    }
    if f.request.is_some() {
        return Err(OAuthError::invalid_request("signed authentication requests are not supported"));
    }
    let requested = scope::parse(f.scope.as_deref().unwrap_or_default()).map_err(OAuthError::invalid_scope)?;
    if !requested.iter().any(|x| x == "openid") {
        return Err(OAuthError::invalid_scope("backchannel authentication requests must ask for the openid scope"));
    }
    let scopes = scope::grant(&requested, &app.app.allowed_scopes);
    // An app's own management access needs the browser consent screen.
    if scopes.iter().any(|x| x == crate::auth::API_SCOPE) {
        return Err(OAuthError::invalid_scope(format!("{} cannot be requested with backchannel authentication", crate::auth::API_SCOPE)));
    }
    let ping = app.app.backchannel_token_delivery_mode.as_deref() == Some("ping");
    let notification_token = match (ping, f.client_notification_token.as_deref()) {
        (true, None) => return Err(OAuthError::invalid_request("client_notification_token is required in ping mode")),
        (true, Some(tok)) if tok.len() <= MAX_NOTIFICATION_TOKEN && is_b64token(tok) => Some(tok),
        (true, Some(_)) => {
            return Err(OAuthError::invalid_request(format!(
                "client_notification_token must be a bearer token (RFC 6750) of at most {MAX_NOTIFICATION_TOKEN} characters"
            )));
        }
        // Poll mode never calls the client back: the token is not kept.
        (false, _) => None,
    };
    let message = binding_message(f)?;
    let expires_in = expiry(f)?;
    let org_id = match (t.org_id, f.org_id.as_deref()) {
        (Some(o), _) => Some(o),
        (None, Some(raw)) => match raw.parse::<OrgId>() {
            Ok(o) if oauthz_store::orgs::get(&s.db, t.tenant_id, o).await.is_ok() => Some(o),
            _ => return Err(OAuthError::invalid_request("unknown org_id")),
        },
        (None, None) => app.app.org_id,
    };
    check_allowed_org(s, t, &app, org_id).await?;
    let user = hinted_user(s, t, &app, f).await?;
    let channel = app.app.backchannel_user_notification.as_str();
    let destination = match channel {
        "email" => Some(user.email.clone().filter(|_| user.email_verified).ok_or_else(|| unreachable("a verified email address"))?),
        "sms" => Some(user.phone.clone().filter(|_| user.phone_verified).ok_or_else(|| unreachable("a verified phone number"))?),
        _ => None,
    };
    let auth_req_id = random_token();
    let endpoint = app.app.backchannel_client_notification_endpoint.clone();
    let ping_details = notification_token.map(|tok| Ping { auth_req_id: auth_req_id.clone(), client_notification_token: tok.to_owned(), endpoint });
    let org = org_id.map(|o| o.to_string());
    let id = uuid::Uuid::now_v7().to_string();
    let link = format!("{}?request={id}", s.config.routes.public_url(&t.issuer, "/ui/ciba"));
    // A request the user never hears of is refused, so the notice goes out
    // first (no transaction is open while it reads the provider and sends),
    // then the request is stored with its audit event.
    if let Some(to) = destination {
        notify_user(s, t, &app, channel, to, message, &link).await.map_err(|e| {
            tracing::warn!(error = %e.detail, "backchannel authentication notice not sent");
            OAuthError::server_error(format!("could not notify the user by {channel}"))
        })?;
    }
    let actor = oauthz_store::Actor { kind: oauthz_store::ActorKind::App, id: Some(app.app.id.into()), cred_id: None, impersonator: None };
    let mut tx = AuditedTx::begin(&s.db, AuditCtx { tenant_id: t.tenant_id, actor, meta }).await.map_err(server_error)?;
    store::create(
        tx.conn(),
        &s.sealer,
        t.tenant_id,
        &NewRequest {
            id: &id,
            app_id: &app.app.id.to_string(),
            auth_req_id_hash: &hash(&auth_req_id),
            user_id: user.id,
            scopes: &scopes,
            org_id: org.as_deref(),
            binding_message: message,
            ping: ping_details.as_ref(),
            interval_secs: POLL_INTERVAL_SECS,
            expires_at: now() + time::Duration::seconds(expires_in),
        },
    )
    .await
    .map_err(server_error)?;
    // The event carries what a tenant's own channel needs to reach the user
    // (never the auth_req_id, which is the client's).
    tx.record(Event::new(EventType::BackchannelAuthenticationRequested).resource(user.id).org_opt(org_id).data(json!({
        "request_id": id, "client_id": app.app.id, "client_name": app.app.name, "scopes": scopes,
        "binding_message": message, "approval_url": link, "channel": channel, "expires_in": expires_in,
    })));
    tx.commit().await.map_err(server_error)?;
    Ok(json!({"auth_req_id": auth_req_id, "expires_in": expires_in, "interval": POLL_INTERVAL_SECS}))
}

/// RFC 6750 §2.1 `b64token`: what fits a Bearer authorization header.
fn is_b64token(tok: &str) -> bool {
    let body = tok.trim_end_matches('=');
    !body.is_empty() && body.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
}

fn unreachable(what: &str) -> OAuthError {
    OAuthError::new(OAuthErrorCode::AccessDenied, format!("the user has no {what} to be notified at"))
}

async fn notify_user(s: &AppState, t: &Tenancy, app: &AppRecord, channel: &str, to: String, message: Option<&str>, link: &str) -> Result<(), ApiError> {
    let client = &app.app.name;
    let quoted = message.map(|m| format!(" (\"{m}\")")).unwrap_or_default();
    if channel == "sms" {
        let text = format!("{client} asks you to approve a sign-in{quoted}. Approve or deny: {link}");
        return crate::providers::send_sms(s, t.tenant_id, &SmsMessage { to, text }).await;
    }
    let brand = crate::routes::effective_branding(s, t).await.ok().and_then(|b| b.display_name).unwrap_or_else(|| "oauthz".into());
    let shown = message.map(|m| format!("<p>It shows: <strong>{}</strong></p>", html_escape(m))).unwrap_or_default();
    let msg = EmailMessage {
        to,
        subject: format!("Approve a sign-in to {client}"),
        text: format!(
            "{client} asks you to approve a sign-in to your {brand} account{quoted}.\n\nApprove or deny it here: {link}\n\n\
             If you did not start this, deny it."
        ),
        html: Some(format!(
            "<p>{c} asks you to approve a sign-in to your {b} account.</p>{shown}<p><a href=\"{l}\">Approve or deny it</a>.</p>\
             <p>If you did not start this, deny it.</p>",
            c = html_escape(client),
            b = html_escape(&brand),
            l = html_escape(link),
        )),
    };
    crate::providers::send_email(s, t.tenant_id, &msg).await
}

/// The `urn:openid:params:grant-type:ciba` grant.
pub async fn ciba_grant(
    s: &AppState,
    t: &Tenancy,
    ctx: AuditCtx,
    app: &AppRecord,
    auth_req_id: Option<&str>,
    bind: super::issue::Binding<'_>,
) -> Result<Value, OAuthError> {
    let id = auth_req_id.ok_or_else(|| OAuthError::invalid_request("auth_req_id is required"))?;
    let id_hash = hash(id);
    // Each attempt either settles the redemption (a body or an error) or
    // finds that the row changed after it was read and starts over.
    let mut issued = None;
    let mut attempts = 0;
    while issued.is_none() && attempts < super::token::REDEEM_ATTEMPTS {
        attempts += 1;
        let attempt: Result<Option<Value>, OAuthError> = {
            let row = store::get(&s.db, t.tenant_id, &id_hash).await.map_err(server_error)?;
            let Some(row) = row.filter(|r| r.app_id == app.app.id.to_string()) else {
                return Err(OAuthError::invalid_grant("invalid auth_req_id"));
            };
            if row.expires_at <= now() {
                return Err(OAuthError::new(OAuthErrorCode::ExpiredToken, "the authentication request has expired"));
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
                    let Some(sid) = row.session_id.clone() else { return Err(OAuthError::invalid_grant("invalid auth_req_id")) };
                    let user = oauthz_store::users::get(&s.db, t.tenant_id, row.user_id.parse().map_err(server_error)?)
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
                    if store::lock(tx.conn(), t.tenant_id, &id_hash).await.map_err(server_error)?.as_ref() != Some(&row) {
                        continue;
                    }
                    if row.expires_at <= now() {
                        return Err(OAuthError::new(OAuthErrorCode::ExpiredToken, "the authentication request has expired"));
                    }
                    let prepared = prepared?;
                    store::consume(tx.conn(), &row.id).await.map_err(server_error)?;
                    let issued = prepared.store(&mut tx, t.tenant_id).await?;
                    oauthz_store::oauth::note_session_client(tx.conn(), &sid, &row.app_id).await.map_err(server_error)?;
                    tx.commit().await.map_err(server_error)?;
                    Ok(Some(issued.body))
                }
                _ => Err(OAuthError::invalid_grant("the auth_req_id was already used")),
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
    request: String,
}

#[derive(Deserialize)]
pub struct Decide {
    request: String,
    approve: bool,
}

fn not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "invalid_request_id", "this request is invalid, has expired or is not for you")
}

/// The pending request, if it is addressed to the signed-in user.
async fn pending(s: &AppState, t: &Tenancy, id: &str, user: UserId) -> Result<(store::Request, AppRecord), ApiError> {
    let row = store::pending(&s.db, t.tenant_id, id, user).await?.ok_or_else(not_found)?;
    let app_id: AppId = row.app_id.parse().map_err(|_| not_found())?;
    let app = apps::get(&s.db, t.tenant_id, app_id).await.map_err(|_| not_found())?;
    Ok((row, app))
}

/// `POST /oauth/ciba/lookup`: what the client asks for.
pub async fn lookup(State(s): State<AppState>, t: Tenancy, headers: HeaderMap, Json(l): Json<Lookup>) -> Result<Json<Value>, ApiError> {
    let session = browser_session(&s, &t, &headers).await?;
    let (row, app) = pending(&s, &t, &l.request, session.user_id).await?;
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
    let session = browser_session(&s, &t, &headers).await?;
    let (row, app) = pending(&s, &t, &d.request, session.user_id).await?;
    let user = oauthz_store::users::get(&s.db, t.tenant_id, session.user_id).await?;
    if user.state != UserState::Active {
        return Err(ApiError::forbidden("account is not active"));
    }
    // Someone acting as the user must not approve sign-ins on their behalf.
    if session.impersonation_id.is_some() {
        return Err(ApiError::forbidden("sign-in requests cannot be approved while impersonating"));
    }
    if d.approve {
        check_org(&s, &t, row.org_id.as_deref(), &session, &user, &meta).await?;
    }
    let at = auth_time(&session.auth_events).ok_or_else(|| ApiError::unauthorized("sign in again"))?;
    let actor = oauthz_store::Actor { kind: oauthz_store::ActorKind::User, id: Some(user.id.into()), cred_id: None, impersonator: None };
    let mut tx = AuditedTx::begin(&s.db, AuditCtx { tenant_id: t.tenant_id, actor, meta }).await?;
    let decided = store::decide(
        tx.conn(),
        t.tenant_id,
        &row.id,
        user.id,
        &Decision { approve: d.approve, session_id: &session.id.to_string(), auth_time: at, amr: &super::issue::amr(&session.auth_events) },
    )
    .await?;
    // Decided by a concurrent request since `pending` read it.
    decided.then_some(()).ok_or_else(not_found)?;
    tx.record(Event::new(EventType::BackchannelAuthenticationDecided).resource(user.id).org_opt(row.org_id.as_deref().and_then(|o| o.parse().ok())).data(
        json!({
            "request_id": row.id, "client_id": app.app.id, "approved": d.approve, "scopes": row.scopes, "org_id": row.org_id,
        }),
    ));
    tx.commit().await?;
    if let Some(p) = store::ping(&s.sealer, &row)? {
        // The client gave its token for the endpoint it had registered then:
        // send it there only while that is still the app's endpoint, read
        // again now that the decision is committed.
        let current = apps::get(&s.db, t.tenant_id, app.app.id).await.ok().and_then(|a| a.app.backchannel_client_notification_endpoint);
        match p.endpoint.clone() {
            Some(then) if current.as_ref() == Some(&then) => ping_client(&s, then, p),
            _ => tracing::warn!(client_id = %app.app.id, "CIBA notification endpoint changed since the request; not pinged"),
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

/// CIBA §10.2: tells a ping-mode client that the request was decided (fire
/// and forget, bounded time, through the outbound policy). The endpoint is
/// logged without the credentials a client may have put in it.
fn ping_client(s: &AppState, endpoint: String, p: Ping) {
    let s = s.clone();
    tokio::spawn(async move {
        let shown = super::redacted_uri(&endpoint);
        if crate::outbound::check_url(&s.config, &endpoint).await.is_err() {
            tracing::warn!(endpoint = %shown, "CIBA notification endpoint refused by outbound policy");
            return;
        }
        let r = s
            .http
            .post(&endpoint)
            .timeout(std::time::Duration::from_secs(5))
            .bearer_auth(&p.client_notification_token)
            .json(&json!({"auth_req_id": p.auth_req_id}))
            .send()
            .await;
        // Redirects are not followed, so a 3xx did not reach the client.
        match r {
            Ok(r) if r.status().is_success() => {}
            Ok(r) => tracing::warn!(endpoint = %shown, status = %r.status(), "CIBA ping notification failed"),
            Err(e) => tracing::warn!(endpoint = %shown, error = %e.without_url(), "CIBA ping notification failed"),
        }
    });
}
