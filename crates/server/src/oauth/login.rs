//! The interactive login flow started by `/oauth/authorize`.
//!
//! A flow is bound to the browser that started it by a random cookie
//! (only its hash is stored), which also makes cross-site form posts
//! useless (CSRF): the cookie is `SameSite=Lax` and scoped to `/login`.
//! The built-in page is a minimal fallback; the hosted UI drives the same
//! JSON endpoints.

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use oauthz_domain::{AuthEvent, AuthMethod, UserState};
use oauthz_oidc::OAuthError;
use oauthz_store::oauth::{self as store, Flow, NewSession};
use oauthz_store::{Actor, ActorKind, AuditCtx, AuditedTx, Event, EventType};
use oauthz_zid::FlowId;
use serde::Deserialize;
use serde_json::{Value, json};

use super::authorize::{Finish, error_redirect, finish, flow_cookie_name, html_escape};
use super::{AuthRequest, MAX_FLOW_ATTEMPTS, SESSION_COOKIE, SESSION_TTL_SECS, cookie, hash, now, random_token, set_cookie};
use crate::auth::Meta;
use crate::error::ApiError;
use crate::state::AppState;
use crate::tenancy::Tenancy;

#[derive(Deserialize)]
pub struct PageQuery {
    flow: String,
}

/// Minimal built-in login page.
pub async fn page(Query(q): Query<PageQuery>) -> Html<String> {
    render_page(&q.flow, None, None)
}

fn render_page(flow: &str, error: Option<&str>, login_hint: Option<&str>) -> Html<String> {
    let flow = html_escape(flow);
    let error = error.map(|e| format!("<p role=alert style=\"color:#b00\">{}</p>", html_escape(e))).unwrap_or_default();
    let hint = html_escape(login_hint.unwrap_or_default());
    Html(format!(
        "<!doctype html><meta charset=utf-8><meta name=viewport content=\"width=device-width\"><title>Sign in</title>\
         <main style=\"font-family:system-ui;max-width:22rem;margin:4rem auto\"><h1>Sign in</h1>{error}\
         <form method=post action=\"/login/flows/{flow}/password\">\
         <label>Username or email<br><input name=username autocomplete=username required value=\"{hint}\"></label><br><br>\
         <label>Password<br><input name=password type=password autocomplete=current-password required></label><br><br>\
         <button type=submit>Continue</button></form></main>"
    ))
}

async fn load_bound_flow(s: &AppState, t: &Tenancy, headers: &HeaderMap, id: &str) -> Result<(Flow, AuthRequest), ApiError> {
    let fid: FlowId = id.parse().map_err(|_| ApiError::not_found("unknown login flow"))?;
    let flow = store::get_flow(&s.db, t.tenant_id, fid).await.map_err(|_| ApiError::not_found("unknown login flow"))?;
    let bound = cookie(headers, &flow_cookie_name(id))
        .is_some_and(|c| oauthz_logic::pkce::ct_eq(&hash(c), &flow.binding_hash));
    if !bound {
        return Err(ApiError::forbidden("this login flow was started in another browser"));
    }
    if flow.completed || flow.expired {
        return Err(ApiError::new(StatusCode::GONE, "flow_expired", "this login flow has expired; start again"));
    }
    let req: AuthRequest = serde_json::from_value(flow.request.clone()).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((flow, req))
}

/// Flow description for the hosted UI.
pub async fn get_flow(
    State(s): State<AppState>,
    t: Tenancy,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<axum::Json<Value>, ApiError> {
    let (flow, req) = load_bound_flow(&s, &t, &headers, &id).await?;
    let app_name = match req.client_id.parse() {
        Ok(a) => oauthz_store::apps::get(&s.db, t.tenant_id, a).await.map(|a| a.app.name).ok(),
        Err(_) => None,
    };
    Ok(axum::Json(json!({
        "id": flow.id,
        "client_id": req.client_id,
        "client_name": app_name,
        "org_id": req.org_id,
        "login_hint": req.login_hint,
        "steps": ["password"],
        "attempts_remaining": (MAX_FLOW_ATTEMPTS - flow.attempts).max(0),
    })))
}

#[derive(Deserialize)]
struct PasswordStep {
    username: String,
    password: String,
}

/// Password step. Accepts a form post (built-in page) or JSON (hosted UI).
pub async fn password(
    State(s): State<AppState>,
    t: Tenancy,
    Meta(meta): Meta,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let is_form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|c| c.starts_with("application/x-www-form-urlencoded"));
    let step: Result<PasswordStep, String> = if is_form {
        serde_urlencoded::from_bytes(&body).map_err(|e| e.to_string())
    } else {
        serde_json::from_slice(&body).map_err(|e| e.to_string())
    };
    let step = match step {
        Ok(v) => v,
        Err(e) => return ApiError::bad_request(e).into_response(),
    };
    let (flow, req) = match load_bound_flow(&s, &t, &headers, &id).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let reply_error = |status: StatusCode, msg: &str| -> Response {
        if is_form {
            (status, render_page(&id, Some(msg), Some(&step.username))).into_response()
        } else {
            ApiError::new(status, "login_failed", msg).into_response()
        }
    };
    if flow.attempts >= MAX_FLOW_ATTEMPTS {
        return reply_error(StatusCode::TOO_MANY_REQUESTS, "too many attempts; start again");
    }
    if let Err(e) = store::flow_attempt(&s.db, flow.id).await {
        return ApiError::from(e).into_response();
    }

    let found = match oauthz_store::users::find_for_login(&s.db, t.tenant_id, step.username.trim()).await {
        Ok(f) => f,
        Err(e) => return ApiError::from(e).into_response(),
    };
    let phc = found.as_ref().and_then(|(_, p)| p.clone());
    let password = step.password.clone();
    let ok = tokio::task::spawn_blocking(move || oauthz_authn::password::verify(&password, phc.as_deref()))
        .await
        .unwrap_or(false);
    let user = match found {
        Some((u, _)) if ok && u.state == UserState::Active => u,
        other => {
            let reason = match &other {
                None => "unknown_user",
                Some((_, _)) if !ok => "bad_password",
                Some(_) => "inactive_user",
            };
            let ctx = AuditCtx { tenant_id: t.tenant_id, actor: Actor::anonymous(), meta: meta.clone() };
            let mut ev = Event::new(EventType::LoginFailed).data(json!({"reason": reason, "flow_id": flow.id, "method": "password"}));
            if let Some((u, _)) = &other {
                ev = ev.resource(u.id);
            }
            if let Err(e) = oauthz_store::audit::record(&s.db, ctx, [ev]).await {
                return ApiError::from(e).into_response();
            }
            let left = MAX_FLOW_ATTEMPTS - flow.attempts - 1;
            return reply_error(StatusCode::UNAUTHORIZED, &format!("invalid username or password ({left} attempts left)"));
        }
    };

    // Create the session and complete the flow atomically, audited.
    let token = random_token();
    let events = [AuthEvent { method: AuthMethod::Password, idp_id: None, at: now() }];
    let ctx = AuditCtx {
        tenant_id: t.tenant_id,
        actor: Actor { kind: ActorKind::User, id: Some(user.id.into()), cred_id: None },
        meta: meta.clone(),
    };
    let session_id = match async {
        let mut tx = AuditedTx::begin(&s.db, ctx).await?;
        if !store::complete_flow(tx.conn(), flow.id).await? {
            return Err(ApiError::new(StatusCode::GONE, "flow_expired", "this login flow was already used"));
        }
        let sid = store::create_session(
            tx.conn(),
            NewSession {
                tenant_id: t.tenant_id,
                user_id: user.id,
                token_hash: &hash(&token),
                auth_events: &events,
                ip: meta.ip,
                user_agent: meta.user_agent.as_deref(),
                expires_at: now() + time::Duration::seconds(SESSION_TTL_SECS),
            },
        )
        .await?;
        tx.record(
            Event::new(EventType::LoginSucceeded)
                .resource(user.id)
                .org_opt(req.org_id.as_deref().and_then(|o| o.parse().ok()))
                .data(json!({"session_id": sid, "method": "password", "client_id": req.client_id})),
        );
        tx.commit().await?;
        Ok::<_, ApiError>(sid)
    }
    .await
    {
        Ok(sid) => sid,
        Err(e) => return e.into_response(),
    };

    let session = store::Session {
        id: session_id,
        tenant_id: t.tenant_id,
        user_id: user.id,
        auth_events: events.to_vec(),
        expires_at: now() + time::Duration::seconds(SESSION_TTL_SECS),
    };
    let url = match finish(&s, &t, &req, &session, &meta).await {
        Ok(url) => url,
        Err(Finish::Internal(e)) => return e.into_response(),
        Err(Finish::Denied(e)) => location(&error_redirect(&req.redirect_uri, req.state.as_deref(), &t.issuer, &e)),
        Err(Finish::Reauthenticate) => location(&error_redirect(
            &req.redirect_uri,
            req.state.as_deref(),
            &t.issuer,
            &OAuthError::new(oauthz_oidc::OAuthErrorCode::AccessDenied, "authentication does not satisfy requirements"),
        )),
    };
    let set_session = set_cookie(&s, SESSION_COOKIE, &token, "/", SESSION_TTL_SECS);
    let clear_flow = set_cookie(&s, &flow_cookie_name(&id), "", "/login", 0);
    let cookies = axum::response::AppendHeaders([(header::SET_COOKIE, set_session), (header::SET_COOKIE, clear_flow)]);
    if is_form {
        (cookies, Redirect::to(&url)).into_response()
    } else {
        (cookies, axum::Json(json!({"redirect_to": url}))).into_response()
    }
}

fn location(r: &Response) -> String {
    r.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()).unwrap_or_default().to_owned()
}
