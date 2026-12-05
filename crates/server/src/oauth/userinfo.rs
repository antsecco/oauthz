//! UserInfo (OIDC Core §5.3), RP-initiated logout and JWKS.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Json;
use oauthz_oidc::jwt::{self, Validation};
use oauthz_oidc::scope;
use oauthz_store::oauth as store;
use oauthz_store::{Actor, ActorKind, AuditCtx, AuditedTx, Event, EventType};
use oauthz_zid::{AppId, UserId};
use serde::Deserialize;
use serde_json::{Value, json};

use super::authorize::{current_session, html_escape};
use super::issue::{PROTECTED_CLAIMS, user_claims};
use super::token::access_token_live;
use super::{SESSION_COOKIE, set_cookie};
use crate::auth::Meta;
use crate::error::ApiError;
use crate::signing::{DEFAULT_ALG, signing_key, verify_access_token};
use crate::state::AppState;
use crate::tenancy::Tenancy;

fn bearer_error(code: &str, desc: &str) -> Response {
    let challenge = format!("Bearer error=\"{code}\", error_description=\"{desc}\"");
    let mut r = (StatusCode::UNAUTHORIZED, Json(json!({"error": code, "error_description": desc}))).into_response();
    if let Ok(v) = header::HeaderValue::from_str(&challenge) {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    r
}

pub async fn userinfo(State(s): State<AppState>, t: Tenancy, headers: HeaderMap) -> Response {
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
    else {
        return bearer_error("invalid_request", "missing bearer token");
    };
    let claims = match verify_access_token(&s, t.tenant_id, &t.issuer, token.trim()).await {
        Ok(c) if access_token_live(&s, &t, &c).await => c,
        _ => return bearer_error("invalid_token", "invalid, expired or revoked access token"),
    };
    let scopes = scope::parse(claims.get("scope").and_then(Value::as_str).unwrap_or_default()).unwrap_or_default();
    if !scope::contains(&scopes, "openid") {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "insufficient_scope", "error_description": "openid scope required"}))).into_response();
    }
    let Some(uid) = claims.get("sub").and_then(Value::as_str).and_then(|s| s.parse::<UserId>().ok()) else {
        return bearer_error("invalid_token", "token has no user subject");
    };
    let Ok(user) = oauthz_store::users::get(&s.db, t.tenant_id, uid).await else {
        return bearer_error("invalid_token", "unknown subject");
    };
    let mut out = user_claims(&user, &scopes);
    out.insert("sub".into(), json!(user.id));
    out.insert("tenant_id".into(), json!(t.tenant_id));
    if let Some(o) = claims.get("org_id") {
        out.insert("org_id".into(), o.clone());
    }
    let payload = json!({"function": "pre_userinfo", "claims": out, "context": {"client_id": claims.get("client_id"), "user": user}});
    match crate::actions_runtime::invoke_sync(&s, t.tenant_id, &["function:pre_userinfo".into()], payload.clone()).await {
        Ok(v) if v != payload => {
            if let Some(Value::Object(new)) = v.get("claims") {
                out.retain(|k, _| PROTECTED_CLAIMS.contains(&k.as_str()) || new.contains_key(k));
                for (k, val) in new {
                    if !PROTECTED_CLAIMS.contains(&k.as_str()) {
                        out.insert(k.clone(), val.clone());
                    }
                }
            }
        }
        Ok(_) => {}
        Err(e) => return ApiError::internal(format!("action failed: {e}")).into_response(),
    }
    (StatusCode::OK, [(header::CACHE_CONTROL, "no-store")], Json(Value::Object(out))).into_response()
}

#[derive(Deserialize)]
pub struct LogoutParams {
    id_token_hint: Option<String>,
    post_logout_redirect_uri: Option<String>,
    client_id: Option<String>,
    state: Option<String>,
}

/// RP-initiated logout (OIDC RP-Initiated Logout 1.0): ends the browser
/// session and its refresh tokens, then redirects to a registered
/// post-logout URI.
pub async fn logout(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Query(p): Query<LogoutParams>) -> Response {
    // Identify the client: from a valid id_token_hint (expiry ignored, as
    // the spec allows) or client_id.
    let hinted_client = match &p.id_token_hint {
        Some(hint) => {
            let jwks = oauthz_store::keys::published_jwks(&s.db, t.tenant_id).await.unwrap_or_default();
            let v = Validation { issuer: &t.issuer, typ: None, now: i64::MIN, leeway: 0 };
            match jwt::verify(hint, &jwks, &v) {
                Ok(c) => c.get("aud").and_then(Value::as_str).map(str::to_owned),
                Err(_) => return (StatusCode::BAD_REQUEST, Html("invalid id_token_hint")).into_response(),
            }
        }
        None => None,
    };
    let client_id = hinted_client.or(p.client_id.clone());
    let redirect = match (&p.post_logout_redirect_uri, &client_id) {
        (Some(uri), Some(cid)) => {
            let app = match cid.parse::<AppId>() {
                Ok(a) => oauthz_store::apps::get(&s.db, t.tenant_id, a).await.ok(),
                Err(_) => None,
            };
            match app {
                Some(a) if a.app.post_logout_redirect_uris.iter().any(|r| r == uri) => Some(uri.clone()),
                _ => return (StatusCode::BAD_REQUEST, Html("post_logout_redirect_uri is not registered")).into_response(),
            }
        }
        (Some(_), None) => return (StatusCode::BAD_REQUEST, Html("post_logout_redirect_uri requires client_id or id_token_hint")).into_response(),
        _ => None,
    };

    if let Some(session) = current_session(&s, &t, &headers).await {
        let ctx = AuditCtx {
            tenant_id: t.tenant_id,
            actor: Actor { kind: ActorKind::User, id: Some(session.user_id.into()), cred_id: Some(session.id.into()) },
            meta,
        };
        let r: Result<(), ApiError> = async {
            let mut tx = AuditedTx::begin(&s.db, ctx).await?;
            store::revoke_session(tx.conn(), t.tenant_id, session.id).await?;
            tx.record(Event::new(EventType::LoggedOut).resource(session.user_id).data(json!({"session_id": session.id, "client_id": client_id})));
            tx.commit().await?;
            Ok(())
        }
        .await;
        if let Err(e) = r {
            return e.into_response();
        }
    }
    let clear = set_cookie(&s, SESSION_COOKIE, "", "/", 0);
    match redirect {
        Some(uri) => {
            let mut u = match url::Url::parse(&uri) {
                Ok(u) => u,
                Err(_) => return StatusCode::BAD_REQUEST.into_response(),
            };
            if let Some(st) = &p.state {
                u.query_pairs_mut().append_pair("state", st);
            }
            ([(header::SET_COOKIE, clear)], Redirect::to(u.as_str())).into_response()
        }
        None => (
            [(header::SET_COOKIE, clear)],
            Html(format!("<!doctype html><meta charset=utf-8><title>Signed out</title><p>You have been signed out of {}.</p>", html_escape(&t.issuer))),
        )
            .into_response(),
    }
}

/// The tenant's public keys. Ensures a default key exists first so the
/// set is never empty.
pub async fn jwks(State(s): State<AppState>, t: Tenancy) -> Result<Response, ApiError> {
    signing_key(&s, t.tenant_id, DEFAULT_ALG).await?;
    let keys = oauthz_store::keys::published_jwks(&s.db, t.tenant_id).await?;
    Ok(([(header::CACHE_CONTROL, "public, max-age=300")], Json(json!({"keys": keys}))).into_response())
}
