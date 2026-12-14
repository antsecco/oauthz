//! UserInfo (OIDC Core §5.3), RP-initiated logout and JWKS.

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use oauthz_oidc::jwt::{self, Validation};
use oauthz_oidc::scope;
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
    // DPoP proofs are verified with ML-DSA only (REQ-PKJ-003), whatever
    // oauthz signs its own tokens with.
    let algs = oauthz_oidc::pq::PqAlg::ALL.map(|a| a.as_str()).join(" ");
    let challenge = format!("Bearer error=\"{code}\", error_description=\"{desc}\", DPoP algs=\"{algs}\"");
    let mut r = (StatusCode::UNAUTHORIZED, Json(json!({"error": code, "error_description": desc}))).into_response();
    r.headers_mut().extend(header::HeaderValue::from_str(&challenge).ok().map(|v| (header::WWW_AUTHENTICATE, v)));
    r
}

pub async fn userinfo(
    State(s): State<AppState>,
    t: Tenancy,
    crate::client_cert::Presented(cert): crate::client_cert::Presented,
    method: axum::http::Method,
    headers: HeaderMap,
) -> Response {
    let Some((scheme, token)) = crate::dpop::access_token(&headers) else {
        return bearer_error("invalid_request", "missing bearer token");
    };
    let claims = match verify_access_token(&s, t.tenant_id, &t.issuer, token).await {
        Ok(c) if access_token_live(&s, &t, &c).await => c,
        _ => return bearer_error("invalid_token", "invalid, expired or revoked access token"),
    };
    if let Err(e) = crate::dpop::check_presentation(
        &s,
        &t,
        &headers,
        &crate::dpop::Presented { scheme, token, method: &method, path: "/oauth/userinfo", cert: cert.as_ref() },
        &claims,
    )
    .await
    {
        if e == crate::dpop::USE_NONCE {
            let mut r = (StatusCode::UNAUTHORIZED, Json(json!({"error": e, "error_description": "a DPoP nonce is required"}))).into_response();
            r.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static("DPoP error=\"use_dpop_nonce\", error_description=\"a DPoP nonce is required\""),
            );
            return r;
        }
        return bearer_error("invalid_token", e);
    }
    let scopes = scope::parse(claims.get("scope").and_then(Value::as_str).unwrap_or_default()).unwrap_or_default();
    if !scope::contains(&scopes, "openid") {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "insufficient_scope", "error_description": "openid scope required"}))).into_response();
    }
    // Clients get no `openid` scope, and a user's tokens die with their
    // sessions, so this is a guard rather than a path.
    let uid = claims.get("sub").and_then(Value::as_str).and_then(|s| s.parse::<UserId>().ok());
    let user = futures::future::OptionFuture::from(uid.map(|u| oauthz_store::users::get(&s.db, t.tenant_id, u))).await.and_then(Result::ok);
    let Some(user) = user else { return bearer_error("invalid_token", "token has no known user subject") };
    let mut out = user_claims(&user, &scopes);
    out.insert("sub".into(), json!(user.id));
    out.insert("tenant_id".into(), json!(t.tenant_id));
    for name in ["org_id", "project_id"] {
        out.extend(claims.get(name).map(|value| (name.to_owned(), value.clone())));
    }
    if let Some(a) = claims.get("act") {
        out.insert("act".into(), a.clone());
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
pub async fn logout(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Query(p): Query<LogoutParams>) -> Result<Response, ApiError> {
    // Identify the client: from a valid id_token_hint (expiry ignored, as
    // the spec allows) or client_id.
    let hinted_client = match &p.id_token_hint {
        Some(hint) => {
            let jwks = oauthz_store::keys::published_jwks(&s.db, t.tenant_id).await.unwrap_or_default();
            let v = Validation { issuer: &t.issuer, typ: None, now: i64::MIN, leeway: 0 };
            match jwt::verify(hint, &jwks, &v) {
                Ok(c) => c.get("aud").and_then(Value::as_str).map(str::to_owned),
                Err(_) => return Ok((StatusCode::BAD_REQUEST, Html("invalid id_token_hint")).into_response()),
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
                _ => return Ok((StatusCode::BAD_REQUEST, Html("post_logout_redirect_uri is not registered")).into_response()),
            }
        }
        (Some(_), None) => return Ok((StatusCode::BAD_REQUEST, Html("post_logout_redirect_uri requires client_id or id_token_hint")).into_response()),
        _ => None,
    };

    // Registered post-logout URIs were validated as URLs.
    let mut next = redirect.and_then(|uri| url::Url::parse(&uri).ok()).map(|mut u| {
        if let Some(st) = &p.state {
            u.query_pairs_mut().append_pair("state", st);
        }
        u
    });
    let mut frames = Vec::new();
    if let Some(session) = current_session(&s, &t, &headers).await {
        frames = frontchannel_frames(&s, &t, &session).await;
        // SAML Single Logout: on to the IdP, which comes back to `next`.
        if let Some(u) = crate::login::saml_sp::logout_start(&s, &t, session.id, next.as_ref().map(url::Url::as_str)).await {
            next = url::Url::parse(&u).ok();
        }
        super::end_session(&s, &t, &session, &meta).await?;
    }
    let clear = set_cookie(&s, SESSION_COOKIE, "", "/", 0);
    if frames.is_empty() {
        return Ok(match next {
            Some(u) => ([(header::SET_COOKIE, clear)], Redirect::to(u.as_str())).into_response(),
            None => ([(header::SET_COOKIE, clear)], Html(signed_out(&t.issuer))).into_response(),
        });
    }
    Ok(frontchannel_page(&t.issuer, &frames, next.as_ref(), clear))
}

/// The front-channel logout URIs of the apps a session signed in to, with
/// `iss` and `sid`.
pub(crate) async fn frontchannel_frames(s: &AppState, t: &Tenancy, session: &oauthz_store::oauth::Session) -> Vec<url::Url> {
    // Best effort: sign-out goes on without the frames if they can't be read.
    let targets: Result<_, oauthz_store::StoreError> = async { oauthz_store::oauth::frontchannel_targets(&mut *s.db.acquire().await?, session.id).await }.await;
    let mut frames: Vec<url::Url> = targets.unwrap_or_default().iter().filter_map(|uri| url::Url::parse(uri).ok()).collect();
    for u in &mut frames {
        u.query_pairs_mut().append_pair("iss", &t.issuer).append_pair("sid", &session.id.to_string());
    }
    frames
}

pub(crate) fn signed_out(issuer: &str) -> String {
    format!("<!doctype html><meta charset=utf-8><title>Signed out</title><p>You have been signed out of {}.</p>", html_escape(issuer))
}

/// OIDC Front-Channel Logout 1.0: load each client's logout URI in a hidden
/// iframe, then continue (meta refresh: the CSP allows no inline script).
pub(crate) fn frontchannel_page(issuer: &str, frames: &[url::Url], next: Option<&url::Url>, clear: String) -> Response {
    let iframes: String = frames.iter().map(|u| format!("<iframe src=\"{}\" hidden title=\"sign-out\"></iframe>", html_escape(u.as_str()))).collect();
    let refresh = next.map(|u| format!("<meta http-equiv=\"refresh\" content=\"2;url={}\">", html_escape(u.as_str()))).unwrap_or_default();
    let body = match next {
        Some(u) => format!("<p>Signing you out… <a href=\"{}\">Continue</a></p>", html_escape(u.as_str())),
        None => format!("<p>You have been signed out of {}.</p>", html_escape(issuer)),
    };
    let html = format!("<!doctype html><meta charset=utf-8>{refresh}<title>Signed out</title>{body}{iframes}");
    let origins: Vec<String> = frames.iter().map(|u| u.origin().ascii_serialization()).collect();
    let csp =
        format!("default-src 'none'; frame-src {}; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'", origins.join(" "));
    let mut r = ([(header::SET_COOKIE, clear)], Html(html)).into_response();
    r.headers_mut().extend(header::HeaderValue::from_str(&csp).ok().map(|v| (header::CONTENT_SECURITY_POLICY, v)));
    r
}

/// The tenant's public keys. Ensures a default key exists first so the
/// set is never empty.
pub async fn jwks(State(s): State<AppState>, t: Tenancy) -> Result<Response, ApiError> {
    signing_key(&s, t.tenant_id, DEFAULT_ALG).await?;
    let keys = oauthz_store::keys::published_jwks(&s.db, t.tenant_id).await?;
    Ok(([(header::CACHE_CONTROL, "public, max-age=300")], Json(json!({"keys": keys}))).into_response())
}
