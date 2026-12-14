//! Pushed authorization requests (RFC 9126).
//!
//! The client sends its authorization parameters directly to
//! `/oauth/par` (authenticated like the token endpoint) and gets a
//! single-use `request_uri` valid for a minute, which it then passes to
//! `/oauth/authorize` with its `client_id`. The parameters never travel
//! through the browser, so they cannot be tampered with or leaked there.
//!
//! The pushed parameters may come in a signed request object (`request`,
//! RFC 9101, verified here): then only its parameters are stored, marked as
//! signed so `/oauth/authorize` can tell.

use std::collections::HashMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use oauthz_oidc::{OAuthError, OAuthErrorCode, redirect};
use serde_json::{Value, json};

use super::authorize::AuthorizeParams;
use super::token::{OAuthReply, TokenForm, authenticate_client};
use super::{hash, now, random_token};
use crate::client_cert::{ClientCert, Presented};
use crate::state::AppState;
use crate::tenancy::Tenancy;

pub const REQUEST_URI_PREFIX: &str = "urn:ietf:params:oauth:request_uri:";
pub const PAR_TTL_SECS: i64 = 60;
/// Client authentication parameters: never stored with the request.
const AUTH_PARAMS: &[&str] = &["client_secret", "client_assertion", "client_assertion_type"];

/// `POST /oauth/par`
pub async fn push(State(s): State<AppState>, t: Tenancy, Presented(cert): Presented, headers: HeaderMap, body: Bytes) -> Response {
    match push_inner(&s, &t, &headers, &body, cert.as_ref()).await {
        Ok(v) => (StatusCode::CREATED, [(header::CACHE_CONTROL, "no-store")], Json(v)).into_response(),
        Err(e) => OAuthReply(e).into_response(),
    }
}

async fn push_inner(s: &AppState, t: &Tenancy, headers: &HeaderMap, body: &[u8], cert: Option<&ClientCert>) -> Result<Value, OAuthError> {
    let mut params: HashMap<String, String> = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(body).into_owned() {
        if params.insert(k.clone(), v).is_some() {
            return Err(OAuthError::invalid_request(format!("parameter {k} is repeated")));
        }
    }
    // Client authentication reads only these.
    let form = TokenForm {
        client_id: params.get("client_id").cloned(),
        client_secret: params.get("client_secret").cloned(),
        client_assertion_type: params.get("client_assertion_type").cloned(),
        client_assertion: params.get("client_assertion").cloned(),
        ..TokenForm::default()
    };
    let app = authenticate_client(s, t, headers, &form, cert).await?;
    if params.contains_key("request_uri") {
        return Err(OAuthError::invalid_request("request_uri cannot be pushed"));
    }
    // RFC 9126 §3: with a request object, only its parameters count.
    let signed = match params.remove("request") {
        Some(jwt) => {
            params = super::jar::parameters(t, &app, &jwt)?;
            true
        }
        None if app.app.require_signed_request_object => {
            return Err(OAuthError::invalid_request("this client must push a signed request object (RFC 9101)"));
        }
        None => false,
    };
    for k in AUTH_PARAMS {
        params.remove(*k);
    }
    // RFC 9449 §10.1: a proof on the pushed request binds the code to its key.
    let proof = crate::dpop::proof(s, t, headers, &axum::http::Method::POST, &crate::dpop::request_url(s, t, "/oauth/par"), None)
        .await
        .map_err(crate::dpop::oauth_error)?;
    if let Some(jkt) = proof {
        match params.get("dpop_jkt") {
            Some(j) if *j != jkt => return Err(OAuthError::new(OAuthErrorCode::InvalidDpopProof, "dpop_jkt does not match the DPoP proof")),
            _ => {
                params.insert("dpop_jkt".into(), jkt);
            }
        }
    }
    params.insert("client_id".into(), app.app.id.to_string());
    if params.get("response_type").map(String::as_str) != Some("code") {
        return Err(OAuthError::new(OAuthErrorCode::UnsupportedResponseType, "only response_type=code is supported"));
    }
    if !params.get("redirect_uri").is_some_and(|r| redirect::matches_any(app.app.redirect_uris.iter().map(String::as_str), r)) {
        return Err(OAuthError::invalid_request("redirect_uri is missing or not registered for this client"));
    }
    // RFC 9396 §6: refused here, to the client, rather than on the error page.
    if let Some(raw) = params.get("authorization_details") {
        let settings = oauthz_store::tenants::settings(&s.db, t.tenant_id).await.map_err(super::token::db_error)?;
        super::rar::parse(raw, &settings, &app.app.authorization_details_types)?;
    }
    // Everything else is checked by /oauth/authorize, as for any request.
    // A plain request is stored flat, all strings; a signed one wrapped,
    // which no plain request can imitate.
    let stored = if signed { json!({"params": params, "signed": true}) } else { json!(params) };
    let request_uri = format!("{REQUEST_URI_PREFIX}{}", random_token());
    let expires_at = now() + time::Duration::seconds(PAR_TTL_SECS);
    oauthz_store::device::push_request(&s.db, t.tenant_id, &hash(&request_uri), &app.app.id.to_string(), &stored, expires_at).await.map_err(|e| {
        tracing::error!(error = %e, "storing a pushed authorization request failed");
        OAuthError::server_error("internal error")
    })?;
    Ok(json!({"request_uri": request_uri, "expires_in": PAR_TTL_SECS}))
}

/// Resolves `request_uri` at the authorization endpoint (single use): the
/// pushed parameters, and whether they came in a signed request object.
pub async fn take(s: &AppState, t: &Tenancy, client_id: &str, request_uri: &str) -> Option<(AuthorizeParams, bool)> {
    if !request_uri.starts_with(REQUEST_URI_PREFIX) {
        return None;
    }
    let mut v = oauthz_store::device::take_request(&s.db, t.tenant_id, &hash(request_uri), client_id).await.ok().flatten()?;
    let signed = v.get("signed") == Some(&Value::Bool(true));
    if signed {
        v = v["params"].take();
    }
    Some((serde_json::from_value(v).ok()?, signed))
}
