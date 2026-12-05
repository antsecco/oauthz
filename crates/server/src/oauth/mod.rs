//! OAuth 2.1 / OpenID Connect provider endpoints.
//!
//! * `/oauth/authorize`: authorization code + PKCE (S256 only)
//! * `/login…`: the interactive login flow it starts (password step)
//! * `/oauth/token`: `authorization_code`, `refresh_token` (rotating, with
//!   reuse detection), `client_credentials`
//! * `/oauth/userinfo`, `/oauth/introspect`, `/oauth/revoke`,
//!   `/oauth/logout`, `/oauth/jwks`
//!
//! Security decisions with a proof live in `oauthz_logic` (redirect
//! matching, PKCE syntax, code/refresh redemption, token time windows).

mod authorize;
mod issue;
mod login;
mod token;
mod userinfo;

use axum::Router;
use axum::http::HeaderMap;
use axum::http::header::COOKIE;
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::state::AppState;

pub const CODE_TTL_SECS: i64 = 60;
pub const ACCESS_TTL_SECS: i64 = 900;
pub const ID_TOKEN_TTL_SECS: i64 = 3600;
pub const REFRESH_TTL_SECS: i64 = 30 * 24 * 3600;
pub const SESSION_TTL_SECS: i64 = 14 * 24 * 3600;
pub const FLOW_TTL_SECS: i64 = 30 * 60;
pub const MAX_FLOW_ATTEMPTS: i32 = 5;

pub const SESSION_COOKIE: &str = "oauthz_session";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/oauth/authorize", get(authorize::authorize))
        .route("/oauth/token", post(token::token))
        .route("/oauth/introspect", post(token::introspect))
        .route("/oauth/revoke", post(token::revoke))
        .route("/oauth/userinfo", get(userinfo::userinfo).post(userinfo::userinfo))
        .route("/oauth/logout", get(userinfo::logout))
        .route("/oauth/jwks", get(userinfo::jwks))
        .route("/login", get(login::page))
        .route("/login/flows/{id}", get(login::get_flow))
        .route("/login/flows/{id}/password", post(login::password))
}

/// The authorization request, validated and frozen into a login flow.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthRequest {
    pub client_id: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: String,
    pub org_id: Option<String>,
    pub max_age: Option<i64>,
    pub login_hint: Option<String>,
}

/// 256 random bits, base64url.
pub fn random_token() -> String {
    let mut b = [0u8; 32];
    rand::rng().fill_bytes(&mut b);
    B64.encode(b)
}

pub fn hash(s: &str) -> [u8; 32] {
    oauthz_domain::token::hash_secret(s)
}

pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

/// A `Set-Cookie` value: host-only, HttpOnly, SameSite=Lax, Secure on https.
pub fn set_cookie(state: &AppState, name: &str, value: &str, path: &str, max_age: i64) -> String {
    let secure = if state.config.public_url.scheme() == "https" { "; Secure" } else { "" };
    format!("{name}={value}; Path={path}; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}")
}

pub fn now() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}
