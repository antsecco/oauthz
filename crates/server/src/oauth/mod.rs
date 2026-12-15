//! OAuth 2.1 / OpenID Connect provider endpoints.
//!
//! * `/oauth/authorize`: authorization code + PKCE (S256 only), plain,
//!   pushed (`/oauth/par`, RFC 9126) or in a signed request object (RFC 9101)
//! * the interactive login flow it starts lives in [`crate::login`]
//! * `/oauth/token`: `authorization_code`, `refresh_token` (rotating, with
//!   reuse detection), `client_credentials`
//! * `/oauth/userinfo`, `/oauth/introspect`, `/oauth/revoke`,
//!   `/oauth/logout`, `/oauth/jwks`
//!
//! Security decisions with a proof live in `oauthz_logic` (redirect
//! matching, PKCE syntax, code/refresh redemption, token time windows).

pub mod authorize;
mod ciba;
mod device;
mod exchange;
mod issue;
mod jar;
mod par;
pub(crate) mod rar;
mod register;
mod token;
pub(crate) use token::workspace_allowed;
pub(crate) mod userinfo;

use axum::Router;
use axum::http::HeaderMap;
use axum::http::header::COOKIE;
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::state::AppState;

pub use token::access_token_live as access_token_is_live;

pub const CODE_TTL_SECS: i64 = 60;
/// Upper bound of the per-tenant access token lifetime.
pub const MAX_ACCESS_TTL_SECS: i64 = 24 * 3600;
pub const SESSION_TTL_SECS: i64 = 14 * 24 * 3600;
pub const FLOW_TTL_SECS: i64 = 30 * 60;
pub const MAX_FLOW_ATTEMPTS: i32 = 5;

pub const SESSION_COOKIE: &str = "oauthz_session";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/oauth/authorize", get(authorize::authorize))
        .route("/oauth/token", post(token::token))
        .route("/oauth/par", post(par::push))
        .route("/oauth/device_authorization", post(device::device_authorization))
        .route("/oauth/device/lookup", post(device::lookup))
        .route("/oauth/device/decide", post(device::decide))
        .route("/oauth/bc-authorize", post(ciba::bc_authorize))
        .route("/oauth/ciba/lookup", post(ciba::lookup))
        .route("/oauth/ciba/decide", post(ciba::decide))
        .route("/oauth/introspect", post(token::introspect))
        .route("/oauth/revoke", post(token::revoke))
        .route("/oauth/userinfo", get(userinfo::userinfo).post(userinfo::userinfo))
        .route("/oauth/logout", get(userinfo::logout))
        .route("/oauth/jwks", get(userinfo::jwks))
        .route("/oauth/register", post(register::register))
        .route("/oauth/register/{client_id}", get(register::read).put(register::update).delete(register::delete))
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
    pub project_id: Option<oauthz_zid::ProjectId>,
    pub max_age: Option<i64>,
    pub login_hint: Option<String>,
    /// `prompt=consent`: ask even if the scopes were granted before.
    #[serde(default)]
    pub force_consent: bool,
    /// RFC 9449 §10: bind the code to this DPoP key thumbprint.
    #[serde(default)]
    pub dpop_jkt: Option<String>,
    /// RFC 9396: the authorization details requested (checked); the user
    /// is asked to consent to them on every request.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorization_details: Vec<serde_json::Value>,
    /// The user consented in this flow (never stored with the flow).
    #[serde(skip)]
    pub consented: bool,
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

/// The name a cookie is stored under. On https, `__Host-` (Path=/) or
/// `__Secure-` (other paths) prefixes make browsers refuse the cookie unless
/// it is Secure and, for `__Host-`, host-only: a sibling subdomain cannot
/// plant a session or flow cookie (session fixation).
pub fn cookie_name(state: &AppState, name: &str, path: &str) -> String {
    match (state.config.public_url.scheme() == "https", path == "/") {
        (true, true) => format!("__Host-{name}"),
        (true, false) => format!("__Secure-{name}"),
        (false, _) => name.to_owned(),
    }
}

/// Reads the cookie `name` (set with `path`), under its prefixed name.
pub fn cookie<'a>(state: &AppState, headers: &'a HeaderMap, name: &str, path: &str) -> Option<&'a str> {
    let name = cookie_name(state, name, path);
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

/// A `Set-Cookie` value: host-only, HttpOnly, SameSite=Lax, Secure (and
/// prefixed) on https.
pub fn set_cookie(state: &AppState, name: &str, value: &str, path: &str, max_age: i64) -> String {
    let secure = if state.config.public_url.scheme() == "https" { "; Secure" } else { "" };
    let name = cookie_name(state, name, path);
    format!("{name}={value}; Path={path}; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}")
}

pub fn now() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

/// Ends a browser session: revokes it and its refresh tokens (audited) and
/// notifies clients registered for OIDC Back-Channel Logout.
pub async fn end_session(
    s: &AppState,
    t: &crate::tenancy::Tenancy,
    session: &oauthz_store::oauth::Session,
    meta: &oauthz_store::RequestMeta,
) -> Result<(), crate::error::ApiError> {
    use oauthz_store::{Actor, ActorKind, AuditCtx, AuditedTx, Event, EventType};
    let ctx = AuditCtx {
        tenant_id: t.tenant_id,
        actor: Actor { kind: ActorKind::User, id: Some(session.user_id.into()), cred_id: Some(session.id.into()), impersonator: None },
        meta: meta.clone(),
    };
    let mut tx = AuditedTx::begin(&s.db, ctx).await?;
    let imp = match session.impersonation_id {
        Some(i) => oauthz_store::impersonation::get(&s.db, i).await.ok().filter(|i| i.is_active()),
        None => None,
    };
    if let Some(i) = &imp {
        tx.ctx_mut().actor.impersonator = i.actor_id.parse().ok();
    }
    let targets = oauthz_store::oauth::backchannel_targets(tx.conn(), session.id).await?;
    oauthz_store::oauth::revoke_session(tx.conn(), t.tenant_id, session.id).await?;
    tx.record(Event::new(EventType::LoggedOut).resource(session.user_id).data(serde_json::json!({"session_id": session.id})));
    if let Some(i) = &imp {
        oauthz_store::impersonation::record(&mut tx, i, EventType::ImpersonationEnded, serde_json::json!({"end_reason": "signed_out"}));
    }
    tx.commit().await?;
    backchannel_logout(s, t, session.user_id, session.id, targets).await;
    Ok(())
}

/// Sends OIDC Back-Channel Logout tokens (fire and forget, bounded time).
pub async fn backchannel_logout(
    s: &AppState,
    t: &crate::tenancy::Tenancy,
    user_id: oauthz_zid::UserId,
    sid: oauthz_zid::SessionId,
    targets: Vec<(String, String)>,
) {
    if targets.is_empty() {
        return;
    }
    let Ok(key) = crate::signing::signing_key(s, t.tenant_id, crate::signing::DEFAULT_ALG).await else { return };
    for (client_id, uri) in targets {
        let iat = now().unix_timestamp();
        let claims = serde_json::json!({
            "iss": t.issuer, "aud": client_id, "iat": iat, "exp": iat + 120, "jti": random_token(),
            "sub": user_id, "sid": sid,
            "events": {"http://schemas.openid.net/event/backchannel-logout": {}}
        });
        let Ok(token) = oauthz_oidc::jwt::encode(&key, "logout+jwt", &claims) else { continue };
        let s2 = s.clone();
        tokio::spawn(async move {
            if crate::outbound::check_url(&s2.config, &uri).await.is_err() {
                tracing::warn!(uri = %redacted_uri(&uri), "back-channel logout URI refused by outbound policy");
                return;
            }
            let r = s2.http.post(&uri).timeout(std::time::Duration::from_secs(5)).form(&[("logout_token", token)]).send().await;
            if let Err(e) = r.and_then(|r| r.error_for_status()) {
                tracing::warn!(uri = %redacted_uri(&uri), error = %e.without_url(), "back-channel logout delivery failed");
            }
        });
    }
}

/// A client endpoint as it may be logged: its origin alone (scheme, host
/// and port), since a client may have put a credential in its userinfo,
/// path or query, or a placeholder when it does not parse.
pub(crate) fn redacted_uri(uri: &str) -> String {
    match url::Url::parse(uri) {
        Ok(u) => u.origin().ascii_serialization(),
        Err(_) => "<invalid URL>".into(),
    }
}

/// Back-channel logout targets of every live session of a user, collected
/// before the sessions are revoked in an admin transaction; send them with
/// [`notify_logouts`] once it commits.
pub async fn logout_targets(
    s: &AppState,
    tenant_id: oauthz_zid::TenantId,
    user_id: oauthz_zid::UserId,
) -> Result<Vec<(oauthz_zid::SessionId, Vec<(String, String)>)>, crate::error::ApiError> {
    let mut conn = s.db.acquire().await?;
    let mut out = Vec::new();
    for sid in oauthz_store::oauth::user_session_ids(&mut conn, tenant_id, user_id).await? {
        out.push((sid, oauthz_store::oauth::backchannel_targets(&mut conn, sid).await?));
    }
    Ok(out)
}

pub async fn notify_logouts(
    s: &AppState,
    t: &crate::tenancy::Tenancy,
    user_id: oauthz_zid::UserId,
    targets: Vec<(oauthz_zid::SessionId, Vec<(String, String)>)>,
) {
    for (sid, tg) in targets {
        backchannel_logout(s, t, user_id, sid, tg).await;
    }
}

#[cfg(test)]
mod tests {
    use super::redacted_uri;

    #[test]
    fn logged_endpoints_lose_their_credentials() {
        assert_eq!(redacted_uri("https://client:s3cret@rp.example/ping?x=1"), "https://rp.example");
        assert_eq!(redacted_uri("https://rp.example:8443/logout?access_token=s3cret"), "https://rp.example:8443");
        assert_eq!(redacted_uri("https://rp.example/hooks/s3cret"), "https://rp.example");
        assert_eq!(redacted_uri("not a url"), "<invalid URL>");
    }
}
