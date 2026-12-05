//! Token exchange (RFC 8693), limited to what can be done safely:
//!
//! * a confidential client exchanges a live user access token that was
//!   issued to it (`client_id`) or addressed to it (`aud`),
//! * for an access token with the same or fewer scopes, optionally for
//!   another app of the tenant (`audience`),
//! * which keeps the subject, session (`sid`), org and actor (`act`) of the
//!   original and never outlives it.
//!
//! Not supported: `actor_token` (delegation to a third party),
//! impersonation by exchange, `resource` URLs, other token types, and
//! DPoP-bound subject tokens (exchanging would strip the binding).

use oauthz_domain::UserState;
use oauthz_oidc::{OAuthError, OAuthErrorCode, scope};
use oauthz_store::apps::{self, AppRecord, is_confidential};
use oauthz_store::{AuditCtx, AuditedTx};
use oauthz_zid::{AppId, UserId};
use serde_json::{Value, json};

use super::issue::{Grant, issue};
use super::token::access_token_live;
use crate::state::AppState;
use crate::tenancy::Tenancy;

pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

pub struct Request<'a> {
    pub subject_token: Option<&'a str>,
    pub subject_token_type: Option<&'a str>,
    pub actor_token: Option<&'a str>,
    pub requested_token_type: Option<&'a str>,
    pub audience: Option<&'a str>,
    pub resource: Option<&'a str>,
    pub scope: Option<&'a str>,
}

fn server_error(e: impl std::fmt::Display) -> OAuthError {
    tracing::error!(error = %e, "token exchange failed");
    OAuthError::server_error("internal error")
}

pub async fn exchange(s: &AppState, t: &Tenancy, ctx: AuditCtx, app: &AppRecord, r: &Request<'_>, dpop: Option<&str>) -> Result<Value, OAuthError> {
    if !is_confidential(app.app.app_type) {
        return Err(OAuthError::new(OAuthErrorCode::UnauthorizedClient, "token exchange requires a confidential client"));
    }
    if r.actor_token.is_some() {
        return Err(OAuthError::invalid_request("actor_token is not supported"));
    }
    if r.resource.is_some() {
        return Err(OAuthError::new(OAuthErrorCode::InvalidTarget, "resource is not supported; use audience"));
    }
    if r.requested_token_type.is_some_and(|t| t != ACCESS_TOKEN_TYPE) {
        return Err(OAuthError::invalid_request("only access tokens can be requested"));
    }
    if r.subject_token_type != Some(ACCESS_TOKEN_TYPE) {
        return Err(OAuthError::invalid_request("subject_token_type must be an access token"));
    }
    let token = r.subject_token.ok_or_else(|| OAuthError::invalid_request("subject_token is required"))?;
    let invalid = || OAuthError::invalid_grant("subject_token is invalid, expired or revoked");
    let claims = crate::signing::verify_access_token(s, t.tenant_id, &t.issuer, token).await.map_err(|_| invalid())?;
    if !access_token_live(s, t, &claims).await {
        return Err(invalid());
    }
    if crate::dpop::bound_jkt(&claims).is_some() {
        return Err(OAuthError::invalid_grant("DPoP-bound tokens cannot be exchanged"));
    }
    let me = app.app.id.to_string();
    let str_claim = |k: &str| claims.get(k).and_then(Value::as_str);
    if str_claim("client_id") != Some(me.as_str()) && str_claim("aud") != Some(me.as_str()) {
        return Err(OAuthError::invalid_grant("the subject token was not issued to or for this client"));
    }
    let uid: UserId = str_claim("sub").and_then(|s| s.parse().ok()).ok_or_else(|| OAuthError::invalid_grant("only user tokens can be exchanged"))?;
    let user = oauthz_store::users::get(&s.db, t.tenant_id, uid)
        .await
        .ok()
        .filter(|u| u.state == UserState::Active)
        .ok_or_else(|| OAuthError::invalid_grant("user is no longer active"))?;
    let held = scope::parse(str_claim("scope").unwrap_or_default()).unwrap_or_default();
    let requested = match r.scope {
        Some(sc) => scope::parse(sc).map_err(OAuthError::invalid_scope)?,
        None => held.clone(),
    };
    if !scope::is_subset(&requested, &held) {
        return Err(OAuthError::invalid_scope("scope exceeds the subject token's"));
    }
    // Only an access token comes out: no ID token, no refresh token.
    let scopes: Vec<String> = requested.into_iter().filter(|x| x != "openid" && x != "offline_access").collect();
    let audience = match r.audience {
        None => None,
        Some(a) => {
            let id: AppId = a.parse().map_err(|_| OAuthError::new(OAuthErrorCode::InvalidTarget, "audience must be an app of this tenant"))?;
            apps::get(&s.db, t.tenant_id, id).await.map_err(|_| OAuthError::new(OAuthErrorCode::InvalidTarget, "audience must be an app of this tenant"))?;
            Some(a.to_owned())
        }
    };
    let not_after = claims.get("exp").and_then(Value::as_i64).and_then(|e| time::OffsetDateTime::from_unix_timestamp(e).ok());
    let mut tx = AuditedTx::begin(&s.db, ctx).await.map_err(server_error)?;
    let issued = issue(
        s,
        t,
        &mut tx,
        Grant {
            app: &app.app,
            grant_type: apps::TOKEN_EXCHANGE,
            user: Some(&user),
            scopes,
            session_id: str_claim("sid").map(str::to_owned),
            org_id: str_claim("org_id").map(str::to_owned),
            auth_time: claims.get("auth_time").and_then(Value::as_i64).and_then(|a| time::OffsetDateTime::from_unix_timestamp(a).ok()),
            amr: Vec::new(),
            nonce: None,
            refresh_family: None,
            dpop_jkt: dpop.map(str::to_owned),
            audience,
            act: claims.get("act").cloned(),
            not_after,
        },
    )
    .await?;
    tx.commit().await.map_err(server_error)?;
    let mut body = issued.body;
    body["issued_token_type"] = json!(ACCESS_TOKEN_TYPE);
    Ok(body)
}
