//! Token exchange (RFC 8693), limited to what can be done safely:
//!
//! * a confidential client exchanges a live user access token that was
//!   issued to it (`client_id`) or addressed to it (`aud`),
//! * for an access token with the same or fewer scopes, optionally for
//!   another app of the tenant (`audience`),
//!   or for a registered RFC 8707 resource indicator (`resource`),
//! * which keeps the subject, session (`sid`), org and actor (`act`) of the
//!   original and never outlives it (nor the actor token).
//!
//! Delegation (RFC 8693 §1.1): with an `actor_token` (a live access token
//! issued to or for this client, such as its own client-credentials token),
//! the new token names the actor in a nested `act` claim
//! (`{"sub", "client_id", "act": <the subject token's act>}`).
//!
//! Not supported: impersonation by exchange, other token types, and
//! DPoP-bound subject or actor tokens (exchanging would strip the binding).

use oauthz_domain::UserState;
use oauthz_oidc::{OAuthError, OAuthErrorCode, scope};
use oauthz_store::apps::{self, AppRecord};
use oauthz_store::{AuditCtx, AuditedTx};
use oauthz_zid::{AppId, UserId};
use serde_json::{Value, json};

use super::issue::{Grant, prepare};
use super::token::{access_token_live, client_lookup, db_error};
use crate::state::AppState;
use crate::tenancy::Tenancy;

pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

pub struct Request<'a> {
    pub subject_token: Option<&'a str>,
    pub subject_token_type: Option<&'a str>,
    pub actor_token: Option<&'a str>,
    pub actor_token_type: Option<&'a str>,
    pub requested_token_type: Option<&'a str>,
    pub audience: Option<&'a str>,
    pub resource: Option<&'a str>,
    pub scope: Option<&'a str>,
}

pub async fn exchange(
    s: &AppState,
    t: &Tenancy,
    ctx: AuditCtx,
    app: &AppRecord,
    r: &Request<'_>,
    bind: super::issue::Binding<'_>,
) -> Result<Value, OAuthError> {
    // Public clients never get here: `apps::may_use_grant` keeps token
    // exchange to confidential clients.
    if r.actor_token.is_some() != r.actor_token_type.is_some() {
        return Err(OAuthError::invalid_request("actor_token and actor_token_type go together"));
    }
    if r.actor_token_type.is_some_and(|t| t != ACCESS_TOKEN_TYPE) {
        return Err(OAuthError::invalid_request("actor_token_type must be an access token"));
    }
    if r.audience.is_some() && r.resource.is_some() {
        return Err(OAuthError::new(OAuthErrorCode::InvalidTarget, "use either audience or resource, not both"));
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
    if crate::dpop::bound_x5t(&claims).is_some() {
        return Err(OAuthError::invalid_grant("certificate-bound tokens cannot be exchanged"));
    }
    let me = app.app.id.to_string();
    let for_me = |c: &Value| {
        let str_claim = |k: &str| c.get(k).and_then(Value::as_str);
        str_claim("client_id") == Some(me.as_str()) || str_claim("aud") == Some(me.as_str())
    };
    if !for_me(&claims) {
        return Err(OAuthError::invalid_grant("the subject token was not issued to or for this client"));
    }
    let str_claim = |k: &str| claims.get(k).and_then(Value::as_str);
    // Delegation: the actor must hold a live token issued to or for this client.
    let actor = match r.actor_token {
        None => None,
        Some(at) => {
            let bad = || OAuthError::invalid_grant("actor_token is invalid, expired or revoked");
            let ac = crate::signing::verify_access_token(s, t.tenant_id, &t.issuer, at).await.map_err(|_| bad())?;
            if !access_token_live(s, t, &ac).await {
                return Err(bad());
            }
            if crate::dpop::bound_jkt(&ac).is_some() {
                return Err(OAuthError::invalid_grant("DPoP-bound tokens cannot be exchanged"));
            }
            if crate::dpop::bound_x5t(&ac).is_some() {
                return Err(OAuthError::invalid_grant("certificate-bound tokens cannot be exchanged"));
            }
            if !for_me(&ac) {
                return Err(OAuthError::invalid_grant("the actor token was not issued to or for this client"));
            }
            super::authorize::check_org_owner(s, t, &app.app, ac.get("org_id").and_then(Value::as_str).and_then(|org| org.parse().ok())).await?;
            if ac.get("act").is_some() {
                return Err(OAuthError::invalid_grant("the actor token must not itself be delegated or impersonated"));
            }
            let sub = ac.get("sub").and_then(Value::as_str).ok_or_else(bad)?;
            if sub == str_claim("sub").unwrap_or_default() {
                return Err(OAuthError::invalid_grant("the actor and the subject are the same"));
            }
            Some(ac)
        }
    };
    let uid: UserId = str_claim("sub").and_then(|s| s.parse().ok()).ok_or_else(|| OAuthError::invalid_grant("only user tokens can be exchanged"))?;
    // Gone and inactive users are refused; a storage failure is a server error.
    let user = match oauthz_store::users::get(&s.db, t.tenant_id, uid).await {
        Ok(u) => Some(u),
        Err(oauthz_store::StoreError::NotFound) => None,
        Err(e) => return Err(db_error(e)),
    }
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
        None => super::token::resource_audience(s, t, r.resource).await?,
        Some(a) => {
            let unknown = || OAuthError::new(OAuthErrorCode::InvalidTarget, "audience must be an app of this tenant");
            let id: AppId = a.parse().map_err(|_| unknown())?;
            apps::get(&s.db, t.tenant_id, id).await.map_err(|e| client_lookup(e, unknown()))?;
            Some(a.to_owned())
        }
    };
    let exp_of = |c: &Value| c.get("exp").and_then(Value::as_i64).and_then(|e| time::OffsetDateTime::from_unix_timestamp(e).ok());
    let not_after = match (exp_of(&claims), actor.as_ref().and_then(exp_of)) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let act = match &actor {
        None => claims.get("act").cloned(),
        Some(ac) => {
            let mut a = serde_json::Map::new();
            a.insert("sub".into(), ac.get("sub").cloned().unwrap_or(Value::Null));
            // Every access token names its client.
            a.extend(ac.get("client_id").map(|c| ("client_id".to_owned(), c.clone())));
            if let Some(prior) = claims.get("act") {
                a.insert("act".into(), prior.clone());
            }
            Some(Value::Object(a))
        }
    };
    let prepared = prepare(
        s,
        t,
        Grant {
            app: &app.app,
            grant_type: apps::TOKEN_EXCHANGE,
            user: Some(&user),
            scopes,
            session_id: str_claim("sid").map(str::to_owned),
            org_id: str_claim("org_id").map(str::to_owned),
            project_id: str_claim("project_id").map(str::to_owned),
            auth_time: claims.get("auth_time").and_then(Value::as_i64).and_then(|a| time::OffsetDateTime::from_unix_timestamp(a).ok()),
            amr: Vec::new(),
            nonce: None,
            refresh_family: None,
            dpop_jkt: bind.jkt.map(str::to_owned),
            x5t_s256: bind.x5t.map(str::to_owned),
            audience,
            act,
            not_after,
            // The exchanged token is for another audience; the subject
            // token's details were consented for its own client.
            authorization_details: Vec::new(),
            granted_details: Vec::new(),
        },
    )
    .await?;
    let mut tx = AuditedTx::begin(&s.db, ctx).await.map_err(db_error)?;
    let issued = prepared.store(&mut tx, t.tenant_id).await?;
    tx.commit().await.map_err(db_error)?;
    let mut body = issued.body;
    body["issued_token_type"] = json!(ACCESS_TOKEN_TYPE);
    Ok(body)
}
