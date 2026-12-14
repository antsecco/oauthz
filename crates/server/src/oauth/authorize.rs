//! The authorization endpoint (RFC 6749 §4.1, OIDC Core §3.1.2).

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use oauthz_authz::ObjectRef;
use oauthz_domain::{AuthEvent, MembershipPolicy, SessionContext, Unmet, UserState};
use oauthz_oidc::{OAuthError, OAuthErrorCode, pkce, redirect, scope};
use oauthz_store::RequestMeta;
use oauthz_store::apps::{self, AppRecord};
use oauthz_store::oauth::{self as store, Code, Session};
use oauthz_zid::{AppId, OrgId};
use serde::Deserialize;

use super::{AuthRequest, CODE_TTL_SECS, SESSION_COOKIE, cookie, hash, now, random_token};
use crate::auth::Meta;
use crate::error::ApiError;
use crate::state::AppState;
use crate::tenancy::Tenancy;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuthorizeParams {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    nonce: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    prompt: Option<String>,
    max_age: Option<String>,
    login_hint: Option<String>,
    /// oauthz extension: sign in to this org (when the host is not an org host).
    org_id: Option<String>,
    request: Option<String>,
    request_uri: Option<String>,
    /// RFC 9449 §10: the DPoP key the token request must prove.
    dpop_jkt: Option<String>,
    /// RFC 9396: a JSON array of authorization details.
    authorization_details: Option<String>,
}

/// Shown when the client or redirect URI cannot be trusted: never redirect.
pub fn error_page(status: StatusCode, err: &OAuthError) -> Response {
    let desc = html_escape(&err.error_description);
    let code = html_escape(&serde_json::to_value(err.error).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default());
    (
        status,
        Html(format!(
            "<!doctype html><meta charset=utf-8><title>Sign-in error</title>\
             <main style=\"font-family:system-ui;max-width:32rem;margin:4rem auto\">\
             <h1>Sign-in error</h1><p><code>{code}</code></p><p>{desc}</p></main>"
        )),
    )
        .into_response()
}

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

/// Builds the redirect back to the client with `params` plus `state` and
/// `iss` (RFC 9207 mix-up protection).
pub fn client_redirect(redirect_uri: &str, params: &[(&str, &str)], state: Option<&str>, issuer: &str) -> String {
    // Registered redirect URIs were validated as URLs.
    let Ok(mut u) = url::Url::parse(redirect_uri) else { return redirect_uri.to_owned() };
    {
        let mut q = u.query_pairs_mut();
        for (k, v) in params {
            q.append_pair(k, v);
        }
        if let Some(s) = state {
            q.append_pair("state", s);
        }
        q.append_pair("iss", issuer);
    }
    u.to_string()
}

pub fn error_redirect(req_redirect: &str, state: Option<&str>, issuer: &str, err: &OAuthError) -> Response {
    let code = serde_json::to_value(err.error).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default();
    Redirect::to(&client_redirect(req_redirect, &[("error", &code), ("error_description", &err.error_description)], state, issuer)).into_response()
}

pub async fn authorize(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Query(mut p): Query<AuthorizeParams>) -> Response {
    // 0. Pushed request (RFC 9126) or request object (RFC 9101): their
    //    parameters replace the query. Errors are shown to the user, since
    //    the redirect URI is not known yet.
    let (mut pushed, mut signed) = (false, false);
    let page = |d: &str| error_page(StatusCode::BAD_REQUEST, &OAuthError::invalid_request(d));
    if let Some(jwt) = p.request.take() {
        if p.request_uri.is_some() {
            return page("use request or request_uri, not both");
        }
        let Some(app) = load_client(&s, &t, p.client_id.as_deref()).await else {
            return page("client_id is missing or unknown");
        };
        match super::jar::parameters(&t, &app, &jwt) {
            // String parameters always fit AuthorizeParams.
            Ok(object) => (p, signed) = (serde_json::from_value(serde_json::json!(object)).unwrap_or_default(), true),
            Err(e) => return error_page(StatusCode::BAD_REQUEST, &e),
        }
    } else if let Some(uri) = p.request_uri.take() {
        let Some(client_id) = p.client_id.as_deref() else {
            return page("client_id is required with request_uri");
        };
        let Some((stored, was_signed)) = super::par::take(&s, &t, client_id, &uri).await else {
            return page("request_uri is invalid, expired or already used");
        };
        (p, pushed, signed) = (stored, true, was_signed);
    }
    // 1. Client and redirect URI: until both are verified, errors are shown
    //    to the user instead of redirecting (open-redirect protection).
    let Some(app) = load_client(&s, &t, p.client_id.as_deref()).await else {
        return error_page(StatusCode::BAD_REQUEST, &OAuthError::invalid_request("unknown client_id"));
    };
    let Some(redirect_uri) = p.redirect_uri.clone().filter(|r| redirect::matches_any(app.app.redirect_uris.iter().map(String::as_str), r)) else {
        return error_page(StatusCode::BAD_REQUEST, &OAuthError::invalid_request("redirect_uri is missing or not registered for this client"));
    };
    let state = p.state.as_deref();
    let fail = |e: OAuthError| error_redirect(&redirect_uri, state, &t.issuer, &e);

    // 2. Request validation.
    if app.app.require_par && !pushed {
        return fail(OAuthError::invalid_request("this client must use pushed authorization requests (/oauth/par)"));
    }
    if p.dpop_jkt.as_deref().is_some_and(|j| j.len() != 43 || !j.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')) {
        return fail(OAuthError::invalid_request("dpop_jkt must be a base64url SHA-256 JWK thumbprint"));
    }
    if app.app.require_signed_request_object && !signed {
        return fail(OAuthError::invalid_request("this client must send a signed request object (RFC 9101)"));
    }
    if p.response_type.as_deref() != Some("code") {
        return fail(OAuthError::new(OAuthErrorCode::UnsupportedResponseType, "only response_type=code is supported"));
    }
    if !app.app.grant_types.iter().any(|g| g == "authorization_code") {
        return fail(OAuthError::new(OAuthErrorCode::UnauthorizedClient, "client may not use the authorization code grant"));
    }
    let challenge = match pkce::check_challenge(p.code_challenge.as_deref(), p.code_challenge_method.as_deref()) {
        Ok(c) => c,
        Err(e) => return fail(OAuthError::invalid_request(e)),
    };
    let requested = match scope::parse(p.scope.as_deref().unwrap_or("openid")) {
        Ok(r) => r,
        Err(e) => return fail(OAuthError::invalid_scope(e)),
    };
    let scopes = scope::grant(&requested, &app.app.allowed_scopes);
    let max_age = match p.max_age.as_deref().map(str::parse::<i64>) {
        None => None,
        Some(Ok(m)) if m >= 0 => Some(m),
        Some(_) => return fail(OAuthError::invalid_request("max_age must be a non-negative integer")),
    };
    let authorization_details = match p.authorization_details.as_deref() {
        None => Vec::new(),
        Some(raw) => {
            let settings = match oauthz_store::tenants::settings(&s.db, t.tenant_id).await {
                Ok(v) => v,
                Err(e) => return ApiError::from(e).into_response(),
            };
            match super::rar::parse(raw, &settings, &app.app.authorization_details_types) {
                Ok(d) => d,
                Err(e) => return fail(e),
            }
        }
    };
    let prompts: Vec<&str> = p.prompt.as_deref().unwrap_or_default().split(' ').filter(|x| !x.is_empty()).collect();
    if prompts.contains(&"none") && prompts.len() > 1 {
        return fail(OAuthError::invalid_request("prompt=none cannot be combined with other values"));
    }

    let session = if prompts.contains(&"login") { None } else { current_session(&s, &t, &headers).await };
    // Finish validates the selected workspace before issuing a code. Keep its
    // scope even if access changed, so a stale selection cannot widen a grant.
    let workspace = session.as_ref().map_or_else(Default::default, |session| session.workspace);

    // 3. An explicit context wins over the active browser workspace.
    // Fall back to the client's owning org when it cannot use the workspace.
    let org_id = match (t.org_id, p.org_id.as_deref()) {
        (Some(o), _) => Some(o),
        (None, Some(raw)) => match raw.parse::<OrgId>() {
            Ok(o) if oauthz_store::orgs::get(&s.db, t.tenant_id, o).await.is_ok() => Some(o),
            _ => return fail(OAuthError::invalid_request("unknown org_id")),
        },
        (None, None) => match workspace.org_id {
            Some(org) if check_allowed_org(&s, &t, &app, Some(org)).await.is_ok() => Some(org),
            _ => app.app.org_id,
        },
    };
    if let Err(e) = check_allowed_org(&s, &t, &app, org_id).await {
        return fail(e);
    }

    let req = AuthRequest {
        client_id: app.app.id.to_string(),
        redirect_uri: redirect_uri.clone(),
        scopes,
        state: p.state.clone(),
        nonce: p.nonce.clone(),
        code_challenge: challenge,
        org_id: org_id.map(|o| o.to_string()),
        project_id: workspace.project_id.filter(|_| org_id == workspace.org_id).map(|p| p.to_string()),
        max_age,
        login_hint: p.login_hint.clone(),
        force_consent: prompts.contains(&"consent"),
        dpop_jkt: p.dpop_jkt.clone(),
        authorization_details,
        consented: false,
    };

    // 4. Existing session (SSO), unless re-authentication is forced.
    if !prompts.contains(&"login") {
        if let Some(session) = session {
            match finish(&s, &t, &req, &session, &meta).await {
                Ok(url) => return Redirect::to(&url).into_response(),
                Err(Finish::Denied(e)) => return fail(e),
                Err(Finish::Internal(e)) => return e.into_response(),
                Err(Finish::Consent) if prompts.contains(&"none") => {
                    return fail(OAuthError::new(OAuthErrorCode::ConsentRequired, "the user has not granted this request"));
                }
                Err(Finish::Reauthenticate | Finish::StepUp(_)) if prompts.contains(&"none") => {
                    return fail(OAuthError::new(OAuthErrorCode::InteractionRequired, "additional authentication required"));
                }
                // Step-up (or consent) on top of the existing session.
                Err(Finish::Reauthenticate | Finish::StepUp(_) | Finish::Consent) => {
                    return crate::login::start_flow(&s, &t, crate::login::Target::Authorize(Box::new(req)), Some(&session)).await;
                }
            }
        } else if prompts.contains(&"none") {
            return fail(OAuthError::new(OAuthErrorCode::LoginRequired, "no active session"));
        }
    }

    // 5. Interactive login, bound to this browser.
    crate::login::start_flow(&s, &t, crate::login::Target::Authorize(Box::new(req)), None).await
}

async fn load_client(s: &AppState, t: &Tenancy, client_id: Option<&str>) -> Option<AppRecord> {
    let id: AppId = client_id?.parse().ok()?;
    apps::get(&s.db, t.tenant_id, id).await.ok()
}

/// Apps restricted to orgs may only be used in the context of one of them
/// (or a descendant).
pub async fn check_allowed_org(s: &AppState, t: &Tenancy, app: &AppRecord, org: Option<OrgId>) -> Result<(), OAuthError> {
    check_org_owner(s, t, &app.app, org).await?;
    if app.app.allowed_orgs.is_empty() {
        return Ok(());
    }
    let Some(org) = org else {
        return Err(OAuthError::invalid_request("this client requires an organization context (org host or org_id)"));
    };
    if app.app.allowed_orgs.contains(&org) {
        return Ok(());
    }
    // Callers have resolved the org; one deleted since is in no allowed org.
    let org = oauthz_store::orgs::get(&s.db, t.tenant_id, org).await;
    if org.is_ok_and(|o| app.app.allowed_orgs.iter().any(|a| o.is_descendant_of(*a))) {
        Ok(())
    } else {
        Err(OAuthError::new(OAuthErrorCode::AccessDenied, "this client is not available in this organization"))
    }
}

/// Direct organization ownership confines grants to that organization's subtree.
pub(super) async fn check_org_owner(s: &AppState, t: &Tenancy, app: &oauthz_domain::App, org: Option<OrgId>) -> Result<(), OAuthError> {
    let Some(owner) = app.org_id else { return Ok(()) };
    if let Some(org) = org
        && crate::confine::in_subtree(s, t.tenant_id, org, owner).await.unwrap_or(false)
    {
        return Ok(());
    }
    Err(OAuthError::new(OAuthErrorCode::AccessDenied, "this client is not available outside its organization"))
}

pub async fn current_session(s: &AppState, t: &Tenancy, headers: &HeaderMap) -> Option<Session> {
    let token = cookie(s, headers, SESSION_COOKIE, "/")?;
    store::session_by_token(&s.db, t.tenant_id, &hash(token)).await.ok().flatten()
}

pub enum Finish {
    /// The session does not satisfy freshness requirements: log in again.
    Reauthenticate,
    /// The org policy needs further steps the login flow can collect.
    StepUp(Vec<Unmet>),
    /// The client requires consent the user has not given yet.
    Consent,
    Denied(OAuthError),
    Internal(ApiError),
}

impl<E: Into<ApiError>> From<E> for Finish {
    fn from(e: E) -> Self {
        Finish::Internal(e.into())
    }
}

pub fn auth_time(events: &[AuthEvent]) -> Option<time::OffsetDateTime> {
    events.iter().map(|e| e.at).max()
}

/// Completes an authorization request for an authenticated session:
/// enforces max_age, org membership and the org's membership policy, then
/// issues a single-use code and returns the client redirect URL.
pub async fn finish(s: &AppState, t: &Tenancy, req: &AuthRequest, session: &Session, meta: &RequestMeta) -> Result<String, Finish> {
    let user = oauthz_store::users::get(&s.db, t.tenant_id, session.user_id).await?;
    if user.state != UserState::Active {
        return Err(Finish::Denied(OAuthError::new(OAuthErrorCode::AccessDenied, "account is not active")));
    }
    let now = now();
    let auth_at = auth_time(&session.auth_events).ok_or(Finish::Reauthenticate)?;
    if let Some(max_age) = req.max_age
        && !oauthz_logic::time_window::not_expired(now.unix_timestamp(), auth_at.unix_timestamp().saturating_add(max_age), 0)
    {
        return Err(Finish::Reauthenticate);
    }

    if let Some(org) = &req.org_id {
        let org_id: OrgId = org.parse().map_err(|_| Finish::Denied(OAuthError::invalid_request("bad org")))?;
        let member = s.authz(t.tenant_id).check(&ObjectRef::from_zid(org_id), "member", &ObjectRef::from_zid(user.id).subject()).await?;
        if !member {
            return Err(Finish::Denied(OAuthError::new(OAuthErrorCode::AccessDenied, "not a member of this organization")));
        }
        if let Some(project) = &req.project_id {
            let project = project.parse().map_err(|_| Finish::Denied(OAuthError::invalid_request("bad project")))?;
            if !super::token::project_allowed(s, t, org_id, project, user.id).await {
                return Err(Finish::Denied(OAuthError::new(OAuthErrorCode::AccessDenied, "project is no longer accessible")));
            }
        }
        let policy = effective_policy(s, t, org_id).await?;
        let unmet = policy.evaluate(&SessionContext {
            events: &session.auth_events,
            email: user.email.as_deref(),
            email_verified: user.email_verified,
            ip: meta.ip,
            now,
        });
        if !unmet.is_empty() {
            if unmet.iter().all(|u| matches!(u, Unmet::Reauthenticate { sso: false, .. })) {
                return Err(Finish::Reauthenticate);
            }
            if unmet.iter().all(Unmet::is_step_up) {
                return Err(Finish::StepUp(unmet));
            }
            let detail = serde_json::to_string(&unmet).unwrap_or_default();
            return Err(Finish::Denied(OAuthError::new(OAuthErrorCode::AccessDenied, format!("organization policy not satisfied: {detail}"))));
        }
    }

    if needs_consent(s, t, req, user.id).await? {
        return Err(Finish::Consent);
    }

    let code = random_token();
    let row = Code {
        app_id: req.client_id.clone(),
        user_id: user.id.to_string(),
        session_id: session.id.to_string(),
        org_id: req.org_id.clone(),
        project_id: req.project_id.clone(),
        redirect_uri: req.redirect_uri.clone(),
        scopes: req.scopes.clone(),
        nonce: req.nonce.clone(),
        code_challenge: req.code_challenge.clone(),
        dpop_jkt: req.dpop_jkt.clone(),
        auth_time: auth_at,
        amr: super::issue::amr(&session.auth_events),
        expires_at: now + time::Duration::seconds(CODE_TTL_SECS),
        consumed_at: None,
        family_id: None,
        access_jti: None,
        authorization_details: sqlx::types::Json(req.authorization_details.clone()),
    };
    let mut conn = s.db.acquire().await?;
    store::insert_code(&mut conn, t.tenant_id, &hash(&code), &row).await?;
    Ok(client_redirect(&req.redirect_uri, &[("code", &code)], req.state.as_deref(), &t.issuer))
}

/// Does the client require consent for scopes the user has not granted?
/// Authorization details are specific to a request (a payment, say), so
/// they are asked for every time.
pub async fn needs_consent(s: &AppState, t: &Tenancy, req: &AuthRequest, user_id: oauthz_zid::UserId) -> Result<bool, ApiError> {
    if req.force_consent || (!req.authorization_details.is_empty() && !req.consented) {
        return Ok(true);
    }
    let (required,): (bool,) = sqlx::query_as("SELECT require_consent FROM apps WHERE id = $1 AND tenant_id = $2")
        .bind(&req.client_id)
        .bind(t.tenant_id.to_string())
        .fetch_one(&s.db)
        .await?;
    // `oauthz:api` lets the client administer everything the user can:
    // always ask, whatever the app's consent setting.
    if !required && !req.scopes.iter().any(|x| x == crate::auth::API_SCOPE) {
        return Ok(false);
    }
    let granted: Option<(Vec<String>,)> = sqlx::query_as("SELECT scopes FROM consents WHERE user_id = $1 AND app_id = $2")
        .bind(user_id.to_string())
        .bind(&req.client_id)
        .fetch_optional(&s.db)
        .await?;
    let granted = granted.map(|(g,)| g).unwrap_or_default();
    Ok(!scope::is_subset(&req.scopes, &granted))
}

/// Root→leaf effective membership policy of an org.
pub async fn effective_policy(s: &AppState, t: &Tenancy, org_id: OrgId) -> Result<MembershipPolicy, ApiError> {
    let chain: Vec<(sqlx::types::Json<MembershipPolicy>,)> = sqlx::query_as(
        "SELECT o.policy FROM orgs leaf JOIN orgs o ON o.id = ANY(leaf.ancestors || leaf.id)
          WHERE leaf.id = $1 AND leaf.tenant_id = $2 AND o.tenant_id = $2
          ORDER BY cardinality(o.ancestors)",
    )
    .bind(org_id.to_string())
    .bind(t.tenant_id.to_string())
    .fetch_all(&s.db)
    .await?;
    Ok(MembershipPolicy::effective(chain.iter().map(|(p,)| &p.0)))
}
