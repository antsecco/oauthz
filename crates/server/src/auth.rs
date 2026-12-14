//! Request authentication and authorization helpers.
//!
//! The management API accepts three credentials:
//! * personal access tokens (`Authorization: Bearer oaz_pat_…`),
//! * OAuth access tokens issued by this tenant with the `oauthz:api` scope
//!   (`Authorization: Bearer <JWT>`), acting as the token's user,
//! * the browser session cookie of the hosted UI, only together with the
//!   `X-OAuthz-CSRF` header (which cross-site requests cannot set without
//!   a CORS preflight the server never grants for credentials).

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::header::{AUTHORIZATION, USER_AGENT};
use axum::http::request::Parts;
use oauthz_authz::{ObjectRef, SubjectRef};
use oauthz_domain::Principal;
use oauthz_domain::token::{SecretKind, parse_secret_kind};
use oauthz_store::impersonation::{self as imp_store, Impersonation};
use oauthz_store::oauth::Workspace;
use oauthz_store::principals::{PatAuth, authenticate_pat};
use oauthz_store::{Actor, ActorKind, AuditCtx, AuditedTx, RequestMeta};
use oauthz_zid::{OrgId, Zid};

use crate::error::ApiError;
use crate::error::Internal as _;
use crate::state::AppState;
use crate::tenancy::Tenancy;

/// The object every super-admin grant hangs off.
pub const SYSTEM_OBJECT: &str = "system:platform";

/// Request metadata for auditing.
pub fn request_meta(parts: &Parts, state: &AppState) -> RequestMeta {
    let header = |name: &str| parts.headers.get(name).and_then(|v| v.to_str().ok());
    let request_id = header("x-request-id").filter(|v| v.len() <= 128).map(str::to_owned).unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    // Repeated header lines form one list (RFC 9110 §5.3): a proxy may
    // append its own line after one the client sent.
    let forwarded = state
        .config
        .trust_proxy_headers
        .then(|| {
            let joined = parts.headers.get_all("x-forwarded-for").iter().filter_map(|v| v.to_str().ok()).collect::<Vec<_>>().join(",");
            client_ip_from_xff(&joined, state.config.trusted_proxy_hops)
        })
        .flatten();
    let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    RequestMeta {
        request_id: Some(request_id),
        ip: forwarded.or(peer),
        user_agent: parts.headers.get(USER_AGENT).and_then(|v| v.to_str().ok()).map(|s| s.chars().take(512).collect()),
    }
}

/// Scopes a personal access token may carry. A token with no scopes has
/// the owner's full access (as before scopes were enforced).
pub const PAT_SCOPES: &[&str] = &[PAT_SCOPE_READ, PAT_SCOPE_WRITE];
/// Read-only requests: safe methods and permission checks.
pub const PAT_SCOPE_READ: &str = "read";
/// Every request the owner may make.
pub const PAT_SCOPE_WRITE: &str = "write";

/// Does a token with `scopes` cover this request? The owner's permissions
/// are checked separately: scopes only narrow them.
pub fn pat_scopes_allow(scopes: &[String], method: &axum::http::Method, path: &str) -> bool {
    if scopes.is_empty() || scopes.iter().any(|s| s == PAT_SCOPE_WRITE) {
        return true;
    }
    let read_only =
        matches!(*method, axum::http::Method::GET | axum::http::Method::HEAD) || (*method == axum::http::Method::POST && path.ends_with("/authz/check"));
    read_only && scopes.iter().any(|s| s == PAT_SCOPE_READ)
}

/// The client address in an `X-Forwarded-For` value behind `hops` trusted
/// proxies: each proxy appends the address it received the request from, so
/// the entry `hops` places from the right is the last one a trusted proxy
/// wrote. Anything left of it may be forged by the client.
pub fn client_ip_from_xff(value: &str, hops: usize) -> Option<IpAddr> {
    let entries: Vec<&str> = value.split(',').map(str::trim).filter(|e| !e.is_empty()).collect();
    let hops = hops.max(1);
    let entry = if entries.len() >= hops { entries[entries.len() - hops] } else { entries.first()? };
    entry.parse().ok()
}

/// Request metadata as an extractor (for unauthenticated endpoints).
pub struct Meta(pub RequestMeta);

impl FromRequestParts<AppState> for Meta {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        Ok(Meta(request_meta(parts, state)))
    }
}

/// Scope an OAuth access token needs to call the management API.
pub const API_SCOPE: &str = "oauthz:api";

/// Header the hosted UI sends with cookie-authenticated API calls.
pub const CSRF_HEADER: &str = "x-oauthz-csrf";

pub fn has_csrf_header(h: &axum::http::HeaderMap) -> bool {
    h.get(CSRF_HEADER).is_some_and(|v| !v.is_empty())
}

/// How the caller authenticated.
#[derive(Debug, Clone)]
pub enum Credential {
    Pat(PatAuth),
    Session {
        session_id: oauthz_zid::SessionId,
        events: Vec<oauthz_domain::policy::AuthEvent>,
    },
    /// `sid`: the browser session the token was issued from.
    AccessToken {
        jti: String,
        client_id: String,
        auth_time: Option<i64>,
        sid: Option<String>,
    },
}

/// An authenticated caller within the request's tenant.
#[derive(Debug, Clone)]
pub struct Auth {
    pub tenancy: Tenancy,
    pub principal: Principal,
    /// Org restriction of the credential (org-scoped PAT or org token).
    pub org_scope: Option<OrgId>,
    /// Current browser workspace or the context issued with an OAuth token.
    pub workspace: Workspace,
    pub cred: Credential,
    pub audit: AuditCtx,
    /// Set when someone else is acting as `principal` (an impersonation
    /// session, or an access token issued through one).
    pub impersonation: Option<Impersonation>,
    /// Org policy decisions made during this request.
    policy_checked: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<OrgId, bool>>>,
    /// Permission checks answered during this request (list endpoints ask
    /// the same question for many rows). Cleared when a write begins.
    checks: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<(ObjectRef, String), bool>>>,
}

impl Auth {
    pub fn principal(&self) -> Principal {
        self.principal
    }

    pub fn principal_zid(&self) -> Zid {
        match self.principal {
            Principal::User(u) => u.into(),
            Principal::ServiceAccount(s) => s.into(),
        }
    }

    /// The calling user (self-service endpoints).
    pub fn user_id(&self) -> Result<oauthz_zid::UserId, ApiError> {
        match self.principal {
            Principal::User(u) => Ok(u),
            Principal::ServiceAccount(_) => Err(ApiError::forbidden("this endpoint is for users")),
        }
    }

    /// The browser session behind the request, if cookie-authenticated.
    pub fn session_id(&self) -> Option<oauthz_zid::SessionId> {
        match &self.cred {
            Credential::Session { session_id, .. } => Some(*session_id),
            _ => None,
        }
    }

    /// The caller as an authorization subject (`sa:zid…` / `user:zid…`).
    pub fn subject(&self) -> SubjectRef {
        ObjectRef::from_zid(self.principal_zid()).subject()
    }

    pub async fn begin(&self, state: &AppState) -> Result<AuditedTx, ApiError> {
        self.checks.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
        Ok(AuditedTx::begin(&state.db, self.audit.clone()).await?)
    }

    /// Does the caller have `relation` on `object`? Applies the token's org
    /// restriction, if any.
    pub async fn can(&self, state: &AppState, object: &ObjectRef, relation: &str) -> Result<bool, ApiError> {
        if let Some(scope) = self.org_scope
            && !self.within_org_scope(state, scope, object).await?
        {
            return Ok(false);
        }
        let key = (object.clone(), relation.to_owned());
        let cached = self.checks.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&key).copied();
        let allowed = match cached {
            Some(v) => v,
            None => {
                let v = state.authz(self.tenancy.tenant_id).check(object, relation, &self.subject()).await?;
                self.checks.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(key, v);
                v
            }
        };
        if !allowed {
            return Ok(false);
        }
        self.require_org_policy(state, object).await?;
        Ok(true)
    }

    /// Membership and policy determine which organizations can be selected.
    pub async fn can_enter_org(&self, state: &AppState, org: OrgId) -> Result<bool, ApiError> {
        match self.can(state, &ObjectRef::from_zid(org), "member").await {
            Err(e) if e.code == "org_policy_unmet" => Ok(false),
            result => result,
        }
    }

    /// A user reaching an org-owned object must meet that org's membership
    /// policy (IP allowlist, email domain, SSO, MFA, authentication age,
    /// methods) with the credential at hand, as at sign-in. Tenant
    /// administrators and service accounts are not members and are exempt.
    ///
    /// Browser sessions and access tokens are judged by the session's
    /// authentication events. A personal access token has none: it passes
    /// the step-up requirements only when it is scoped to an org, which needs
    /// a session meeting that org's policy when it is created.
    async fn require_org_policy(&self, state: &AppState, object: &ObjectRef) -> Result<(), ApiError> {
        let Principal::User(uid) = self.principal else { return Ok(()) };
        let Some(org) = crate::confine::owner_org(state, self.tenancy.tenant_id, object).await? else { return Ok(()) };
        let cached = self.policy_checked.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&org).copied();
        let ok = match cached {
            Some(ok) => ok,
            None => {
                let ok = self.org_policy_met(state, uid, org).await?;
                self.policy_checked.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(org, ok);
                ok
            }
        };
        if ok {
            Ok(())
        } else {
            Err(ApiError::new(
                axum::http::StatusCode::FORBIDDEN,
                "org_policy_unmet",
                "this organization's sign-in policy is not met by this credential (network, email domain, SSO, MFA or a recent sign-in); sign in again through the organization",
            ))
        }
    }

    async fn org_policy_met(&self, state: &AppState, uid: oauthz_zid::UserId, org: OrgId) -> Result<bool, ApiError> {
        let policy = crate::oauth::authorize::effective_policy(state, &self.tenancy, org).await?;
        if policy.is_unrestricted() {
            return Ok(true);
        }
        let tenant = ObjectRef::from_zid(self.tenancy.tenant_id);
        if state.authz(self.tenancy.tenant_id).check(&tenant, "can_manage", &self.subject()).await? {
            return Ok(true);
        }
        let session_events = |sid: Option<oauthz_zid::SessionId>| async move {
            let Some(sid) = sid else { return Ok::<_, ApiError>(Vec::new()) };
            let mut conn = state.db.acquire().await.internal()?;
            Ok(oauthz_store::oauth::live_session(&mut conn, self.tenancy.tenant_id, sid).await?.map(|s| s.auth_events).unwrap_or_default())
        };
        let (events, step_up_exempt) = match &self.cred {
            Credential::Session { session_id, .. } => (session_events(Some(*session_id)).await?, false),
            Credential::AccessToken { sid, .. } => (session_events(sid.as_deref().and_then(|s| s.parse().ok())).await?, false),
            Credential::Pat(p) => (Vec::new(), p.org_id.is_some()),
        };
        let user = oauthz_store::users::get(&state.db, self.tenancy.tenant_id, uid).await?;
        let unmet = policy.evaluate(&oauthz_domain::policy::SessionContext {
            events: &events,
            email: user.email.as_deref(),
            email_verified: user.email_verified,
            ip: self.audit.meta.ip,
            now: time::OffsetDateTime::now_utc(),
        });
        Ok(unmet.iter().all(|u| step_up_exempt && u.is_step_up()))
    }

    /// Org-scoped tokens reach only objects owned by their org's subtree.
    /// Objects of unknown ownership are denied (fail closed).
    async fn within_org_scope(&self, state: &AppState, scope: OrgId, object: &ObjectRef) -> Result<bool, ApiError> {
        match crate::confine::owner_org(state, self.tenancy.tenant_id, object).await? {
            Some(owner) => crate::confine::in_subtree(state, self.tenancy.tenant_id, owner, scope).await,
            None => Ok(false),
        }
    }

    /// Refuses operations that must be done by the account holder in person
    /// (credentials, tokens, starting another impersonation, …).
    pub fn forbid_impersonation(&self, what: &str) -> Result<(), ApiError> {
        match &self.impersonation {
            None => Ok(()),
            Some(i) => Err(ApiError::new(
                axum::http::StatusCode::FORBIDDEN,
                "impersonation_restricted",
                format!("{what} is not allowed while impersonating (impersonation {})", i.id),
            )),
        }
    }

    pub async fn require(&self, state: &AppState, object: &ObjectRef, relation: &str) -> Result<(), ApiError> {
        if self.can(state, object, relation).await? { Ok(()) } else { Err(ApiError::forbidden(format!("missing permission {relation} on {object}"))) }
    }

    pub async fn can_tenant(&self, state: &AppState, relation: &str) -> Result<bool, ApiError> {
        // Org-scoped tokens never act tenant-wide.
        if self.org_scope.is_some() {
            return Ok(false);
        }
        self.can(state, &ObjectRef::from_zid(self.tenancy.tenant_id), relation).await
    }

    pub async fn require_tenant(&self, state: &AppState, relation: &str) -> Result<(), ApiError> {
        self.require(state, &ObjectRef::from_zid(self.tenancy.tenant_id), relation).await
    }

    /// Super admins are principals of the default tenant with
    /// `system:platform#super_admin`, calling through the default tenant.
    pub async fn require_super_admin(&self, state: &AppState) -> Result<(), ApiError> {
        let default = oauthz_store::tenants::default_tenant(&state.db).await?;
        // Not with access tokens: an app holding `oauthz:api` must never
        // reach platform administration on a super admin's behalf.
        let ok = self.tenancy.tenant_id == default.id
            && self.org_scope.is_none()
            && !matches!(self.cred, Credential::AccessToken { .. })
            && state.authz(default.id).check(&SYSTEM_OBJECT.parse().expect("valid"), "super_admin", &self.subject()).await?;
        if ok { Ok(()) } else { Err(ApiError::forbidden("super admin required")) }
    }
}

impl FromRequestParts<AppState> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let tenancy = Tenancy::from_request_parts(parts, state).await?;
        let meta = request_meta(parts, state);
        let presented = crate::dpop::access_token(&parts.headers);
        if parts.headers.contains_key(AUTHORIZATION) && presented.is_none() {
            return Err(ApiError::unauthorized("unsupported authorization scheme"));
        }
        let scheme = presented.map(|(s, _)| s);
        let bearer = presented.map(|(_, t)| t);
        let mut impersonation: Option<Impersonation> = None;
        let mut workspace = Workspace::default();
        let (principal, org_scope, cred) = match bearer {
            Some(_) if scheme == Some(crate::dpop::Scheme::DPoP) && bearer.is_some_and(|t| t.matches('.').count() != 2) => {
                return Err(ApiError::unauthorized("only access tokens can be DPoP-bound"));
            }
            Some(token) if parse_secret_kind(token) == Some(SecretKind::Pat) => {
                let pat = authenticate_pat(&state.db, token).await?.ok_or_else(|| {
                    tracing::warn!(tenant = %tenancy.tenant_id, "rejected invalid, expired or revoked token");
                    ApiError::unauthorized("invalid token")
                })?;
                // Tokens only work on hosts of their own tenant.
                if pat.tenant_id != tenancy.tenant_id {
                    return Err(ApiError::unauthorized("token does not belong to this tenant"));
                }
                if !pat_scopes_allow(&pat.scopes, &parts.method, parts.uri.path()) {
                    return Err(ApiError::new(
                        axum::http::StatusCode::FORBIDDEN,
                        "insufficient_scope",
                        "this token is read-only; it needs the write scope for this request",
                    ));
                }
                (pat.owner, pat.org_id, Credential::Pat(pat))
            }
            Some(token) if token.matches('.').count() == 2 => {
                let claims = crate::signing::verify_access_token(state, tenancy.tenant_id, &tenancy.issuer, token)
                    .await
                    .map_err(|_| ApiError::unauthorized("invalid access token"))?;
                if !crate::oauth::access_token_is_live(state, &tenancy, &claims).await {
                    return Err(ApiError::unauthorized("access token revoked or expired"));
                }
                crate::dpop::check_presentation(
                    state,
                    &tenancy,
                    &parts.headers,
                    &crate::dpop::Presented {
                        scheme: scheme.unwrap_or(crate::dpop::Scheme::Bearer),
                        token,
                        method: &parts.method,
                        path: parts.extensions.get::<axum::extract::OriginalUri>().map_or(parts.uri.path(), |u| u.0.path()),
                        cert: parts.extensions.get::<crate::client_cert::ClientCert>(),
                    },
                    &claims,
                )
                .await
                .map_err(|e| {
                    if e == crate::dpop::USE_NONCE {
                        ApiError::new(
                            axum::http::StatusCode::UNAUTHORIZED,
                            crate::dpop::USE_NONCE,
                            "a DPoP nonce is required; retry with the one in the DPoP-Nonce header",
                        )
                    } else {
                        ApiError::unauthorized(e)
                    }
                })?;
                let scopes = claims.get("scope").and_then(serde_json::Value::as_str).unwrap_or_default();
                if !scopes.split(' ').any(|x| x == API_SCOPE) {
                    return Err(ApiError::forbidden(format!("access token lacks the {API_SCOPE} scope")));
                }
                let uid = claims
                    .get("sub")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|s| s.parse::<oauthz_zid::UserId>().ok())
                    .ok_or_else(|| ApiError::unauthorized("access token has no user subject"))?;
                let org = claims.get("org_id").and_then(serde_json::Value::as_str).and_then(|o| o.parse().ok());
                workspace = Workspace { org_id: org, project_id: claims.get("project_id").and_then(serde_json::Value::as_str).and_then(|p| p.parse().ok()) };
                // Tokens issued through an impersonation session carry `act`;
                // they stop working when the impersonation ends. A delegated
                // token (RFC 8693) nests the impersonation `act`, if any,
                // under its actor's.
                if let Some(act) = claims.get("act").and_then(crate::impersonation::impersonation_act) {
                    let imp_id = act
                        .get("impersonation_id")
                        .and_then(serde_json::Value::as_str)
                        .and_then(|i| i.parse().ok())
                        .ok_or_else(|| ApiError::unauthorized("unsupported actor claim"))?;
                    let i = imp_store::get(&state.db, imp_id).await.map_err(|_| ApiError::unauthorized("unknown impersonation"))?;
                    if !i.is_active() || i.target_user_id != uid || i.tenant_id != tenancy.tenant_id {
                        return Err(ApiError::new(axum::http::StatusCode::UNAUTHORIZED, "impersonation_ended", "the impersonation has ended"));
                    }
                    impersonation = Some(i);
                }
                let jti = claims.get("jti").and_then(serde_json::Value::as_str).unwrap_or_default().to_owned();
                let client_id = claims.get("client_id").and_then(serde_json::Value::as_str).unwrap_or_default().to_owned();
                let auth_time = claims.get("auth_time").and_then(serde_json::Value::as_i64);
                let sid = claims.get("sid").and_then(serde_json::Value::as_str).map(str::to_owned);
                (Principal::User(uid), org, Credential::AccessToken { jti, client_id, auth_time, sid })
            }
            Some(_) => return Err(ApiError::unauthorized("unsupported or malformed token")),
            None => {
                let Some(raw) = crate::oauth::cookie(state, &parts.headers, crate::oauth::SESSION_COOKIE, "/") else {
                    return Err(ApiError::unauthorized("missing bearer token"));
                };
                if !has_csrf_header(&parts.headers) {
                    return Err(ApiError::forbidden("cookie-authenticated requests need the X-OAuthz-CSRF header"));
                }
                let hash = crate::oauth::hash(raw);
                let Some(session) = oauthz_store::oauth::session_by_token(&state.db, tenancy.tenant_id, &hash).await? else {
                    // Tell an ended impersonation apart, so the hosted UI can
                    // give the impersonator their own session back.
                    let ended: Option<(i32,)> =
                        sqlx::query_as("SELECT 1 FROM sessions WHERE token_hash = $1 AND tenant_id = $2 AND impersonation_id IS NOT NULL")
                            .bind(hash.as_slice())
                            .bind(tenancy.tenant_id.to_string())
                            .fetch_optional(&state.db)
                            .await?;
                    return Err(match ended {
                        Some(_) => ApiError::new(axum::http::StatusCode::UNAUTHORIZED, "impersonation_ended", "the impersonation has ended"),
                        None => ApiError::unauthorized("session expired"),
                    });
                };
                let user = oauthz_store::users::get(&state.db, tenancy.tenant_id, session.user_id).await?;
                if user.state != oauthz_domain::UserState::Active {
                    return Err(ApiError::unauthorized("account is not active"));
                }
                if session.impersonation_id.is_some() {
                    let i = imp_store::active_for_session(&state.db, &session.id.to_string())
                        .await?
                        .ok_or_else(|| ApiError::new(axum::http::StatusCode::UNAUTHORIZED, "impersonation_ended", "the impersonation has ended"))?;
                    impersonation = Some(i);
                }
                if session.workspace.org_id.is_some() && crate::oauth::workspace_allowed(state, &tenancy, session.workspace, session.user_id).await {
                    workspace = session.workspace;
                }
                (Principal::User(session.user_id), None, Credential::Session { session_id: session.id, events: session.auth_events })
            }
        };
        // Users must be active whatever the credential.
        if let Principal::User(u) = principal
            && !matches!(cred, Credential::Session { .. })
        {
            let user = oauthz_store::users::get(&state.db, tenancy.tenant_id, u).await.map_err(|_| ApiError::unauthorized("unknown user"))?;
            if user.state != oauthz_domain::UserState::Active {
                return Err(ApiError::unauthorized("account is not active"));
            }
        }
        let kind = match principal {
            Principal::User(_) => ActorKind::User,
            Principal::ServiceAccount(_) => ActorKind::Sa,
        };
        let cred_id: Option<Zid> = match &cred {
            Credential::Pat(p) => Some(p.pat_id.into()),
            Credential::Session { session_id, .. } => Some((*session_id).into()),
            Credential::AccessToken { .. } => None,
        };
        let principal_zid: Zid = match principal {
            Principal::User(u) => u.into(),
            Principal::ServiceAccount(s) => s.into(),
        };
        let impersonator = impersonation.as_ref().and_then(|i| i.actor_id.parse::<Zid>().ok());
        let audit = AuditCtx { tenant_id: tenancy.tenant_id, actor: Actor { kind, id: Some(principal_zid), cred_id, impersonator }, meta };
        Ok(Self { tenancy, principal, org_scope, workspace, cred, audit, impersonation, policy_checked: Default::default(), checks: Default::default() })
    }
}

#[cfg(test)]
mod tests {
    use super::{client_ip_from_xff, pat_scopes_allow};
    use axum::http::Method;

    #[test]
    fn pat_scopes_narrow_access() {
        let read = vec!["read".to_owned()];
        assert!(pat_scopes_allow(&[], &Method::DELETE, "/api/v1/users/x"));
        assert!(pat_scopes_allow(&read, &Method::GET, "/api/v1/users"));
        assert!(pat_scopes_allow(&read, &Method::POST, "/api/v1/authz/check"));
        assert!(!pat_scopes_allow(&read, &Method::POST, "/api/v1/users"));
        assert!(!pat_scopes_allow(&read, &Method::POST, "/api/v1/authz/tuples"));
        assert!(pat_scopes_allow(&["write".to_owned()], &Method::PATCH, "/api/v1/users/x"));
        assert!(!pat_scopes_allow(&["other".to_owned()], &Method::GET, "/api/v1/users"));
    }

    #[test]
    fn xff_takes_the_entry_written_by_the_trusted_proxy() {
        // The client prepends a forged address; one trusted proxy appends the real one.
        assert_eq!(client_ip_from_xff("1.1.1.1, 203.0.113.7", 1), Some("203.0.113.7".parse().unwrap()));
        assert_eq!(client_ip_from_xff("1.1.1.1, 203.0.113.7, 10.0.0.2", 2), Some("203.0.113.7".parse().unwrap()));
        assert_eq!(client_ip_from_xff("203.0.113.7", 2), Some("203.0.113.7".parse().unwrap()));
        assert_eq!(client_ip_from_xff("garbage", 1), None);
        assert_eq!(client_ip_from_xff("", 1), None);
    }
}
