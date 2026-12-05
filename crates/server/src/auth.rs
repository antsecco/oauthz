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
use oauthz_store::principals::{PatAuth, authenticate_pat};
use oauthz_store::{Actor, ActorKind, AuditCtx, AuditedTx, RequestMeta};
use oauthz_zid::{OrgId, Zid};

use crate::error::ApiError;
use crate::state::AppState;
use crate::tenancy::Tenancy;

/// The object every super-admin grant hangs off.
pub const SYSTEM_OBJECT: &str = "system:platform";

/// Request metadata for auditing.
pub fn request_meta(parts: &Parts, state: &AppState) -> RequestMeta {
    let header = |name: &str| parts.headers.get(name).and_then(|v| v.to_str().ok());
    let request_id = header("x-request-id").filter(|v| v.len() <= 128).map(str::to_owned).unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let forwarded = state
        .config
        .trust_proxy_headers
        .then(|| header("x-forwarded-for").and_then(|v| v.split(',').next()).and_then(|v| v.trim().parse::<IpAddr>().ok()))
        .flatten();
    let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    RequestMeta {
        request_id: Some(request_id),
        ip: forwarded.or(peer),
        user_agent: parts.headers.get(USER_AGENT).and_then(|v| v.to_str().ok()).map(|s| s.chars().take(512).collect()),
    }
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
    Session { session_id: oauthz_zid::SessionId },
    AccessToken { jti: String, client_id: String },
}

/// An authenticated caller within the request's tenant.
#[derive(Debug, Clone)]
pub struct Auth {
    pub tenancy: Tenancy,
    pub principal: Principal,
    /// Org restriction of the credential (org-scoped PAT or org token).
    pub org_scope: Option<OrgId>,
    pub cred: Credential,
    pub audit: AuditCtx,
    /// Set when someone else is acting as `principal` (an impersonation
    /// session, or an access token issued through one).
    pub impersonation: Option<Impersonation>,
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
            Credential::Session { session_id } => Some(*session_id),
            _ => None,
        }
    }

    /// The caller as an authorization subject (`sa:zid…` / `user:zid…`).
    pub fn subject(&self) -> SubjectRef {
        ObjectRef::from_zid(self.principal_zid()).subject()
    }

    pub async fn begin(&self, state: &AppState) -> Result<AuditedTx, ApiError> {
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
        Ok(state.authz(self.tenancy.tenant_id).check(object, relation, &self.subject()).await?)
    }

    /// Org-scoped tokens reach only objects owned by their org's subtree.
    /// Objects of unknown ownership are denied (fail closed).
    async fn within_org_scope(&self, state: &AppState, scope: OrgId, object: &ObjectRef) -> Result<bool, ApiError> {
        let owner_sql = match object.object_type.as_str() {
            "org" => "SELECT id FROM orgs WHERE id = $1 AND tenant_id = $2",
            "team" => "SELECT org_id FROM teams WHERE id = $1 AND tenant_id = $2",
            "project" => "SELECT org_id FROM projects WHERE id = $1 AND tenant_id = $2",
            "app" => "SELECT p.org_id FROM apps a JOIN projects p ON p.id = a.project_id WHERE a.id = $1 AND a.tenant_id = $2",
            "sa" => "SELECT org_id FROM service_accounts WHERE id = $1 AND tenant_id = $2 AND org_id IS NOT NULL",
            _ => return Ok(false),
        };
        let owner: Option<(String,)> = sqlx::query_as(owner_sql).bind(&object.id).bind(self.tenancy.tenant_id.to_string()).fetch_optional(&state.db).await?;
        let Some(owner) = owner.and_then(|(o,)| o.parse::<OrgId>().ok()) else { return Ok(false) };
        if owner == scope {
            return Ok(true);
        }
        Ok(oauthz_store::orgs::get(&state.db, self.tenancy.tenant_id, owner).await.is_ok_and(|o| o.is_descendant_of(scope)))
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
        let ok = self.tenancy.tenant_id == default.id
            && self.org_scope.is_none()
            && state.authz(default.id).check(&SYSTEM_OBJECT.parse().expect("valid"), "super_admin", &self.subject()).await?;
        if ok { Ok(()) } else { Err(ApiError::forbidden("super admin required")) }
    }
}

impl FromRequestParts<AppState> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let tenancy = Tenancy::from_request_parts(parts, state).await?;
        let meta = request_meta(parts, state);
        let bearer = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
            .map(str::trim);
        let mut impersonation: Option<Impersonation> = None;
        let (principal, org_scope, cred) = match bearer {
            Some(token) if parse_secret_kind(token) == Some(SecretKind::Pat) => {
                let pat = authenticate_pat(&state.db, token).await?.ok_or_else(|| {
                    tracing::warn!(tenant = %tenancy.tenant_id, "rejected invalid, expired or revoked token");
                    ApiError::unauthorized("invalid token")
                })?;
                // Tokens only work on hosts of their own tenant.
                if pat.tenant_id != tenancy.tenant_id {
                    return Err(ApiError::unauthorized("token does not belong to this tenant"));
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
                // Tokens issued through an impersonation session carry `act`;
                // they stop working when the impersonation ends.
                if let Some(act) = claims.get("act") {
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
                (Principal::User(uid), org, Credential::AccessToken { jti, client_id })
            }
            Some(_) => return Err(ApiError::unauthorized("unsupported or malformed token")),
            None => {
                let Some(raw) = crate::oauth::cookie(&parts.headers, crate::oauth::SESSION_COOKIE) else {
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
                (Principal::User(session.user_id), None, Credential::Session { session_id: session.id })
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
            Credential::Session { session_id } => Some((*session_id).into()),
            Credential::AccessToken { .. } => None,
        };
        let principal_zid: Zid = match principal {
            Principal::User(u) => u.into(),
            Principal::ServiceAccount(s) => s.into(),
        };
        let impersonator = impersonation.as_ref().and_then(|i| i.actor_id.parse::<Zid>().ok());
        let audit = AuditCtx { tenant_id: tenancy.tenant_id, actor: Actor { kind, id: Some(principal_zid), cred_id, impersonator }, meta };
        Ok(Self { tenancy, principal, org_scope, cred, audit, impersonation })
    }
}
