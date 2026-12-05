//! Request authentication (bearer PATs for now; OAuth access tokens later)
//! and authorization helpers.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::header::{AUTHORIZATION, USER_AGENT};
use axum::http::request::Parts;
use oauthz_authz::{ObjectRef, SubjectRef};
use oauthz_domain::Principal;
use oauthz_domain::token::{SecretKind, parse_secret_kind};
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
    let request_id = header("x-request-id")
        .filter(|v| v.len() <= 128)
        .map(str::to_owned)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let forwarded = state
        .config
        .trust_proxy_headers
        .then(|| {
            header("x-forwarded-for")
                .and_then(|v| v.split(',').next())
                .and_then(|v| v.trim().parse::<IpAddr>().ok())
        })
        .flatten();
    let peer = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    RequestMeta {
        request_id: Some(request_id),
        ip: forwarded.or(peer),
        user_agent: parts
            .headers
            .get(USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.chars().take(512).collect()),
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

/// An authenticated caller within the request's tenant.
#[derive(Debug, Clone)]
pub struct Auth {
    pub tenancy: Tenancy,
    pub pat: PatAuth,
    pub audit: AuditCtx,
}

impl Auth {
    pub fn principal(&self) -> Principal {
        self.pat.owner
    }

    pub fn principal_zid(&self) -> Zid {
        self.pat.owner_zid()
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
    pub async fn can(
        &self,
        state: &AppState,
        object: &ObjectRef,
        relation: &str,
    ) -> Result<bool, ApiError> {
        if let Some(scope) = self.pat.org_id
            && !self.within_org_scope(state, scope, object).await?
        {
            return Ok(false);
        }
        Ok(state
            .authz(self.tenancy.tenant_id)
            .check(object, relation, &self.subject())
            .await?)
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
        let owner: Option<(String,)> = sqlx::query_as(owner_sql)
            .bind(&object.id)
            .bind(self.tenancy.tenant_id.to_string())
            .fetch_optional(&state.db)
            .await?;
        let Some(owner) = owner.and_then(|(o,)| o.parse::<OrgId>().ok()) else { return Ok(false) };
        if owner == scope {
            return Ok(true);
        }
        Ok(oauthz_store::orgs::get(&state.db, self.tenancy.tenant_id, owner).await.is_ok_and(|o| o.is_descendant_of(scope)))
    }

    pub async fn require(
        &self,
        state: &AppState,
        object: &ObjectRef,
        relation: &str,
    ) -> Result<(), ApiError> {
        if self.can(state, object, relation).await? {
            Ok(())
        } else {
            Err(ApiError::forbidden(format!(
                "missing permission {relation} on {object}"
            )))
        }
    }

    pub async fn require_tenant(&self, state: &AppState, relation: &str) -> Result<(), ApiError> {
        self.require(
            state,
            &ObjectRef::from_zid(self.tenancy.tenant_id),
            relation,
        )
        .await
    }

    /// Super admins are principals of the default tenant with
    /// `system:platform#super_admin`, calling through the default tenant.
    pub async fn require_super_admin(&self, state: &AppState) -> Result<(), ApiError> {
        let default = oauthz_store::tenants::default_tenant(&state.db).await?;
        let ok = self.tenancy.tenant_id == default.id
            && self.pat.org_id.is_none()
            && state
                .authz(default.id)
                .check(
                    &SYSTEM_OBJECT.parse().expect("valid"),
                    "super_admin",
                    &self.subject(),
                )
                .await?;
        if ok {
            Ok(())
        } else {
            Err(ApiError::forbidden("super admin required"))
        }
    }
}

impl FromRequestParts<AppState> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let tenancy = Tenancy::from_request_parts(parts, state).await?;
        let token = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| {
                v.strip_prefix("Bearer ")
                    .or_else(|| v.strip_prefix("bearer "))
            })
            .map(str::trim)
            .ok_or_else(|| ApiError::unauthorized("missing bearer token"))?;
        if parse_secret_kind(token) != Some(SecretKind::Pat) {
            return Err(ApiError::unauthorized("unsupported or malformed token"));
        }
        let pat = authenticate_pat(&state.db, token).await?.ok_or_else(|| {
            tracing::warn!(tenant = %tenancy.tenant_id, "rejected invalid, expired or revoked token");
            ApiError::unauthorized("invalid token")
        })?;
        // Tokens only work on hosts of their own tenant.
        if pat.tenant_id != tenancy.tenant_id {
            return Err(ApiError::unauthorized(
                "token does not belong to this tenant",
            ));
        }
        let kind = match pat.owner {
            Principal::User(_) => ActorKind::User,
            Principal::ServiceAccount(_) => ActorKind::Sa,
        };
        let audit = AuditCtx {
            tenant_id: tenancy.tenant_id,
            actor: Actor {
                kind,
                id: Some(pat.owner_zid()),
                cred_id: Some(pat.pat_id.into()),
            },
            meta: request_meta(parts, state),
        };
        Ok(Self {
            tenancy,
            pat,
            audit,
        })
    }
}
