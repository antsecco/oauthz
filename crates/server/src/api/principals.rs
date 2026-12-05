//! Service accounts and personal access tokens.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use oauthz_authz::ObjectRef;
use oauthz_domain::Principal;
use oauthz_store::principals::{self, NewPat};
use oauthz_zid::{OrgId, ServiceAccountId};
use serde::Deserialize;
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/me", get(me))
        .route("/service-accounts", post(create_sa))
        .route("/service-accounts/{id}/tokens", post(create_token))
}

async fn me(auth: Auth) -> Json<Value> {
    Json(json!({
        "principal": auth.principal(),
        "tenant_id": auth.tenancy.tenant_id,
        "token": match &auth.cred {
            crate::auth::Credential::Pat(p) => json!({"type": "pat", "id": p.pat_id, "scopes": p.scopes, "org_id": p.org_id}),
            crate::auth::Credential::Session { session_id } => json!({"type": "session", "id": session_id}),
            crate::auth::Credential::AccessToken { jti, client_id } => json!({"type": "access_token", "jti": jti, "client_id": client_id, "org_id": auth.org_scope}),
        },
    }))
}

async fn require_scope(s: &AppState, auth: &Auth, org: Option<OrgId>) -> Result<(), ApiError> {
    match org {
        Some(o) => auth.require(s, &ObjectRef::from_zid(o), "can_manage").await,
        None => auth.require_tenant(s, "can_manage").await,
    }
}

#[derive(Deserialize)]
struct CreateSa {
    name: String,
    description: Option<String>,
    org_id: Option<OrgId>,
}

async fn create_sa(
    State(s): State<AppState>,
    auth: Auth,
    Json(req): Json<CreateSa>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_scope(&s, &auth, req.org_id).await?;
    let mut tx = auth.begin(&s).await?;
    let sa = principals::create_service_account(
        &mut tx,
        req.org_id,
        &req.name,
        req.description.as_deref(),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(sa).unwrap_or_default()),
    ))
}

#[derive(Deserialize)]
struct CreateToken {
    name: String,
    #[serde(default)]
    scopes: Vec<String>,
    /// Restrict the token to this org and its descendants.
    org_id: Option<OrgId>,
    expires_in_days: Option<i64>,
}

async fn create_token(
    State(s): State<AppState>,
    auth: Auth,
    Path(id): Path<ServiceAccountId>,
    Json(req): Json<CreateToken>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let sa = principals::get_service_account(&s.db, auth.tenancy.tenant_id, id).await?;
    require_scope(&s, &auth, sa.org_id).await?;
    // An org-owned service account's tokens are confined to that org's subtree.
    let org_id = match (sa.org_id, req.org_id) {
        (Some(owner), Some(requested)) => {
            let o = oauthz_store::orgs::get(&s.db, auth.tenancy.tenant_id, requested).await?;
            if requested != owner && !o.is_descendant_of(owner) {
                return Err(ApiError::bad_request(
                    "org_id must be the service account's org or a descendant",
                ));
            }
            Some(requested)
        }
        (Some(owner), None) => Some(owner),
        (None, r) => r,
    };
    let expires_at = match req.expires_in_days {
        Some(d) if (1..=3650).contains(&d) => Some(OffsetDateTime::now_utc() + Duration::days(d)),
        Some(_) => {
            return Err(ApiError::bad_request(
                "expires_in_days must be between 1 and 3650",
            ));
        }
        None => None,
    };
    let mut tx = auth.begin(&s).await?;
    let (pat, secret) = principals::create_pat(
        &mut tx,
        NewPat {
            owner: Principal::ServiceAccount(sa.id),
            name: &req.name,
            scopes: req.scopes,
            org_id,
            expires_at,
        },
    )
    .await?;
    tx.commit().await?;
    let mut v = serde_json::to_value(pat).unwrap_or_default();
    v["token"] = json!(secret.plaintext);
    Ok((StatusCode::CREATED, Json(v)))
}
