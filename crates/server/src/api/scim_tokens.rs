//! SCIM provisioning tokens (`/api/v1/scim-tokens`).

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use oauthz_authz::ObjectRef;
use oauthz_store::scim;
use oauthz_zid::{OrgId, ScimTokenId};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/scim-tokens", get(list).post(create)).route("/scim-tokens/{id}", delete(revoke))
}

async fn require(s: &AppState, auth: &Auth, org: Option<OrgId>) -> Result<(), ApiError> {
    match org {
        Some(o) => auth.require(s, &ObjectRef::from_zid(o), "can_manage").await,
        None => auth.require_tenant(s, "can_manage").await,
    }
}

#[derive(Deserialize)]
struct CreateToken {
    name: String,
    org_id: Option<OrgId>,
}

async fn create(State(s): State<AppState>, auth: Auth, Json(req): Json<CreateToken>) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.forbid_impersonation("creating SCIM tokens")?;
    require(&s, &auth, req.org_id).await?;
    if let Some(o) = req.org_id {
        oauthz_store::orgs::get(&s.db, auth.tenancy.tenant_id, o).await?;
    }
    let mut tx = auth.begin(&s).await?;
    let (t, secret) = scim::create(&mut tx, req.org_id, &req.name, None).await?;
    tx.commit().await?;
    let mut v = serde_json::to_value(&t).unwrap_or_default();
    // Shown once.
    v["token"] = json!(secret.plaintext);
    v["base_url"] = json!(s.config.routes.url(&auth.tenancy.issuer, "scim"));
    Ok((StatusCode::CREATED, Json(v)))
}

#[derive(Deserialize)]
struct ListQuery {
    org_id: Option<OrgId>,
}

async fn list(State(s): State<AppState>, auth: Auth, Query(q): Query<ListQuery>) -> Result<Json<Value>, ApiError> {
    require(&s, &auth, q.org_id).await?;
    Ok(Json(json!({
        "scim_tokens": scim::list(&s.db, auth.tenancy.tenant_id, q.org_id).await?,
        "base_url": s.config.routes.url(&auth.tenancy.issuer, "scim"),
    })))
}

/// Revoke a SCIM token.
async fn revoke(State(s): State<AppState>, auth: Auth, Path(id): Path<ScimTokenId>) -> Result<StatusCode, ApiError> {
    let t = scim::get(&s.db, auth.tenancy.tenant_id, id).await?;
    require(&s, &auth, t.org_id).await?;
    let mut tx = auth.begin(&s).await?;
    scim::revoke(&mut tx, id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
