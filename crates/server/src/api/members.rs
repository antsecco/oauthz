//! Org membership.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use oauthz_authz::ObjectRef;
use oauthz_domain::Principal;
use oauthz_store::members;
use oauthz_zid::{Kind, OrgId, Zid};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/orgs/{id}/members", get(list).post(add)).route("/orgs/{id}/members/{principal}", delete(remove).put(set_roles))
}

pub(crate) fn principal(z: Zid) -> Result<Principal, ApiError> {
    match z.kind() {
        Kind::User => Ok(Principal::User(z.typed().map_err(|e| ApiError::bad_request(e.to_string()))?)),
        Kind::ServiceAccount => Ok(Principal::ServiceAccount(z.typed().map_err(|e| ApiError::bad_request(e.to_string()))?)),
        _ => Err(ApiError::bad_request("principal must be a user or service account zid")),
    }
}

#[derive(Deserialize)]
struct AddMember {
    principal_id: Zid,
    #[serde(default = "default_role")]
    role: String,
}

fn default_role() -> String {
    "member".into()
}

async fn add(State(s): State<AppState>, auth: Auth, Path(org_id): Path<OrgId>, Json(req): Json<AddMember>) -> Result<StatusCode, ApiError> {
    oauthz_store::orgs::get(&s.db, auth.tenancy.tenant_id, org_id).await?;
    // Granting ownership requires ownership; other roles require member management.
    let needed = if req.role == "owner" { "owner" } else { "can_manage_members" };
    auth.require(&s, &ObjectRef::from_zid(org_id), needed).await?;
    let p = principal(req.principal_id)?;
    let mut tx = auth.begin(&s).await?;
    members::add(&mut tx, org_id, p, &req.role, "manual").await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove(State(s): State<AppState>, auth: Auth, Path((org_id, pid)): Path<(OrgId, Zid)>) -> Result<StatusCode, ApiError> {
    auth.require(&s, &ObjectRef::from_zid(org_id), "can_manage_members").await?;
    let mut tx = auth.begin(&s).await?;
    members::remove(&mut tx, org_id, principal(pid)?).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list(State(s): State<AppState>, auth: Auth, Path(org_id): Path<OrgId>, Query(page): Query<super::Page>) -> Result<Json<Value>, ApiError> {
    auth.require(&s, &ObjectRef::from_zid(org_id), "can_view").await?;
    let (members, next) = page.plain(members::list(&s.db, auth.tenancy.tenant_id, org_id, page.keyset()).await?, |m| m.principal_id.clone());
    Ok(Json(json!({"members": members, "next": next})))
}

#[derive(Deserialize)]
struct SetRoles {
    roles: Vec<String>,
}

async fn set_roles(State(s): State<AppState>, auth: Auth, Path((org_id, pid)): Path<(OrgId, Zid)>, Json(req): Json<SetRoles>) -> Result<StatusCode, ApiError> {
    oauthz_store::orgs::get(&s.db, auth.tenancy.tenant_id, org_id).await?;
    let needed = if req.roles.iter().any(|r| r == "owner") { "owner" } else { "can_manage_members" };
    auth.require(&s, &ObjectRef::from_zid(org_id), needed).await?;
    let mut tx = auth.begin(&s).await?;
    members::set_roles(&mut tx, org_id, principal(pid)?, &req.roles).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
