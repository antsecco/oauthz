//! Custom roles: bundles of built-in permissions (including `impersonator`)
//! on the tenant or an org, assignable to users, service accounts and teams.
//!
//! Delegation rule: you may only put a permission into a role, or assign a
//! role, if you hold every permission it grants on its scope yourself.
//! Tenant administrators may delegate any permission in their tenant.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use oauthz_authz::ObjectRef;
use oauthz_store::roles::{self, NewRole, ORG_PERMISSIONS, Role, RolePatch, TENANT_PERMISSIONS};
use oauthz_zid::{OrgId, RoleId, Zid};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/roles", get(list).post(create))
        .route("/roles/permissions", get(permissions))
        .route("/roles/{id}", get(get_one).patch(update).delete(remove))
        .route("/roles/{id}/assignees", get(assignees).post(assign))
        .route("/roles/{id}/assignees/{assignee}", delete(unassign))
}

async fn permissions() -> Json<Value> {
    Json(json!({"tenant": TENANT_PERMISSIONS, "org": ORG_PERMISSIONS}))
}

fn scope_of(org: Option<OrgId>, auth: &Auth) -> ObjectRef {
    match org {
        Some(o) => ObjectRef::from_zid(o),
        None => ObjectRef::from_zid(auth.tenancy.tenant_id),
    }
}

/// May the caller hand out `perm` on `scope`?
async fn may_delegate(s: &AppState, auth: &Auth, scope: &ObjectRef, perm: &str) -> Result<bool, ApiError> {
    if perm == "impersonator" && auth.impersonation.is_some() {
        return Ok(false);
    }
    if auth.can_tenant(s, "can_manage").await? {
        return Ok(true);
    }
    auth.can(s, scope, perm).await
}

async fn require_delegable(s: &AppState, auth: &Auth, scope: &ObjectRef, perms: &[String]) -> Result<(), ApiError> {
    for p in perms {
        if !may_delegate(s, auth, scope, p).await? {
            return Err(ApiError::forbidden(format!("you can only grant permissions you hold yourself; you do not hold {p} on {scope}")));
        }
    }
    Ok(())
}

async fn visible(s: &AppState, auth: &Auth, r: &Role) -> Result<bool, ApiError> {
    match r.org_id {
        Some(o) => auth.can(s, &ObjectRef::from_zid(o), "can_view").await,
        None => Ok(auth.can_tenant(s, "can_manage").await? || auth.can_tenant(s, "can_view_audit").await?),
    }
}

#[derive(Deserialize)]
struct ListQuery {
    org_id: Option<OrgId>,
    /// Every role of the tenant the caller can see.
    #[serde(default)]
    all: bool,
    /// Roles directly assigned to this principal.
    assignee_id: Option<Zid>,
}

async fn list(State(s): State<AppState>, auth: Auth, Query(q): Query<ListQuery>) -> Result<Json<Value>, ApiError> {
    let rows = match q.assignee_id {
        Some(a) => roles::of_principal(&s.db, auth.tenancy.tenant_id, a).await?,
        None => roles::list(&s.db, auth.tenancy.tenant_id, q.org_id, q.all).await?,
    };
    let mut out = Vec::new();
    for r in rows {
        let keep = visible(&s, &auth, &r).await?;
        out.extend(keep.then_some(r));
    }
    Ok(Json(json!({"roles": out})))
}

#[derive(Deserialize)]
struct CreateRole {
    org_id: Option<OrgId>,
    key: String,
    name: String,
    description: Option<String>,
    #[serde(default)]
    permissions: Vec<String>,
}

async fn create(State(s): State<AppState>, auth: Auth, Json(req): Json<CreateRole>) -> Result<(StatusCode, Json<Role>), ApiError> {
    let scope = scope_of(req.org_id, &auth);
    auth.require(&s, &scope, "can_manage").await?;
    require_delegable(&s, &auth, &scope, &req.permissions).await?;
    let mut tx = auth.begin(&s).await?;
    let r = roles::create(
        &mut tx,
        NewRole { org_id: req.org_id, key: &req.key, name: &req.name, description: req.description.as_deref(), permissions: &req.permissions },
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(r)))
}

async fn load(s: &AppState, auth: &Auth, id: RoleId) -> Result<Role, ApiError> {
    let r = roles::get(&s.db, auth.tenancy.tenant_id, id).await?;
    if !visible(s, auth, &r).await? {
        return Err(ApiError::not_found("role not found"));
    }
    Ok(r)
}

async fn get_one(State(s): State<AppState>, auth: Auth, Path(id): Path<RoleId>) -> Result<Json<Value>, ApiError> {
    let r = load(&s, &auth, id).await?;
    let assignees = roles::assignees(&s.db, auth.tenancy.tenant_id, id).await?;
    Ok(Json(json!({"role": r, "assignees": assignees})))
}

async fn update(State(s): State<AppState>, auth: Auth, Path(id): Path<RoleId>, Json(req): Json<RolePatch>) -> Result<Json<Role>, ApiError> {
    let r = load(&s, &auth, id).await?;
    let scope = r.scope();
    auth.require(&s, &scope, "can_manage").await?;
    if let Some(perms) = &req.permissions {
        let added: Vec<String> = perms.iter().filter(|p| !r.permissions.contains(p)).cloned().collect();
        require_delegable(&s, &auth, &scope, &added).await?;
    }
    let mut tx = auth.begin(&s).await?;
    let r = roles::update(&mut tx, &r, &req).await?;
    tx.commit().await?;
    Ok(Json(r))
}

async fn remove(State(s): State<AppState>, auth: Auth, Path(id): Path<RoleId>) -> Result<StatusCode, ApiError> {
    let r = load(&s, &auth, id).await?;
    auth.require(&s, &r.scope(), "can_manage").await?;
    let mut tx = auth.begin(&s).await?;
    roles::delete(&mut tx, &r).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn assignees(State(s): State<AppState>, auth: Auth, Path(id): Path<RoleId>) -> Result<Json<Value>, ApiError> {
    load(&s, &auth, id).await?;
    Ok(Json(json!({"assignees": roles::assignees(&s.db, auth.tenancy.tenant_id, id).await?})))
}

#[derive(Deserialize)]
struct AssignReq {
    assignee_id: Zid,
}

async fn assign(State(s): State<AppState>, auth: Auth, Path(id): Path<RoleId>, Json(req): Json<AssignReq>) -> Result<StatusCode, ApiError> {
    let r = load(&s, &auth, id).await?;
    let scope = r.scope();
    auth.require(&s, &scope, "can_manage").await?;
    require_delegable(&s, &auth, &scope, &r.permissions).await?;
    let mut tx = auth.begin(&s).await?;
    roles::assign(&mut tx, &r, req.assignee_id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn unassign(State(s): State<AppState>, auth: Auth, Path((id, assignee)): Path<(RoleId, Zid)>) -> Result<StatusCode, ApiError> {
    let r = load(&s, &auth, id).await?;
    auth.require(&s, &r.scope(), "can_manage").await?;
    let mut tx = auth.begin(&s).await?;
    roles::unassign(&mut tx, &r, assignee).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
