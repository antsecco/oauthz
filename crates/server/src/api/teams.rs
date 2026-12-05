//! Teams and their members.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use oauthz_authz::ObjectRef;
use oauthz_store::teams::{self, NewTeam, TeamPatch};
use oauthz_zid::{OrgId, TeamId, Zid};
use serde::Deserialize;
use serde_json::{Value, json};

use super::members::principal;
use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/teams", get(list).post(create))
        .route("/teams/{id}", get(get_one).patch(update).delete(remove))
        .route("/teams/{id}/members", get(members).post(add_member))
        .route("/teams/{id}/members/{principal}", delete(remove_member))
}

#[derive(Deserialize)]
struct CreateTeam {
    org_id: OrgId,
    slug: String,
    name: String,
    description: Option<String>,
}

async fn create(State(s): State<AppState>, auth: Auth, Json(req): Json<CreateTeam>) -> Result<(StatusCode, Json<teams::Team>), ApiError> {
    auth.require(&s, &ObjectRef::from_zid(req.org_id), "can_manage").await?;
    let mut tx = auth.begin(&s).await?;
    let t =
        teams::create(&mut tx, NewTeam { org_id: req.org_id, slug: &req.slug, name: &req.name, description: req.description.as_deref(), external_id: None })
            .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(t)))
}

#[derive(Deserialize)]
struct ListQuery {
    org_id: Option<OrgId>,
    q: Option<String>,
    #[serde(flatten)]
    page: super::Page,
}

async fn list(State(s): State<AppState>, auth: Auth, Query(q): Query<ListQuery>) -> Result<Json<Value>, ApiError> {
    // Visibility follows the team's org: decide once per org.
    let mut seen = std::collections::HashMap::new();
    let mut p = q.page.pager();
    while p.more() {
        let rows = teams::list(&s.db, auth.tenancy.tenant_id, q.org_id, q.q.as_deref(), p.keyset()).await?;
        let n = rows.len();
        for t in rows {
            let visible = match seen.get(&t.org_id) {
                Some(v) => *v,
                None => {
                    let v = auth.can(&s, &ObjectRef::from_zid(t.org_id), "can_view").await?;
                    seen.insert(t.org_id, v);
                    v
                }
            };
            if !p.push(t.id.to_string(), t, visible) {
                break;
            }
        }
        p.fetched(n);
    }
    let (out, next) = p.finish();
    Ok(Json(json!({"teams": out, "next": next})))
}

async fn get_one(State(s): State<AppState>, auth: Auth, Path(id): Path<TeamId>) -> Result<Json<teams::Team>, ApiError> {
    let t = teams::get(&s.db, auth.tenancy.tenant_id, id).await?;
    auth.require(&s, &ObjectRef::from_zid(t.org_id), "can_view").await?;
    Ok(Json(t))
}

async fn update(State(s): State<AppState>, auth: Auth, Path(id): Path<TeamId>, Json(req): Json<TeamPatch>) -> Result<Json<teams::Team>, ApiError> {
    teams::get(&s.db, auth.tenancy.tenant_id, id).await?;
    auth.require(&s, &ObjectRef::from_zid(id), "can_manage").await?;
    let mut tx = auth.begin(&s).await?;
    let t = teams::update(&mut tx, id, &req).await?;
    tx.commit().await?;
    Ok(Json(t))
}

async fn remove(State(s): State<AppState>, auth: Auth, Path(id): Path<TeamId>) -> Result<StatusCode, ApiError> {
    let t = teams::get(&s.db, auth.tenancy.tenant_id, id).await?;
    auth.require(&s, &ObjectRef::from_zid(t.org_id), "can_manage").await?;
    let mut tx = auth.begin(&s).await?;
    teams::delete(&mut tx, id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn members(State(s): State<AppState>, auth: Auth, Path(id): Path<TeamId>) -> Result<Json<Value>, ApiError> {
    let t = teams::get(&s.db, auth.tenancy.tenant_id, id).await?;
    auth.require(&s, &ObjectRef::from_zid(t.org_id), "can_view").await?;
    Ok(Json(json!({"members": teams::members(&s.db, auth.tenancy.tenant_id, id).await?})))
}

#[derive(Deserialize)]
struct AddMember {
    principal_id: Zid,
    #[serde(default = "member")]
    role: String,
}

fn member() -> String {
    "member".into()
}

async fn add_member(State(s): State<AppState>, auth: Auth, Path(id): Path<TeamId>, Json(req): Json<AddMember>) -> Result<StatusCode, ApiError> {
    let t = teams::get(&s.db, auth.tenancy.tenant_id, id).await?;
    // Maintainers manage members; making someone a maintainer needs org admin.
    let (obj, rel) = if req.role == "maintainer" { (ObjectRef::from_zid(t.org_id), "can_manage") } else { (ObjectRef::from_zid(id), "can_manage") };
    auth.require(&s, &obj, rel).await?;
    let p = principal(req.principal_id)?;
    // Only principals of this tenant can join.
    let table = match p {
        oauthz_domain::Principal::User(_) => "users",
        oauthz_domain::Principal::ServiceAccount(_) => "service_accounts",
    };
    let exists: Option<(i32,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT 1 FROM {table} WHERE id = $1 AND tenant_id = $2")))
        .bind(req.principal_id.to_string())
        .bind(auth.tenancy.tenant_id.to_string())
        .fetch_optional(&s.db)
        .await?;
    if exists.is_none() {
        return Err(ApiError::not_found("principal not found"));
    }
    let mut tx = auth.begin(&s).await?;
    teams::add_member(&mut tx, &t, p, &req.role).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_member(State(s): State<AppState>, auth: Auth, Path((id, pid)): Path<(TeamId, Zid)>) -> Result<StatusCode, ApiError> {
    let t = teams::get(&s.db, auth.tenancy.tenant_id, id).await?;
    auth.require(&s, &ObjectRef::from_zid(id), "can_manage").await?;
    let mut tx = auth.begin(&s).await?;
    teams::remove_member(&mut tx, &t, principal(pid)?).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
