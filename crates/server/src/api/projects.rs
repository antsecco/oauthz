//! Projects and their OAuth applications.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use oauthz_authz::ObjectRef;
use oauthz_domain::AppType;
use oauthz_store::apps::{self, NewApp};
use oauthz_store::projects;
use oauthz_zid::{AppId, OrgId, ProjectId};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/projects", get(list_projects).post(create_project))
        .route("/projects/{id}", get(get_project))
        .route("/projects/{id}/apps", get(list_apps).post(create_app))
        .route("/apps/{id}", get(get_app))
        .route("/apps/{id}/secret", post(rotate_secret))
}

#[derive(Deserialize)]
struct CreateProject {
    org_id: OrgId,
    slug: String,
    name: String,
}

async fn create_project(
    State(s): State<AppState>,
    auth: Auth,
    Json(req): Json<CreateProject>,
) -> Result<(StatusCode, Json<projects::Project>), ApiError> {
    auth.require(&s, &ObjectRef::from_zid(req.org_id), "can_manage").await?;
    let mut tx = auth.begin(&s).await?;
    let p = projects::create(&mut tx, req.org_id, &req.slug, &req.name).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(p)))
}

async fn get_project(State(s): State<AppState>, auth: Auth, Path(id): Path<ProjectId>) -> Result<Json<projects::Project>, ApiError> {
    let p = projects::get(&s.db, auth.tenancy.tenant_id, id).await?;
    auth.require(&s, &ObjectRef::from_zid(id), "can_view").await?;
    Ok(Json(p))
}

#[derive(Deserialize)]
struct ListProjects {
    org_id: Option<OrgId>,
}

async fn list_projects(State(s): State<AppState>, auth: Auth, Query(q): Query<ListProjects>) -> Result<Json<Value>, ApiError> {
    let mut out = Vec::new();
    for p in projects::list(&s.db, auth.tenancy.tenant_id, q.org_id).await? {
        if auth.can(&s, &ObjectRef::from_zid(p.id), "can_view").await? {
            out.push(p);
        }
    }
    Ok(Json(json!({"projects": out})))
}

#[derive(Deserialize)]
struct CreateApp {
    name: String,
    app_type: AppType,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    allowed_scopes: Vec<String>,
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    allowed_orgs: Vec<OrgId>,
}

/// Plain-http `localhost` redirects are allowed only when the deployment
/// itself runs on plain http (development).
fn dev_mode(s: &AppState) -> bool {
    s.config.public_url.scheme() == "http"
}

async fn create_app(
    State(s): State<AppState>,
    auth: Auth,
    Path(project_id): Path<ProjectId>,
    Json(req): Json<CreateApp>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.require(&s, &ObjectRef::from_zid(project_id), "can_edit").await?;
    for uri in req.redirect_uris.iter().chain(&req.post_logout_redirect_uris) {
        oauthz_oidc::redirect::validate_registration(uri, dev_mode(&s)).map_err(ApiError::bad_request)?;
    }
    for scope in &req.allowed_scopes {
        oauthz_oidc::scope::parse(scope).map_err(ApiError::bad_request)?;
    }
    let mut tx = auth.begin(&s).await?;
    let (app, secret) = apps::create(
        &mut tx,
        NewApp {
            project_id,
            name: req.name,
            app_type: req.app_type,
            redirect_uris: req.redirect_uris,
            post_logout_redirect_uris: req.post_logout_redirect_uris,
            allowed_scopes: req.allowed_scopes,
            grant_types: req.grant_types,
            allowed_orgs: req.allowed_orgs,
        },
    )
    .await?;
    tx.commit().await?;
    let mut v = render(&app);
    if let Some(secret) = secret {
        // Shown exactly once.
        v["client_secret"] = json!(secret);
    }
    Ok((StatusCode::CREATED, Json(v)))
}

fn render(app: &oauthz_domain::App) -> Value {
    let mut v = serde_json::to_value(app).unwrap_or_default();
    v["client_id"] = json!(app.id.to_string());
    v["confidential"] = json!(apps::is_confidential(app.app_type));
    v
}

async fn list_apps(State(s): State<AppState>, auth: Auth, Path(project_id): Path<ProjectId>) -> Result<Json<Value>, ApiError> {
    auth.require(&s, &ObjectRef::from_zid(project_id), "can_view").await?;
    let apps = apps::list(&s.db, auth.tenancy.tenant_id, Some(project_id)).await?;
    Ok(Json(json!({"apps": apps.iter().map(render).collect::<Vec<_>>()})))
}

async fn get_app(State(s): State<AppState>, auth: Auth, Path(id): Path<AppId>) -> Result<Json<Value>, ApiError> {
    let a = apps::get(&s.db, auth.tenancy.tenant_id, id).await?;
    auth.require(&s, &ObjectRef::from_zid(id), "viewer").await?;
    Ok(Json(render(&a.app)))
}

async fn rotate_secret(State(s): State<AppState>, auth: Auth, Path(id): Path<AppId>) -> Result<Json<Value>, ApiError> {
    apps::get(&s.db, auth.tenancy.tenant_id, id).await?;
    auth.require(&s, &ObjectRef::from_zid(id), "admin").await?;
    let mut tx = auth.begin(&s).await?;
    let secret = apps::rotate_secret(&mut tx, id).await?;
    tx.commit().await?;
    Ok(Json(json!({"client_id": id.to_string(), "client_secret": secret})))
}
