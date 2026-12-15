//! Projects and their OAuth applications.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use oauthz_authz::ObjectRef;
use oauthz_domain::AppType;
use oauthz_store::apps::{self, AppPatch, NewApp, Owner};
use oauthz_store::projects;
use oauthz_zid::{AppId, OrgId, ProjectId, UserId};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/projects", get(list_projects).post(create_project))
        .route("/projects/{id}", get(get_project).patch(update_project).delete(delete_project))
        .route("/projects/{id}/apps", get(list_apps).post(create_app))
        .route("/projects/{id}/members", get(list_project_members))
        .route("/projects/{id}/members/{user}", put(set_project_member).delete(remove_project_member))
        .route("/apps", get(list_all_apps).post(create_tenant_app))
        .route("/orgs/{id}/apps", post(create_org_app))
        .route("/apps/{id}", get(get_app).patch(update_app).delete(delete_app))
        .route("/apps/{id}/secret", post(rotate_secret))
}

async fn list_project_members(
    State(s): State<AppState>,
    auth: Auth,
    Path(id): Path<ProjectId>,
    Query(page): Query<super::Page>,
) -> Result<Json<Value>, ApiError> {
    auth.require(&s, &ObjectRef::from_zid(id), "can_manage").await?;
    let rows = projects::user_grants(&s.db, auth.tenancy.tenant_id, id, page.keyset()).await?;
    let (members, next) = page.plain(rows, |row| row.user_id.clone());
    Ok(Json(json!({"members": members, "next": next})))
}

#[derive(Deserialize)]
struct SetProjectMember {
    role: String,
}

async fn set_project_member(
    State(s): State<AppState>,
    auth: Auth,
    Path((id, user)): Path<(ProjectId, UserId)>,
    Json(req): Json<SetProjectMember>,
) -> Result<StatusCode, ApiError> {
    change_project_member(&s, &auth, id, user, Some(&req.role)).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_project_member(State(s): State<AppState>, auth: Auth, Path((id, user)): Path<(ProjectId, UserId)>) -> Result<StatusCode, ApiError> {
    change_project_member(&s, &auth, id, user, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn change_project_member(s: &AppState, auth: &Auth, id: ProjectId, user: UserId, role: Option<&str>) -> Result<(), ApiError> {
    auth.require(s, &ObjectRef::from_zid(id), "can_manage").await?;
    auth.forbid_impersonation("changing project access")?;
    let mut tx = auth.begin(s).await?;
    projects::set_user_grant(&mut tx, id, user, role).await?;
    tx.commit().await?;
    Ok(())
}

#[derive(Deserialize)]
struct CreateProject {
    org_id: OrgId,
    slug: String,
    name: String,
}

async fn create_project(State(s): State<AppState>, auth: Auth, Json(req): Json<CreateProject>) -> Result<(StatusCode, Json<projects::Project>), ApiError> {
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
    #[serde(flatten)]
    page: super::Page,
}

async fn list_projects(State(s): State<AppState>, auth: Auth, Query(q): Query<ListProjects>) -> Result<Json<Value>, ApiError> {
    let mut pager = q.page.pager();
    while pager.more() {
        let rows = projects::list(&s.db, auth.tenancy.tenant_id, q.org_id, pager.keyset()).await?;
        let n = rows.len();
        for p in rows {
            let visible = auth.can(&s, &ObjectRef::from_zid(p.id), "can_view").await?;
            if !pager.push(p.id.to_string(), p, visible) {
                break;
            }
        }
        pager.fetched(n);
    }
    let (out, next) = pager.finish();
    Ok(Json(json!({"projects": out, "next": next})))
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
    #[serde(default)]
    require_consent: bool,
    backchannel_logout_uri: Option<String>,
    frontchannel_logout_uri: Option<String>,
    jwks: Option<Value>,
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    require_dpop: bool,
    #[serde(default)]
    require_par: bool,
    #[serde(default)]
    require_signed_request_object: bool,
    resource_uri: Option<String>,
    #[serde(default)]
    authorization_details_types: Vec<String>,
    description: Option<String>,
    tls_client_auth_subject_dn: Option<String>,
    tls_client_auth_san_dns: Option<String>,
    tls_client_auth_san_uri: Option<String>,
    tls_client_auth_san_ip: Option<String>,
    tls_client_auth_san_email: Option<String>,
    #[serde(default)]
    tls_client_certificate_bound_access_tokens: bool,
    backchannel_token_delivery_mode: Option<String>,
    backchannel_client_notification_endpoint: Option<String>,
    backchannel_user_notification: Option<String>,
}

/// Only tenant administrators may let an app request `oauthz:api`: tokens
/// with it act as the signed-in user on the whole management API.
async fn check_privileged_scopes(s: &AppState, auth: &Auth, scopes: &[String], before: &[String]) -> Result<(), ApiError> {
    let adds_api = scopes.iter().any(|x| x == crate::auth::API_SCOPE) && !before.iter().any(|x| x == crate::auth::API_SCOPE);
    if adds_api && !auth.can_tenant(s, "can_manage").await? {
        return Err(ApiError::forbidden(format!("only tenant administrators may allow the {} scope", crate::auth::API_SCOPE)));
    }
    Ok(())
}

/// Plain-http `localhost` redirects are allowed only when the deployment
/// itself runs on plain http (development).
pub(crate) fn dev_mode(s: &AppState) -> bool {
    s.config.public_url.scheme() == "http"
}

async fn create_app(
    State(s): State<AppState>,
    auth: Auth,
    Path(project_id): Path<ProjectId>,
    Json(req): Json<CreateApp>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    create_owned_app(&s, &auth, Owner::Project(project_id), req).await
}

/// Register an OAuth client directly in this tenant.
async fn create_tenant_app(State(s): State<AppState>, auth: Auth, Json(req): Json<CreateApp>) -> Result<(StatusCode, Json<Value>), ApiError> {
    create_owned_app(&s, &auth, Owner::Tenant, req).await
}

/// Register an OAuth client directly in this organization.
async fn create_org_app(
    State(s): State<AppState>,
    auth: Auth,
    Path(id): Path<OrgId>,
    Json(req): Json<CreateApp>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    create_owned_app(&s, &auth, Owner::Org(id), req).await
}

async fn require_app_manager(s: &AppState, auth: &Auth, owner: Owner) -> Result<(), ApiError> {
    let permission = if matches!(owner, Owner::Project(_)) { "can_edit" } else { "can_manage" };
    auth.require(s, &owner.object(auth.tenancy.tenant_id), permission).await
}

async fn create_owned_app(s: &AppState, auth: &Auth, owner: Owner, req: CreateApp) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_app_manager(s, auth, owner).await?;
    for uri in req.redirect_uris.iter().chain(&req.post_logout_redirect_uris) {
        oauthz_oidc::redirect::validate_registration(uri, dev_mode(s)).map_err(ApiError::bad_request)?;
    }
    auth.forbid_impersonation("creating apps")?;
    for scope in &req.allowed_scopes {
        oauthz_oidc::scope::parse(scope).map_err(ApiError::bad_request)?;
    }
    check_privileged_scopes(s, auth, &req.allowed_scopes, &[]).await?;
    if let Some(u) = &req.backchannel_logout_uri {
        check_logout_uri(s, "backchannel_logout_uri", u)?;
    }
    if let Some(u) = &req.frontchannel_logout_uri {
        check_logout_uri(s, "frontchannel_logout_uri", u)?;
    }
    if let Some(u) = &req.resource_uri {
        check_resource_uri(s, u)?;
    }
    if let Some(u) = &req.backchannel_client_notification_endpoint {
        check_logout_uri(s, "backchannel_client_notification_endpoint", u)?;
    }
    let tls_client_auth = apps::tls_subject([
        req.tls_client_auth_subject_dn,
        req.tls_client_auth_san_dns,
        req.tls_client_auth_san_uri,
        req.tls_client_auth_san_ip,
        req.tls_client_auth_san_email,
    ])?;
    let mut tx = auth.begin(s).await?;
    let (app, secret) = apps::create(
        &mut tx,
        NewApp {
            owner,
            name: req.name,
            app_type: req.app_type,
            redirect_uris: req.redirect_uris,
            post_logout_redirect_uris: req.post_logout_redirect_uris,
            allowed_scopes: req.allowed_scopes,
            grant_types: req.grant_types,
            allowed_orgs: req.allowed_orgs,
            jwks: req.jwks,
            token_endpoint_auth_method: req.token_endpoint_auth_method,
            tls_client_auth,
        },
    )
    .await?;
    let app = if req.require_consent
        || req.require_dpop
        || req.require_par
        || req.require_signed_request_object
        || req.resource_uri.is_some()
        || !req.authorization_details_types.is_empty()
        || req.backchannel_logout_uri.is_some()
        || req.frontchannel_logout_uri.is_some()
        || req.description.is_some()
        || req.tls_client_certificate_bound_access_tokens
        || req.backchannel_token_delivery_mode.is_some()
        || req.backchannel_client_notification_endpoint.is_some()
        || req.backchannel_user_notification.is_some()
    {
        apps::update(
            &mut tx,
            app.id,
            AppPatch {
                require_consent: Some(req.require_consent),
                backchannel_logout_uri: Some(req.backchannel_logout_uri),
                frontchannel_logout_uri: Some(req.frontchannel_logout_uri),
                require_dpop: Some(req.require_dpop),
                require_par: Some(req.require_par),
                require_signed_request_object: Some(req.require_signed_request_object),
                resource_uri: Some(req.resource_uri),
                authorization_details_types: Some(req.authorization_details_types),
                description: Some(req.description),
                tls_client_certificate_bound_access_tokens: Some(req.tls_client_certificate_bound_access_tokens),
                backchannel_token_delivery_mode: Some(req.backchannel_token_delivery_mode),
                backchannel_client_notification_endpoint: Some(req.backchannel_client_notification_endpoint),
                backchannel_user_notification: req.backchannel_user_notification,
                ..Default::default()
            },
        )
        .await?
    } else {
        app
    };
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

async fn list_apps(State(s): State<AppState>, auth: Auth, Path(project_id): Path<ProjectId>, Query(page): Query<super::Page>) -> Result<Json<Value>, ApiError> {
    auth.require(&s, &ObjectRef::from_zid(project_id), "can_view").await?;
    let (apps, next) = page.plain(apps::list(&s.db, auth.tenancy.tenant_id, Some(Owner::Project(project_id)), page.keyset()).await?, |a| a.id.to_string());
    Ok(Json(json!({"apps": apps.iter().map(render).collect::<Vec<_>>(), "next": next})))
}

async fn get_app(State(s): State<AppState>, auth: Auth, Path(id): Path<AppId>) -> Result<Json<Value>, ApiError> {
    let a = apps::get(&s.db, auth.tenancy.tenant_id, id).await?;
    auth.require(&s, &ObjectRef::from_zid(id), "viewer").await?;
    Ok(Json(render(&a.app)))
}

async fn rotate_secret(State(s): State<AppState>, auth: Auth, Path(id): Path<AppId>) -> Result<Json<Value>, ApiError> {
    auth.forbid_impersonation("rotating client secrets")?;
    apps::get(&s.db, auth.tenancy.tenant_id, id).await?;
    auth.require(&s, &ObjectRef::from_zid(id), "admin").await?;
    let mut tx = auth.begin(&s).await?;
    let secret = apps::rotate_secret(&mut tx, id).await?;
    tx.commit().await?;
    Ok(Json(json!({"client_id": id.to_string(), "client_secret": secret})))
}

/// Logout endpoints (back-channel: signed tokens from the server;
/// front-channel: loaded in the user's browser) must be absolute https URLs (plain http only in development) without
/// a fragment.
fn check_logout_uri(s: &AppState, field: &str, u: &str) -> Result<(), ApiError> {
    logout_uri_problem(s, field, u).map_err(ApiError::bad_request)
}

/// The rule behind [`check_logout_uri`], shared with dynamic client registration.
pub(crate) fn logout_uri_problem(s: &AppState, field: &str, u: &str) -> Result<(), String> {
    let url = url::Url::parse(u).map_err(|_| format!("{field} must be an absolute URL"))?;
    let ok_scheme = url.scheme() == "https" || (url.scheme() == "http" && dev_mode(s));
    if !ok_scheme || url.fragment().is_some() || url.host_str().is_none() {
        return Err(format!("{field} must be an https URL without a fragment"));
    }
    Ok(())
}

/// RFC 8707 §2: a resource indicator is an absolute URI without a fragment.
fn check_resource_uri(s: &AppState, u: &str) -> Result<(), ApiError> {
    if u.len() > 2000 {
        return Err(ApiError::bad_request("resource_uri is too long"));
    }
    check_logout_uri(s, "resource_uri", u)
}

#[derive(Deserialize)]
struct UpdateProject {
    name: String,
}

async fn update_project(
    State(s): State<AppState>,
    auth: Auth,
    Path(id): Path<ProjectId>,
    Json(req): Json<UpdateProject>,
) -> Result<Json<projects::Project>, ApiError> {
    projects::get(&s.db, auth.tenancy.tenant_id, id).await?;
    auth.require(&s, &ObjectRef::from_zid(id), "can_manage").await?;
    let mut tx = auth.begin(&s).await?;
    let p = projects::update(&mut tx, id, &req.name).await?;
    tx.commit().await?;
    Ok(Json(p))
}

async fn delete_project(State(s): State<AppState>, auth: Auth, Path(id): Path<ProjectId>) -> Result<StatusCode, ApiError> {
    let p = projects::get(&s.db, auth.tenancy.tenant_id, id).await?;
    // Deleting takes the apps with it: org-level management rights.
    auth.require(&s, &ObjectRef::from_zid(p.org_id), "can_manage").await?;
    let mut tx = auth.begin(&s).await?;
    projects::delete(&mut tx, id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn update_app(State(s): State<AppState>, auth: Auth, Path(id): Path<AppId>, Json(req): Json<AppPatch>) -> Result<Json<Value>, ApiError> {
    let current = apps::get(&s.db, auth.tenancy.tenant_id, id).await?;
    auth.require(&s, &ObjectRef::from_zid(id), "admin").await?;
    if let Some(scopes) = &req.allowed_scopes {
        check_privileged_scopes(&s, &auth, scopes, &current.app.allowed_scopes).await?;
    }
    for uri in req.redirect_uris.iter().flatten().chain(req.post_logout_redirect_uris.iter().flatten()) {
        oauthz_oidc::redirect::validate_registration(uri, dev_mode(&s)).map_err(ApiError::bad_request)?;
    }
    for scope in req.allowed_scopes.iter().flatten() {
        oauthz_oidc::scope::parse(scope).map_err(ApiError::bad_request)?;
    }
    if let Some(Some(u)) = &req.backchannel_logout_uri {
        check_logout_uri(&s, "backchannel_logout_uri", u)?;
    }
    if let Some(Some(u)) = &req.frontchannel_logout_uri {
        check_logout_uri(&s, "frontchannel_logout_uri", u)?;
    }
    if let Some(Some(u)) = &req.resource_uri {
        check_resource_uri(&s, u)?;
    }
    if let Some(Some(u)) = &req.backchannel_client_notification_endpoint {
        check_logout_uri(&s, "backchannel_client_notification_endpoint", u)?;
    }
    let mut tx = auth.begin(&s).await?;
    let app = apps::update(&mut tx, id, req).await?;
    tx.commit().await?;
    Ok(Json(render(&app)))
}

async fn delete_app(State(s): State<AppState>, auth: Auth, Path(id): Path<AppId>) -> Result<StatusCode, ApiError> {
    let a = apps::get(&s.db, auth.tenancy.tenant_id, id).await?;
    require_app_manager(&s, &auth, Owner::of(&a.app)).await?;
    let mut tx = auth.begin(&s).await?;
    apps::delete(&mut tx, id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ListApps {
    org_id: Option<OrgId>,
    scope: Option<AppListScope>,
    #[serde(flatten)]
    page: super::Page,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum AppListScope {
    Tenant,
}

/// List visible clients, optionally filtered to direct tenant or organization ownership.
async fn list_all_apps(State(s): State<AppState>, auth: Auth, Query(query): Query<ListApps>) -> Result<Json<Value>, ApiError> {
    let owner = match (query.scope, query.org_id) {
        (Some(_), Some(_)) => return Err(ApiError::bad_request("choose either scope or org_id")),
        (Some(AppListScope::Tenant), None) => Some(Owner::Tenant),
        (None, org) => org.map(Owner::Org),
    };
    let mut p = query.page.pager();
    while p.more() {
        let rows = apps::list(&s.db, auth.tenancy.tenant_id, owner, p.keyset()).await?;
        let n = rows.len();
        for a in rows {
            let visible = auth.can(&s, &ObjectRef::from_zid(a.id), "viewer").await?;
            if !p.push(a.id.to_string(), a, visible) {
                break;
            }
        }
        p.fetched(n);
    }
    let (apps, next) = p.finish();
    Ok(Json(json!({"apps": apps.iter().map(render).collect::<Vec<_>>(), "next": next})))
}
