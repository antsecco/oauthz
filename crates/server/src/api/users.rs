//! Users of the tenant.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Json, Router};
use oauthz_domain::User;
use oauthz_store::users::{self, NewUser};
use oauthz_zid::UserId;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/users", get(list).post(create))
        .route("/users/{id}", get(get_one))
        .route("/users/{id}/password", put(set_password))
}

#[derive(Deserialize)]
struct CreateUser {
    #[serde(flatten)]
    user: NewUser,
    password: Option<String>,
}

async fn hash_password(password: String) -> Result<String, ApiError> {
    oauthz_authn::password::check_policy(&password).map_err(|e| ApiError::bad_request(e.to_string()))?;
    tokio::task::spawn_blocking(move || oauthz_authn::password::hash(&password))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))
}

async fn create(State(s): State<AppState>, auth: Auth, Json(req): Json<CreateUser>) -> Result<(StatusCode, Json<User>), ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    let phc = match req.password {
        Some(p) => Some(hash_password(p).await?),
        None => None,
    };
    let mut tx = auth.begin(&s).await?;
    let user = users::create(&mut tx, &req.user, phc.as_deref()).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(user)))
}

#[derive(Deserialize)]
struct SetPassword {
    password: String,
}

async fn set_password(
    State(s): State<AppState>,
    auth: Auth,
    Path(id): Path<UserId>,
    Json(req): Json<SetPassword>,
) -> Result<StatusCode, ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    users::get(&s.db, auth.tenancy.tenant_id, id).await?;
    let phc = hash_password(req.password).await?;
    let mut tx = auth.begin(&s).await?;
    users::set_password(&mut tx, id, &phc).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_one(State(s): State<AppState>, auth: Auth, Path(id): Path<UserId>) -> Result<Json<User>, ApiError> {
    // Users may read themselves; otherwise tenant admins.
    if auth.principal_zid() != id.untyped() {
        auth.require_tenant(&s, "can_manage").await?;
    }
    Ok(Json(users::get(&s.db, auth.tenancy.tenant_id, id).await?))
}

#[derive(Deserialize)]
struct ListQuery {
    limit: Option<i64>,
}

async fn list(State(s): State<AppState>, auth: Auth, Query(q): Query<ListQuery>) -> Result<Json<Value>, ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    let users = users::list(&s.db, auth.tenancy.tenant_id, q.limit.unwrap_or(100)).await?;
    Ok(Json(json!({"users": users})))
}
