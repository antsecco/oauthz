//! Initial access tokens for dynamic client registration
//! (`/api/v1/projects/{id}/registration-tokens`). A token registers apps in
//! its project, so creating, listing and revoking one need `can_edit` there.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use oauthz_authz::ObjectRef;
use oauthz_store::registration;
use oauthz_zid::{ProjectId, RegistrationTokenId};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/projects/{id}/registration-tokens", get(list).post(create)).route("/registration-tokens/{id}", delete(revoke))
}

/// The longest an initial access token may live: one year.
const MAX_LIFETIME_SECS: i64 = 366 * 24 * 3600;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateToken {
    name: String,
    /// Seconds until the token expires; it never does if omitted.
    expires_in: Option<i64>,
    /// Registrations the token allows; unlimited if omitted.
    max_uses: Option<i32>,
}

async fn create(
    State(s): State<AppState>,
    auth: Auth,
    Path(project_id): Path<ProjectId>,
    Json(req): Json<CreateToken>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.forbid_impersonation("creating registration tokens")?;
    auth.require(&s, &ObjectRef::from_zid(project_id), "can_edit").await?;
    if req.expires_in.is_some_and(|e| !(1..=MAX_LIFETIME_SECS).contains(&e)) {
        return Err(ApiError::bad_request(format!("expires_in must be 1 to {MAX_LIFETIME_SECS} seconds")));
    }
    let expires_at = req.expires_in.map(|e| time::OffsetDateTime::now_utc() + time::Duration::seconds(e));
    let mut tx = auth.begin(&s).await?;
    let (t, secret) = registration::create(&mut tx, project_id, &req.name, expires_at, req.max_uses).await?;
    tx.commit().await?;
    let mut v = serde_json::to_value(&t).unwrap_or_default();
    // Shown once.
    v["token"] = json!(secret.plaintext);
    v["registration_endpoint"] = json!(s.config.routes.url(&auth.tenancy.issuer, "register"));
    Ok((StatusCode::CREATED, Json(v)))
}

async fn list(State(s): State<AppState>, auth: Auth, Path(project_id): Path<ProjectId>) -> Result<Json<Value>, ApiError> {
    auth.require(&s, &ObjectRef::from_zid(project_id), "can_edit").await?;
    Ok(Json(json!({
        "registration_tokens": registration::list(&s.db, auth.tenancy.tenant_id, project_id).await?,
        "registration_endpoint": s.config.routes.url(&auth.tenancy.issuer, "register"),
    })))
}

async fn revoke(State(s): State<AppState>, auth: Auth, Path(id): Path<RegistrationTokenId>) -> Result<StatusCode, ApiError> {
    let t = registration::get(&s.db, auth.tenancy.tenant_id, id).await?;
    auth.require(&s, &ObjectRef::from_zid(t.project_id), "can_edit").await?;
    let mut tx = auth.begin(&s).await?;
    registration::revoke(&mut tx, id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
