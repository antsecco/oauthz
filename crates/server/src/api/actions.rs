//! Actions v2 management API.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use oauthz_store::EventType;
use oauthz_store::actions::{self, FUNCTIONS, NewTarget};
use oauthz_zid::TargetId;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/actions/events", get(catalog))
        .route("/actions/targets", get(list_targets).post(create_target))
        .route(
            "/actions/targets/{id}",
            get(get_target).delete(delete_target),
        )
        .route("/actions/targets/{id}/deliveries", get(deliveries))
        .route(
            "/actions/executions",
            get(list_executions).put(set_execution),
        )
}

/// Everything that can be used in an execution condition.
async fn catalog() -> Json<Value> {
    Json(json!({
        "events": EventType::ALL.iter().map(|e| json!({"type": e.as_str(), "description": e.description()})).collect::<Vec<_>>(),
        "functions": FUNCTIONS,
        "condition_syntax": [
            "event:*", "event:<group>.*", "event:<type>",
            "function:<name>",
            "request:*", "request:<service>.*", "request:<operation>",
            "response:*", "response:<service>.*", "response:<operation>"
        ],
    }))
}

async fn create_target(
    State(s): State<AppState>,
    auth: Auth,
    Json(req): Json<NewTarget>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    let mut tx = auth.begin(&s).await?;
    let (target, key) = actions::create_target(&mut tx, &s.sealer, &req).await?;
    tx.commit().await?;
    let mut v = serde_json::to_value(target).unwrap_or_default();
    v["signing_key"] = json!(key);
    Ok((StatusCode::CREATED, Json(v)))
}

async fn list_targets(State(s): State<AppState>, auth: Auth) -> Result<Json<Value>, ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    Ok(Json(
        json!({"targets": actions::list_targets(&s.db, auth.tenancy.tenant_id).await?}),
    ))
}

async fn get_target(
    State(s): State<AppState>,
    auth: Auth,
    Path(id): Path<TargetId>,
) -> Result<Json<Value>, ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    Ok(Json(
        serde_json::to_value(actions::get_target(&s.db, auth.tenancy.tenant_id, id).await?)
            .unwrap_or_default(),
    ))
}

async fn delete_target(
    State(s): State<AppState>,
    auth: Auth,
    Path(id): Path<TargetId>,
) -> Result<StatusCode, ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    let mut tx = auth.begin(&s).await?;
    actions::delete_target(&mut tx, id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn deliveries(
    State(s): State<AppState>,
    auth: Auth,
    Path(id): Path<TargetId>,
) -> Result<Json<Value>, ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    Ok(Json(
        json!({"deliveries": actions::list_deliveries(&s.db, auth.tenancy.tenant_id, id, 100).await?}),
    ))
}

async fn list_executions(State(s): State<AppState>, auth: Auth) -> Result<Json<Value>, ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    Ok(Json(
        json!({"executions": actions::list_executions(&s.db, auth.tenancy.tenant_id).await?}),
    ))
}

#[derive(Deserialize)]
struct SetExecution {
    condition: String,
    /// Ordered. Empty removes the execution.
    target_ids: Vec<TargetId>,
}

async fn set_execution(
    State(s): State<AppState>,
    auth: Auth,
    Json(req): Json<SetExecution>,
) -> Result<StatusCode, ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    let mut tx = auth.begin(&s).await?;
    actions::set_execution(&mut tx, &req.condition, &req.target_ids).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
