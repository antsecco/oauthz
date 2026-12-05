//! Authorization API: check permissions and manage relationship tuples.

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use oauthz_authz::{ObjectRef, SubjectRef, Tuple};
use oauthz_store::tuples::write_tuples;
use oauthz_store::{Event, EventType};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/authz/check", post(check)).route("/authz/tuples", post(write))
}

#[derive(Deserialize)]
struct CheckReq {
    object: ObjectRef,
    relation: String,
    /// Defaults to the caller. Checking another subject requires tenant admin.
    subject: Option<SubjectRef>,
}

async fn check(State(s): State<AppState>, auth: Auth, Json(req): Json<CheckReq>) -> Result<Json<Value>, ApiError> {
    let subject = match req.subject {
        Some(sub) if sub != auth.subject() => {
            auth.require_tenant(&s, "can_manage").await?;
            sub
        }
        _ => auth.subject(),
    };
    let allowed = s.authz(auth.tenancy.tenant_id).check(&req.object, &req.relation, &subject).await?;
    Ok(Json(json!({"allowed": allowed})))
}

#[derive(Deserialize)]
struct WriteReq {
    #[serde(default)]
    writes: Vec<Tuple>,
    #[serde(default)]
    deletes: Vec<Tuple>,
}

async fn write(State(s): State<AppState>, auth: Auth, Json(req): Json<WriteReq>) -> Result<Json<Value>, ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    if req.writes.is_empty() && req.deletes.is_empty() {
        return Err(ApiError::bad_request("nothing to write"));
    }
    if req.writes.len() + req.deletes.len() > 1000 {
        return Err(ApiError::bad_request("at most 1000 tuples per request"));
    }
    if req.writes.iter().chain(&req.deletes).any(|t| t.object.object_type == "system") {
        return Err(ApiError::forbidden("system relationships cannot be changed through this API"));
    }
    // Custom roles keep their grants and assignments in step with their
    // definition; change them through /roles.
    if req.writes.iter().chain(&req.deletes).any(|t| t.object.object_type == "role" || t.subject.object.object_type == "role") {
        return Err(ApiError::bad_request("custom role grants and assignments are managed through /api/v1/roles"));
    }
    if auth.impersonation.is_some() && req.writes.iter().chain(&req.deletes).any(|t| t.relation == "impersonator") {
        return Err(ApiError::forbidden("impersonation grants cannot be changed while impersonating"));
    }
    let engine = s.authz(auth.tenancy.tenant_id);
    for t in &req.writes {
        engine.validate_tuple(t)?;
    }
    let mut tx = auth.begin(&s).await?;
    write_tuples(tx.conn(), &auth.tenancy.tenant_id.to_string(), &req.writes, &req.deletes).await?;
    tx.record(Event::new(EventType::AuthzTuplesWritten).data(json!({"writes": req.writes, "deletes": req.deletes})));
    tx.commit().await?;
    Ok(Json(json!({"written": req.writes.len(), "deleted": req.deletes.len()})))
}
