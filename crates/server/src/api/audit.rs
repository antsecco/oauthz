use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use oauthz_authz::ObjectRef;
use oauthz_store::audit::{self, AuditQuery};
use oauthz_zid::OrgId;
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/audit", get(list))
}

/// Tenant admins see all events; org admins may query with `org_id` for
/// their org's events.
async fn list(
    State(s): State<AppState>,
    auth: Auth,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    if !auth
        .can(
            &s,
            &ObjectRef::from_zid(auth.tenancy.tenant_id),
            "can_view_audit",
        )
        .await?
    {
        let org: OrgId = q
            .org_id
            .as_deref()
            .ok_or_else(|| ApiError::forbidden("missing permission can_view_audit on tenant"))?
            .parse()
            .map_err(|_| ApiError::bad_request("invalid org_id"))?;
        auth.require(&s, &ObjectRef::from_zid(org), "can_manage")
            .await?;
    }
    let events = audit::query(&s.db, auth.tenancy.tenant_id, &q).await?;
    let next = events.last().map(|e| e.seq);
    Ok(Json(json!({"events": events, "next_before_seq": next})))
}
