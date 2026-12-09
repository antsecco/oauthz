//! Sign-in analytics for the tenant console, from the audit log.

use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use oauthz_authz::ObjectRef;
use oauthz_store::analytics::{self, SignInStats};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/analytics/sign-ins", get(sign_ins))
}

#[derive(serde::Deserialize)]
struct Window {
    /// Calendar days (UTC), today included: 1 to 366, default 30.
    days: Option<String>,
}

/// Success and failure counts, MFA adoption, the method mix, failure
/// reasons and the daily trend. Tenant-wide only, for those who may read
/// the audit log: failed attempts carry no org.
async fn sign_ins(State(s): State<AppState>, auth: Auth, Query(w): Query<Window>) -> Result<Json<SignInStats>, ApiError> {
    auth.require(&s, &ObjectRef::from_zid(auth.tenancy.tenant_id), "can_view_audit").await?;
    let days = match w.days.as_deref() {
        None => 30,
        Some(d) => d.parse::<i32>().ok().filter(|d| (1..=366).contains(d)).ok_or_else(|| ApiError::bad_request("days must be between 1 and 366"))?,
    };
    Ok(Json(analytics::sign_ins(&s.db, auth.tenancy.tenant_id, days).await?))
}
