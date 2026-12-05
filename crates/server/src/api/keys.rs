//! Token signing keys of the tenant.

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use oauthz_oidc::Alg;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/keys", get(list)).route("/keys/rotate", post(rotate))
}

async fn list(State(s): State<AppState>, auth: Auth) -> Result<Json<Value>, ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    Ok(Json(json!({"keys": oauthz_store::keys::list(&s.db, auth.tenancy.tenant_id).await?})))
}

#[derive(Deserialize)]
struct Rotate {
    alg: Option<String>,
}

async fn rotate(State(s): State<AppState>, auth: Auth, Json(req): Json<Rotate>) -> Result<Json<Value>, ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    let alg = match req.alg.as_deref() {
        None => crate::signing::DEFAULT_ALG,
        Some(a) => Alg::parse(a).ok_or_else(|| ApiError::bad_request("alg must be RS256, ES256 or EdDSA"))?,
    };
    let mut tx = auth.begin(&s).await?;
    let info = crate::signing::rotate(&s, &mut tx, alg).await?;
    tx.commit().await?;
    s.caches.jwks.invalidate(&auth.tenancy.tenant_id);
    Ok(Json(json!(info)))
}
