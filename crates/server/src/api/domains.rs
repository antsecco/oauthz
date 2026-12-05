//! Custom domains for tenants and orgs, verified by DNS TXT record.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use oauthz_authz::ObjectRef;
use oauthz_domain::CustomDomain;
use oauthz_store::domains;
use oauthz_zid::{DomainId, OrgId};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/domains", get(list).post(create))
        .route("/domains/{id}", get(get_one).delete(delete))
        .route("/domains/{id}/verify", post(verify))
}

fn render(d: &CustomDomain) -> Value {
    let mut v = serde_json::to_value(d).unwrap_or_default();
    v["verification"] = json!({
        "type": "dns_txt",
        "name": d.challenge_record_name(),
        "value": d.verification_token,
    });
    v
}

/// Domains bound to an org are managed by that org's admins; tenant-level
/// domains by tenant admins.
async fn require_manage(s: &AppState, auth: &Auth, org: Option<OrgId>) -> Result<(), ApiError> {
    match org {
        Some(o) => auth.require(s, &ObjectRef::from_zid(o), "can_manage").await,
        None => auth.require_tenant(s, "can_manage").await,
    }
}

#[derive(Deserialize)]
struct CreateDomain {
    hostname: String,
    org_id: Option<OrgId>,
}

async fn create(
    State(s): State<AppState>,
    auth: Auth,
    Json(req): Json<CreateDomain>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_manage(&s, &auth, req.org_id).await?;
    let mut tx = auth.begin(&s).await?;
    let d = domains::add(&mut tx, req.org_id, &req.hostname, &s.config.base_domain()).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(render(&d))))
}

#[derive(Deserialize)]
struct ListQuery {
    org_id: Option<OrgId>,
}

async fn list(
    State(s): State<AppState>,
    auth: Auth,
    Query(q): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    require_manage(&s, &auth, q.org_id).await?;
    let ds = domains::list(&s.db, auth.tenancy.tenant_id, q.org_id).await?;
    Ok(Json(
        json!({"domains": ds.iter().map(render).collect::<Vec<_>>()}),
    ))
}

async fn load(s: &AppState, auth: &Auth, id: DomainId) -> Result<CustomDomain, ApiError> {
    let d = domains::get(&s.db, auth.tenancy.tenant_id, id).await?;
    require_manage(s, auth, d.org_id).await?;
    Ok(d)
}

async fn get_one(
    State(s): State<AppState>,
    auth: Auth,
    Path(id): Path<DomainId>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(render(&load(&s, &auth, id).await?)))
}

async fn verify(
    State(s): State<AppState>,
    auth: Auth,
    Path(id): Path<DomainId>,
) -> Result<Json<Value>, ApiError> {
    let d = load(&s, &auth, id).await?;
    let (ok, detail) = match s.dns.lookup_txt(&d.challenge_record_name()).await {
        Ok(values) if values.iter().any(|v| v.trim() == d.verification_token) => {
            (true, "TXT record matched".to_owned())
        }
        Ok(values) if values.is_empty() => (
            false,
            format!("no TXT record found at {}", d.challenge_record_name()),
        ),
        Ok(_) => (
            false,
            "TXT record present but value does not match".to_owned(),
        ),
        Err(e) => (false, format!("DNS lookup failed: {e}")),
    };
    let mut tx = auth.begin(&s).await?;
    let d = domains::set_verification(&mut tx, &d, ok, &detail).await?;
    tx.commit().await?;
    let mut v = render(&d);
    v["detail"] = json!(detail);
    Ok(Json(v))
}

async fn delete(
    State(s): State<AppState>,
    auth: Auth,
    Path(id): Path<DomainId>,
) -> Result<StatusCode, ApiError> {
    let d = load(&s, &auth, id).await?;
    let mut tx = auth.begin(&s).await?;
    domains::delete(&mut tx, &d).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
