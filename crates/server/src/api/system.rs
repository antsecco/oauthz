//! System API: tenant management, restricted to super admins.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use oauthz_authz::{ObjectRef, Tuple};
use oauthz_domain::{Principal, Tenant};
use oauthz_store::principals::{NewPat, create_pat, create_service_account};
use oauthz_store::tuples::write_tuples;
use oauthz_store::{Event, EventType, tenants};
use oauthz_zid::TenantId;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/tenants", get(list).post(create)).route("/tenants/{id}", get(get_one).patch(update).delete(remove))
}

#[derive(Deserialize)]
struct CreateTenant {
    slug: String,
    name: String,
    /// Create a `tenant-admin` service account and return a token for it.
    #[serde(default = "yes")]
    create_admin: bool,
}

fn yes() -> bool {
    true
}

async fn create(State(s): State<AppState>, auth: Auth, Json(req): Json<CreateTenant>) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.forbid_impersonation("managing tenants")?;
    auth.require_super_admin(&s).await?;
    let mut tx = auth.begin(&s).await?;
    let tenant = tenants::create(&mut tx, &req.slug, &req.name).await?;
    let mut admin = Value::Null;
    if req.create_admin {
        tx.set_tenant(tenant.id);
        let sa = create_service_account(&mut tx, None, "tenant-admin", Some("Initial tenant administrator")).await?;
        let grant = Tuple::new(ObjectRef::from_zid(tenant.id), "admin", ObjectRef::from_zid(sa.id));
        write_tuples(tx.conn(), &tenant.id.to_string(), std::slice::from_ref(&grant), &[]).await?;
        tx.record(Event::new(EventType::AuthzTuplesWritten).data(json!({"writes": [grant]})));
        let (pat, secret) =
            create_pat(&mut tx, NewPat { owner: Principal::ServiceAccount(sa.id), name: "initial", scopes: vec![], org_id: None, expires_at: None }).await?;
        admin = json!({"service_account_id": sa.id, "token_id": pat.id, "token": secret.plaintext});
    }
    tx.commit().await?;
    s.caches.tenancy.clear();
    Ok((StatusCode::CREATED, Json(json!({"tenant": with_urls(&s, &tenant), "admin": admin}))))
}

fn with_urls(s: &AppState, t: &Tenant) -> Value {
    let u = &s.config.public_url;
    let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
    let mut v = serde_json::to_value(t).unwrap_or_default();
    let url = if t.is_default { u.as_str().trim_end_matches('/').to_owned() } else { format!("{}://{}.{}{port}", u.scheme(), t.slug, s.config.base_domain()) };
    v["url"] = json!(url);
    v
}

async fn list(State(s): State<AppState>, auth: Auth, Query(page): Query<super::Page>) -> Result<Json<Value>, ApiError> {
    // Platform support (impersonators) need the list to pick a tenant.
    if !crate::impersonation::platform_impersonator(&s, &auth).await? {
        auth.require_super_admin(&s).await?;
    }
    let (ts, next) = page.plain(tenants::list(&s.db, page.keyset()).await?, |t| t.id.to_string());
    Ok(Json(json!({"tenants": ts.iter().map(|t| with_urls(&s, t)).collect::<Vec<_>>(), "next": next})))
}

async fn get_one(State(s): State<AppState>, auth: Auth, Path(id): Path<TenantId>) -> Result<Json<Value>, ApiError> {
    auth.require_super_admin(&s).await?;
    Ok(Json(with_urls(&s, &tenants::get(&s.db, id).await?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateTenant {
    name: Option<String>,
    branding: Option<oauthz_domain::Branding>,
}

async fn update(State(s): State<AppState>, auth: Auth, Path(id): Path<TenantId>, Json(req): Json<UpdateTenant>) -> Result<Json<Value>, ApiError> {
    auth.forbid_impersonation("managing tenants")?;
    auth.require_super_admin(&s).await?;
    if let Some(b) = &req.branding {
        b.validate().map_err(ApiError::bad_request)?;
    }
    let mut tx = auth.begin(&s).await?;
    let t = tenants::update(&mut tx, id, req.name.as_deref(), req.branding.as_ref()).await?;
    tx.commit().await?;
    s.caches.tenancy.clear();
    Ok(Json(with_urls(&s, &t)))
}

#[derive(Deserialize)]
struct DeleteQuery {
    /// Must repeat the tenant's slug: deletion is irreversible.
    confirm: String,
}

async fn remove(
    State(s): State<AppState>,
    auth: Auth,
    Path(id): Path<TenantId>,
    axum::extract::Query(q): axum::extract::Query<DeleteQuery>,
) -> Result<StatusCode, ApiError> {
    auth.forbid_impersonation("managing tenants")?;
    auth.require_super_admin(&s).await?;
    let t = tenants::get(&s.db, id).await?;
    if q.confirm != t.slug {
        return Err(ApiError::bad_request("pass ?confirm=<tenant slug> to delete a tenant"));
    }
    let mut tx = auth.begin(&s).await?;
    tenants::delete(&mut tx, id).await?;
    tx.commit().await?;
    s.caches.tenancy.clear();
    Ok(StatusCode::NO_CONTENT)
}
