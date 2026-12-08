//! Service accounts and personal access tokens.

use axum::extract::Query;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use oauthz_authz::ObjectRef;
use oauthz_domain::Principal;
use oauthz_store::principals::{self, NewPat, SaPatch};
use oauthz_zid::{OrgId, PatId, ServiceAccountId};
use serde::Deserialize;
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/service-accounts", get(list_sa).post(create_sa))
        .route("/service-accounts/{id}", get(get_sa).patch(update_sa).delete(delete_sa))
        .route("/service-accounts/{id}/tokens", get(list_tokens).post(create_token))
        .route("/service-accounts/{id}/tokens/{tid}", delete(revoke_token))
        .route("/me/tokens", get(my_tokens).post(create_my_token))
        .route("/me/tokens/{tid}", delete(revoke_my_token))
}

async fn require_scope(s: &AppState, auth: &Auth, org: Option<OrgId>) -> Result<(), ApiError> {
    match org {
        Some(o) => auth.require(s, &ObjectRef::from_zid(o), "can_manage").await,
        None => auth.require_tenant(s, "can_manage").await,
    }
}

#[derive(Deserialize)]
struct CreateSa {
    name: String,
    description: Option<String>,
    org_id: Option<OrgId>,
}

async fn create_sa(State(s): State<AppState>, auth: Auth, Json(req): Json<CreateSa>) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_scope(&s, &auth, req.org_id).await?;
    let mut tx = auth.begin(&s).await?;
    let sa = principals::create_service_account(&mut tx, req.org_id, &req.name, req.description.as_deref()).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(sa).unwrap_or_default())))
}

#[derive(Deserialize)]
struct CreateToken {
    name: String,
    #[serde(default)]
    scopes: Vec<String>,
    /// Restrict the token to this org and its descendants.
    org_id: Option<OrgId>,
    expires_in_days: Option<i64>,
}

/// Scopes must come from the PAT vocabulary (de-duplicated).
fn validated_scopes(scopes: Vec<String>) -> Result<Vec<String>, ApiError> {
    let mut out: Vec<String> = Vec::new();
    for sc in scopes {
        if !crate::auth::PAT_SCOPES.contains(&sc.as_str()) {
            return Err(ApiError::bad_request(format!("unknown scope {sc:?}; use {} (empty: full access)", crate::auth::PAT_SCOPES.join(" or "))));
        }
        if !out.contains(&sc) {
            out.push(sc);
        }
    }
    Ok(out)
}

async fn create_token(
    State(s): State<AppState>,
    auth: Auth,
    Path(id): Path<ServiceAccountId>,
    Json(req): Json<CreateToken>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.forbid_impersonation("creating tokens")?;
    let scopes = validated_scopes(req.scopes)?;
    let sa = principals::get_service_account(&s.db, auth.tenancy.tenant_id, id).await?;
    require_scope(&s, &auth, sa.org_id).await?;
    // An org-owned service account's tokens are confined to that org's subtree.
    let org_id = match (sa.org_id, req.org_id) {
        (Some(owner), Some(requested)) => {
            let o = oauthz_store::orgs::get(&s.db, auth.tenancy.tenant_id, requested).await?;
            if requested != owner && !o.is_descendant_of(owner) {
                return Err(ApiError::bad_request("org_id must be the service account's org or a descendant"));
            }
            Some(requested)
        }
        (Some(owner), None) => Some(owner),
        (None, r) => r,
    };
    let expires_at = match req.expires_in_days {
        Some(d) if (1..=3650).contains(&d) => Some(OffsetDateTime::now_utc() + Duration::days(d)),
        Some(_) => {
            return Err(ApiError::bad_request("expires_in_days must be between 1 and 3650"));
        }
        None => None,
    };
    let mut tx = auth.begin(&s).await?;
    let (pat, secret) =
        principals::create_pat(&mut tx, NewPat { owner: Principal::ServiceAccount(sa.id), name: &req.name, scopes, org_id, expires_at }).await?;
    tx.commit().await?;
    let mut v = serde_json::to_value(pat).unwrap_or_default();
    v["token"] = json!(secret.plaintext);
    Ok((StatusCode::CREATED, Json(v)))
}

#[derive(Deserialize)]
struct ListSa {
    org_id: Option<OrgId>,
    #[serde(flatten)]
    page: super::Page,
}

async fn list_sa(State(s): State<AppState>, auth: Auth, Query(q): Query<ListSa>) -> Result<Json<Value>, ApiError> {
    let tenant_admin = auth.can_tenant(&s, "can_manage").await?;
    let mut seen = std::collections::HashMap::new();
    let mut p = q.page.pager();
    while p.more() {
        let rows = principals::list_service_accounts(&s.db, auth.tenancy.tenant_id, q.org_id.map(Some), p.keyset()).await?;
        let n = rows.len();
        for sa in rows {
            let visible = match sa.org_id {
                _ if tenant_admin => true,
                Some(o) => match seen.get(&o) {
                    Some(v) => *v,
                    None => {
                        let v = auth.can(&s, &ObjectRef::from_zid(o), "can_manage").await?;
                        seen.insert(o, v);
                        v
                    }
                },
                None => false,
            };
            if !p.push(sa.id.to_string(), sa, visible) {
                break;
            }
        }
        p.fetched(n);
    }
    let (out, next) = p.finish();
    Ok(Json(json!({"service_accounts": out, "next": next})))
}

async fn get_sa(State(s): State<AppState>, auth: Auth, Path(id): Path<ServiceAccountId>) -> Result<Json<Value>, ApiError> {
    let sa = principals::get_service_account(&s.db, auth.tenancy.tenant_id, id).await?;
    require_scope(&s, &auth, sa.org_id).await?;
    Ok(Json(serde_json::to_value(sa).unwrap_or_default()))
}

async fn update_sa(State(s): State<AppState>, auth: Auth, Path(id): Path<ServiceAccountId>, Json(req): Json<SaPatch>) -> Result<Json<Value>, ApiError> {
    let sa = principals::get_service_account(&s.db, auth.tenancy.tenant_id, id).await?;
    require_scope(&s, &auth, sa.org_id).await?;
    if auth.principal_zid() == id.untyped() && req.disabled == Some(true) {
        return Err(ApiError::bad_request("a service account cannot disable itself"));
    }
    let mut tx = auth.begin(&s).await?;
    let sa = principals::update_service_account(&mut tx, id, &req).await?;
    tx.commit().await?;
    Ok(Json(serde_json::to_value(sa).unwrap_or_default()))
}

async fn delete_sa(State(s): State<AppState>, auth: Auth, Path(id): Path<ServiceAccountId>) -> Result<StatusCode, ApiError> {
    let sa = principals::get_service_account(&s.db, auth.tenancy.tenant_id, id).await?;
    require_scope(&s, &auth, sa.org_id).await?;
    if auth.principal_zid() == id.untyped() {
        return Err(ApiError::bad_request("a service account cannot delete itself"));
    }
    let mut tx = auth.begin(&s).await?;
    principals::delete_service_account(&mut tx, id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_tokens(State(s): State<AppState>, auth: Auth, Path(id): Path<ServiceAccountId>) -> Result<Json<Value>, ApiError> {
    let sa = principals::get_service_account(&s.db, auth.tenancy.tenant_id, id).await?;
    require_scope(&s, &auth, sa.org_id).await?;
    Ok(Json(json!({"tokens": principals::list_pats(&s.db, auth.tenancy.tenant_id, Principal::ServiceAccount(id)).await?})))
}

async fn revoke_token(State(s): State<AppState>, auth: Auth, Path((id, tid)): Path<(ServiceAccountId, PatId)>) -> Result<StatusCode, ApiError> {
    let sa = principals::get_service_account(&s.db, auth.tenancy.tenant_id, id).await?;
    require_scope(&s, &auth, sa.org_id).await?;
    let mut tx = auth.begin(&s).await?;
    principals::revoke_pat(&mut tx, Principal::ServiceAccount(id), tid).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn my_tokens(State(s): State<AppState>, auth: Auth) -> Result<Json<Value>, ApiError> {
    Ok(Json(json!({"tokens": principals::list_pats(&s.db, auth.tenancy.tenant_id, auth.principal()).await?})))
}

/// Users mint their own PATs (for CLIs and scripts). A PAT can never
/// create another PAT, and creation needs a recent sign-in.
async fn create_my_token(State(s): State<AppState>, auth: Auth, Json(req): Json<CreateToken>) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.forbid_impersonation("creating tokens")?;
    let scopes = validated_scopes(req.scopes)?;
    let uid = auth.user_id()?;
    if matches!(auth.cred, crate::auth::Credential::Pat(_)) {
        return Err(ApiError::forbidden("a personal access token cannot create tokens"));
    }
    super::me::require_recent_auth(&s, &auth).await?;
    if let Some(o) = req.org_id {
        // `require` also checks the org's sign-in policy against this
        // session: an org-scoped token is how a PAT meets SSO/MFA rules.
        auth.require(&s, &ObjectRef::from_zid(o), "can_view").await?;
    }
    let expires_at = match req.expires_in_days.unwrap_or(90) {
        d @ 1..=365 => Some(OffsetDateTime::now_utc() + Duration::days(d)),
        _ => return Err(ApiError::bad_request("expires_in_days must be between 1 and 365")),
    };
    let mut tx = auth.begin(&s).await?;
    let (pat, secret) =
        principals::create_pat(&mut tx, NewPat { owner: Principal::User(uid), name: &req.name, scopes, org_id: req.org_id, expires_at }).await?;
    tx.commit().await?;
    let mut v = serde_json::to_value(pat).unwrap_or_default();
    v["token"] = json!(secret.plaintext);
    Ok((StatusCode::CREATED, Json(v)))
}

async fn revoke_my_token(State(s): State<AppState>, auth: Auth, Path(tid): Path<PatId>) -> Result<StatusCode, ApiError> {
    let mut tx = auth.begin(&s).await?;
    principals::revoke_pat(&mut tx, auth.principal(), tid).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::validated_scopes;

    #[test]
    fn scopes_are_known_and_listed_once() {
        let v = |s: &[&str]| validated_scopes(s.iter().map(|x| (*x).to_owned()).collect());
        assert_eq!(v(&["write", "read", "write"]).unwrap(), ["write", "read"]);
        assert!(v(&[]).unwrap().is_empty());
        assert!(v(&["admin"]).is_err());
    }
}
