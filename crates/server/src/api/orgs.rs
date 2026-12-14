use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use oauthz_authz::ObjectRef;
use oauthz_domain::{Branding, DomainStatus, MembershipPolicy, Org};
use oauthz_store::orgs::{self, NewOrg, OrgPatch};
use oauthz_zid::OrgId;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::{Auth, Credential};
use crate::error::ApiError;
use crate::error::Internal as _;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/orgs", get(list).post(create)).route("/orgs/{id}", get(get_one).patch(update).delete(remove))
}

#[derive(Deserialize)]
struct CreateOrg {
    slug: String,
    name: String,
    parent_id: Option<OrgId>,
    #[serde(default)]
    branding: Branding,
    #[serde(default)]
    policy: MembershipPolicy,
}

/// An org with the URLs users can sign in at: its subdomain (root orgs)
/// and verified custom domains.
async fn render(s: &AppState, auth: &Auth, org: &Org) -> Result<Value, ApiError> {
    let mut urls = Vec::new();
    if org.parent_id.is_none() {
        let u = &s.config.public_url;
        let port = crate::tenancy::port_suffix(u);
        urls.push(format!("{}://{}.{}.{}{port}", u.scheme(), org.slug, auth.tenancy.tenant_slug, s.config.base_domain()));
    }
    let domains = oauthz_store::domains::list(&s.db, org.tenant_id, Some(org.id)).await?;
    urls.extend(domains.into_iter().filter(|d| d.status == DomainStatus::Verified).map(|d| format!("https://{}", d.hostname)));
    let mut v = serde_json::to_value(org).internal()?;
    v["urls"] = json!(urls);
    Ok(v)
}

/// Org branding: the tenant's rules, and no custom login page. Users are
/// tenant-wide, so an org's page could collect the password of a user who
/// belongs to other orgs too; only tenant admins choose where users sign in.
fn org_branding_ok(b: &Branding) -> Result<(), ApiError> {
    if b.custom_login_url.is_some() {
        return Err(ApiError::bad_request("custom_login_url can only be set on the tenant"));
    }
    b.validate().map_err(ApiError::bad_request)
}

async fn create(State(s): State<AppState>, auth: Auth, Json(req): Json<CreateOrg>) -> Result<(StatusCode, Json<Value>), ApiError> {
    let self_service = match req.parent_id {
        Some(p) => {
            auth.require(&s, &ObjectRef::from_zid(p), "can_manage").await?;
            false
        }
        None if auth.can_tenant(&s, "can_manage").await? => false,
        None => {
            require_self_service_session(&s, &auth).await?;
            true
        }
    };
    org_branding_ok(&req.branding)?;
    let mut tx = auth.begin(&s).await?;
    let org = orgs::create(&mut tx, NewOrg { parent_id: req.parent_id, slug: &req.slug, name: &req.name, branding: req.branding, policy: req.policy }).await?;
    if self_service {
        oauthz_store::members::add(&mut tx, org.id, auth.principal(), "owner", "owner").await?;
    }
    tx.commit().await?;
    s.caches.tenancy.clear();
    Ok((StatusCode::CREATED, Json(render(&s, &auth, &org).await?)))
}

async fn require_self_service_session(s: &AppState, auth: &Auth) -> Result<(), ApiError> {
    auth.forbid_impersonation("creating an organization")?;
    let Credential::Session { events, .. } = &auth.cred else {
        return Err(ApiError::forbidden("sign in to the console to create a top-level organization"));
    };
    let tenant = auth.tenancy.tenant_id;
    // An org can control its own IdP. Only tenant-wide authentication may bootstrap a separate org.
    for event in events.iter().filter(|event| event.method == oauthz_domain::AuthMethod::Federated) {
        let tenant_provider: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM identity_providers WHERE tenant_id = $1 AND id = $2 AND org_id IS NULL)")
            .bind(tenant.to_string())
            .bind(event.idp_id.map(|id| id.to_string()))
            .fetch_one(&s.db)
            .await
            .internal()?;
        if !tenant_provider {
            return Err(ApiError::forbidden("sign in with a tenant-wide method to create a top-level organization"));
        }
    }
    Ok(())
}

async fn get_one(State(s): State<AppState>, auth: Auth, Path(id): Path<OrgId>) -> Result<Json<Value>, ApiError> {
    let org = orgs::get(&s.db, auth.tenancy.tenant_id, id).await?;
    auth.require(&s, &ObjectRef::from_zid(id), "can_view").await?;
    Ok(Json(render(&s, &auth, &org).await?))
}

#[derive(Deserialize)]
struct ListQuery {
    parent_id: Option<OrgId>,
    #[serde(default)]
    member_only: bool,
    #[serde(flatten)]
    page: super::Page,
}

async fn list(State(s): State<AppState>, auth: Auth, Query(q): Query<ListQuery>) -> Result<Json<Value>, ApiError> {
    let mut p = q.page.pager();
    while p.more() {
        let rows = orgs::list(&s.db, auth.tenancy.tenant_id, q.parent_id, p.keyset()).await?;
        let n = rows.len();
        for o in rows {
            let visible = if q.member_only { auth.can_enter_org(&s, o.id).await? } else { auth.can(&s, &ObjectRef::from_zid(o.id), "can_view").await? };
            if !p.push(o.id.to_string(), o, visible) {
                break;
            }
        }
        p.fetched(n);
    }
    let (page, next) = p.finish();
    let mut out = Vec::with_capacity(page.len());
    for o in &page {
        out.push(render(&s, &auth, o).await?);
    }
    Ok(Json(json!({"orgs": out, "next": next})))
}

async fn update(State(s): State<AppState>, auth: Auth, Path(id): Path<OrgId>, Json(mut req): Json<OrgPatch>) -> Result<Json<Value>, ApiError> {
    let current = orgs::get(&s.db, auth.tenancy.tenant_id, id).await?;
    auth.require(&s, &ObjectRef::from_zid(id), "can_manage").await?;
    if let Some(b) = &mut req.branding {
        // A value stored before the rule (and ignored since) may come back
        // with the rest of the branding: drop it rather than refuse the save.
        if b.custom_login_url.is_some() && b.custom_login_url == current.branding.custom_login_url {
            b.custom_login_url = None;
        }
        org_branding_ok(b)?;
    }
    let mut tx = auth.begin(&s).await?;
    let org = orgs::update(&mut tx, id, &req).await?;
    tx.commit().await?;
    s.caches.tenancy.clear();
    Ok(Json(render(&s, &auth, &org).await?))
}

/// Deleting an org removes its whole subtree, so it needs management rights
/// one level up: on the parent, or on the tenant for a root org.
async fn remove(State(s): State<AppState>, auth: Auth, Path(id): Path<OrgId>) -> Result<StatusCode, ApiError> {
    let org = orgs::get(&s.db, auth.tenancy.tenant_id, id).await?;
    match org.parent_id {
        Some(p) => auth.require(&s, &ObjectRef::from_zid(p), "can_manage").await?,
        None => auth.require_tenant(&s, "can_manage").await?,
    }
    let mut tx = auth.begin(&s).await?;
    orgs::delete(&mut tx, id).await?;
    tx.commit().await?;
    s.caches.tenancy.clear();
    Ok(StatusCode::NO_CONTENT)
}
