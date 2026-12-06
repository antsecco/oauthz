//! Identity providers (social login and enterprise SSO): tenant-wide, or
//! owned by an org (offered on that org's login and used for JIT
//! membership). The client secret is sealed and never returned.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use oauthz_authz::ObjectRef;
use oauthz_store::{Event, EventType};
use oauthz_zid::{IdpId, OrgId};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::login::federation::{self, Idp, IdpConfig};
use crate::state::AppState;
use crate::tenancy::Tenancy;

pub fn router() -> Router<AppState> {
    Router::new().route("/idps", get(list).post(create)).route("/idps/{id}", get(get_one).patch(update).delete(remove))
}

async fn require(s: &AppState, auth: &Auth, org: Option<OrgId>) -> Result<(), ApiError> {
    match org {
        Some(o) => auth.require(s, &ObjectRef::from_zid(o), "can_manage").await,
        None => auth.require_tenant(s, "can_manage").await,
    }
}

fn render(s: &AppState, t: &Tenancy, i: &Idp) -> Value {
    let saml = (i.kind == "saml").then(|| {
        let (entity, acs) = federation::saml_sp(t, i.id);
        json!({"sp_entity_id": entity, "acs_url": acs, "metadata_url": format!("{entity}/metadata"), "slo_url": format!("{entity}/slo")})
    });
    json!({
        "id": i.id,
        "org_id": i.org_id,
        "kind": i.kind,
        "name": i.name,
        "config": i.config,
        "email_domains": i.email_domains,
        "enabled": i.enabled,
        "has_client_secret": i.client_secret_sealed.is_some(),
        "redirect_uri": format!("{}/login/callback", s.config.public_url.as_str().trim_end_matches('/')),
        "saml": saml,
    })
}

fn check_domains(d: &[String]) -> Result<Vec<String>, ApiError> {
    d.iter()
        .map(|x| {
            let x = x.trim().trim_start_matches('@').to_ascii_lowercase();
            let ok = !x.is_empty() && x.len() <= 253 && x.contains('.') && x.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
            if ok { Ok(x) } else { Err(ApiError::bad_request(format!("invalid email domain {x:?}"))) }
        })
        .collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateIdp {
    org_id: Option<OrgId>,
    kind: String,
    name: String,
    #[serde(default)]
    config: IdpConfig,
    client_secret: Option<String>,
    #[serde(default)]
    email_domains: Vec<String>,
    #[serde(default = "yes")]
    enabled: bool,
}

fn yes() -> bool {
    true
}

async fn create(State(s): State<AppState>, auth: Auth, Json(mut req): Json<CreateIdp>) -> Result<(StatusCode, Json<Value>), ApiError> {
    require(&s, &auth, req.org_id).await?;
    if req.name.trim().is_empty() || req.name.len() > 200 {
        return Err(ApiError::bad_request("name must be 1-200 characters"));
    }
    federation::prepare_config(&req.kind, &mut req.config)?;
    let domains = check_domains(&req.email_domains)?;
    let id = IdpId::generate();
    if req.kind == "apple" {
        federation::check_apple_key(req.client_secret.as_deref().unwrap_or_default())?;
    }
    let sealed = req.client_secret.filter(|c| !c.is_empty()).map(|c| s.sealer.seal(&federation::secret_context(id), c.as_bytes()));
    let mut tx = auth.begin(&s).await?;
    sqlx::query(
        "INSERT INTO identity_providers (id, tenant_id, org_id, kind, name, config, email_domains, enabled, client_secret_sealed)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(id.to_string())
    .bind(auth.tenancy.tenant_id.to_string())
    .bind(req.org_id.map(|o| o.to_string()))
    .bind(&req.kind)
    .bind(&req.name)
    .bind(serde_json::to_value(&req.config).map_err(|e| ApiError::internal(e.to_string()))?)
    .bind(&domains)
    .bind(req.enabled)
    .bind(&sealed)
    .execute(tx.conn())
    .await?;
    tx.record(
        Event::new(EventType::IdpCreated).resource(id).org_opt(req.org_id).data(json!({"kind": req.kind, "name": req.name, "client_id": req.config.client_id})),
    );
    tx.commit().await?;
    let idp = federation::get_idp(&s, auth.tenancy.tenant_id, id).await?;
    Ok((StatusCode::CREATED, Json(render(&s, &auth.tenancy, &idp))))
}

#[derive(Deserialize)]
struct ListQuery {
    org_id: Option<OrgId>,
}

async fn list(State(s): State<AppState>, auth: Auth, Query(q): Query<ListQuery>) -> Result<Json<Value>, ApiError> {
    type Row = (String, String, Option<String>, String, String, Value, Vec<String>, bool, Option<Vec<u8>>);
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM identity_providers WHERE tenant_id = $1 AND ($2::text IS NULL OR org_id = $2) ORDER BY name",
        federation::IDP_COLS
    )))
    .bind(auth.tenancy.tenant_id.to_string())
    .bind(q.org_id.map(|o| o.to_string()))
    .fetch_all(&s.db)
    .await?;
    let tenant_admin = auth.can_tenant(&s, "can_manage").await?;
    let mut out = Vec::new();
    for r in rows {
        let i = federation::idp_from_row(r)?;
        let ok = tenant_admin
            || match i.org_id {
                Some(o) => auth.can(&s, &ObjectRef::from_zid(o), "can_manage").await?,
                None => false,
            };
        if ok {
            out.push(render(&s, &auth.tenancy, &i));
        }
    }
    Ok(Json(json!({"idps": out})))
}

async fn get_one(State(s): State<AppState>, auth: Auth, Path(id): Path<IdpId>) -> Result<Json<Value>, ApiError> {
    let i = federation::get_idp(&s, auth.tenancy.tenant_id, id).await?;
    require(&s, &auth, i.org_id).await?;
    Ok(Json(render(&s, &auth.tenancy, &i)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateIdp {
    name: Option<String>,
    config: Option<IdpConfig>,
    /// Empty string removes the secret; omitted keeps it.
    client_secret: Option<String>,
    email_domains: Option<Vec<String>>,
    enabled: Option<bool>,
}

async fn update(State(s): State<AppState>, auth: Auth, Path(id): Path<IdpId>, Json(req): Json<UpdateIdp>) -> Result<Json<Value>, ApiError> {
    let mut i = federation::get_idp(&s, auth.tenancy.tenant_id, id).await?;
    require(&s, &auth, i.org_id).await?;
    if let Some(n) = req.name {
        if n.trim().is_empty() || n.len() > 200 {
            return Err(ApiError::bad_request("name must be 1-200 characters"));
        }
        i.name = n;
    }
    if let Some(mut c) = req.config {
        federation::prepare_config(&i.kind, &mut c)?;
        i.config = c;
    }
    if let Some(d) = req.email_domains {
        i.email_domains = check_domains(&d)?;
    }
    if let Some(e) = req.enabled {
        i.enabled = e;
    }
    match req.client_secret.as_deref() {
        None => {}
        Some("") => i.client_secret_sealed = None,
        Some(c) => {
            if i.kind == "apple" {
                federation::check_apple_key(c)?;
            }
            i.client_secret_sealed = Some(s.sealer.seal(&federation::secret_context(id), c.as_bytes()))
        }
    }
    let mut tx = auth.begin(&s).await?;
    sqlx::query(
        "UPDATE identity_providers SET name = $3, config = $4, email_domains = $5, enabled = $6,
                client_secret_sealed = $7, updated_at = now()
          WHERE id = $1 AND tenant_id = $2",
    )
    .bind(id.to_string())
    .bind(auth.tenancy.tenant_id.to_string())
    .bind(&i.name)
    .bind(serde_json::to_value(&i.config).map_err(|e| ApiError::internal(e.to_string()))?)
    .bind(&i.email_domains)
    .bind(i.enabled)
    .bind(&i.client_secret_sealed)
    .execute(tx.conn())
    .await?;
    tx.record(
        Event::new(EventType::IdpUpdated)
            .resource(id)
            .org_opt(i.org_id)
            .data(json!({"name": i.name, "enabled": i.enabled, "secret_changed": req.client_secret.is_some()})),
    );
    tx.commit().await?;
    Ok(Json(render(&s, &auth.tenancy, &i)))
}

async fn remove(State(s): State<AppState>, auth: Auth, Path(id): Path<IdpId>) -> Result<StatusCode, ApiError> {
    let i = federation::get_idp(&s, auth.tenancy.tenant_id, id).await?;
    require(&s, &auth, i.org_id).await?;
    let mut tx = auth.begin(&s).await?;
    // Linked identities cascade; the users themselves remain.
    sqlx::query("DELETE FROM identity_providers WHERE id = $1 AND tenant_id = $2")
        .bind(id.to_string())
        .bind(auth.tenancy.tenant_id.to_string())
        .execute(tx.conn())
        .await?;
    tx.record(Event::new(EventType::IdpDeleted).resource(id).org_opt(i.org_id).data(json!({"name": i.name})));
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
