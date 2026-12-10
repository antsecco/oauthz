//! The self-service setup API (`/setup` on a tenant's host), called by the
//! hosted UI's setup page with a setup link's token as the bearer. The
//! holder, a customer's IT admin without an account here, may configure the
//! org's identity provider (the one the link reserved) and create and
//! revoke the org's SCIM tokens it created, until the link expires or is
//! revoked. What it configures is an org-owned identity provider and
//! org-bound SCIM tokens, which are confined to the org as when the org's
//! administrators create them in the console.

use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::routing::{delete, get, put};
use axum::{Json, Router};
use oauthz_store::setup::{self, SetupLink};
use oauthz_store::{Actor, ActorKind, AuditCtx, AuditedTx, Event, EventType, scim};
use oauthz_zid::ScimTokenId;
use serde::Deserialize;
use serde_json::{Value, json};
use tower_http::set_header::SetResponseHeaderLayer;

use crate::api::idps;
use crate::auth::request_meta;
use crate::error::ApiError;
use crate::error::Internal as _;
use crate::login::federation::{self, Idp, IdpConfig};
use crate::state::AppState;
use crate::tenancy::Tenancy;

/// Identity providers a setup link may configure: enterprise SSO, not
/// social login or LDAP (which needs a directory reachable from here).
pub const KINDS: [&str; 7] = ["saml", "oidc", "microsoft", "google", "okta", "onelogin", "auth0"];

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/setup", get(overview))
        .route("/setup/idp", put(put_idp).delete(delete_idp))
        .route("/setup/scim-tokens", axum::routing::post(create_scim_token))
        .route("/setup/scim-tokens/{id}", delete(revoke_scim_token))
        // Answers carry SCIM tokens and configuration: keep them out of caches.
        .layer(SetResponseHeaderLayer::overriding(header::CACHE_CONTROL, HeaderValue::from_static("no-store")))
}

/// A request made with a live setup link.
pub struct SetupAuth {
    tenancy: Tenancy,
    link: SetupLink,
    ctx: AuditCtx,
}

impl FromRequestParts<AppState> for SetupAuth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, s: &AppState) -> Result<Self, ApiError> {
        let tenancy = Tenancy::from_request_parts(parts, s).await?;
        let unauthorized = || ApiError::unauthorized("this setup link is invalid, expired or revoked; ask for a new one");
        let bearer = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
            .map(str::trim)
            .ok_or_else(unauthorized)?;
        let link = setup::authenticate(&s.db, tenancy.tenant_id, bearer).await?.ok_or_else(unauthorized)?;
        let ctx = AuditCtx {
            tenant_id: tenancy.tenant_id,
            actor: Actor { kind: ActorKind::System, id: None, cred_id: Some(link.id.into()), impersonator: None },
            meta: request_meta(parts, s),
        };
        Ok(Self { tenancy, link, ctx })
    }
}

impl SetupAuth {
    async fn begin(&self, s: &AppState) -> Result<AuditedTx, ApiError> {
        Ok(AuditedTx::begin(&s.db, self.ctx.clone()).await?)
    }

    fn require_sso(&self) -> Result<(), ApiError> {
        if self.link.sso { Ok(()) } else { Err(ApiError::forbidden("this setup link does not allow configuring single sign-on")) }
    }

    fn require_scim(&self) -> Result<(), ApiError> {
        if self.link.scim { Ok(()) } else { Err(ApiError::forbidden("this setup link does not allow creating SCIM tokens")) }
    }

    /// The identity provider this link configures, once created.
    async fn idp(&self, s: &AppState) -> Result<Option<Idp>, ApiError> {
        let row = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {} FROM identity_providers WHERE id = $1 AND tenant_id = $2 AND org_id = $3",
            federation::IDP_COLS
        )))
        .bind(self.link.idp_id.to_string())
        .bind(self.tenancy.tenant_id.to_string())
        .bind(self.link.org_id.to_string())
        .fetch_optional(&s.db)
        .await?;
        row.map(federation::idp_from_row).transpose()
    }

    fn scim_base(&self, s: &AppState) -> String {
        s.config.routes.url(&self.tenancy.issuer, "scim")
    }
}

/// What the link allows, the org it is for, the service-provider values to
/// enter at the identity provider, and what it has configured so far.
async fn overview(State(s): State<AppState>, a: SetupAuth) -> Result<Json<Value>, ApiError> {
    let org = oauthz_store::orgs::get(&s.db, a.tenancy.tenant_id, a.link.org_id).await?;
    let mut v = json!({
        "org": {"id": org.id, "name": org.name},
        "name": a.link.name,
        "expires_at": a.link.expires_at.format(&time::format_description::well_known::Rfc3339).internal()?,
        "sso": a.link.sso,
        "scim": a.link.scim,
    });
    if a.link.sso {
        let (entity, acs) = federation::saml_sp(&s, &a.tenancy, a.link.idp_id);
        v["idp_kinds"] = json!(KINDS);
        v["service_provider"] = json!({
            "saml_entity_id": entity,
            "saml_acs_url": acs,
            "saml_metadata_url": format!("{entity}/metadata"),
            "oidc_redirect_uri": s.config.routes.public_url(s.config.public_url.as_str(), "/login/callback"),
        });
        v["idp"] = match a.idp(&s).await? {
            Some(i) => idps::render(&s, &a.tenancy, &i),
            None => Value::Null,
        };
    }
    if a.link.scim {
        v["scim_base_url"] = json!(a.scim_base(&s));
        v["scim_tokens"] = json!(scim::list_for_link(&s.db, a.tenancy.tenant_id, a.link.id).await?);
    }
    Ok(Json(v))
}

fn yes() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PutIdp {
    kind: String,
    name: String,
    #[serde(default)]
    config: IdpConfig,
    /// Omitted keeps the stored secret; an empty string removes it.
    client_secret: Option<String>,
    #[serde(default)]
    email_domains: Vec<String>,
    #[serde(default = "yes")]
    enabled: bool,
}

/// Creates the org's identity provider, or replaces its configuration.
async fn put_idp(State(s): State<AppState>, a: SetupAuth, Json(mut req): Json<PutIdp>) -> Result<(StatusCode, Json<Value>), ApiError> {
    a.require_sso()?;
    if !KINDS.contains(&req.kind.as_str()) {
        return Err(ApiError::bad_request(format!("kind must be one of {KINDS:?}")));
    }
    if req.name.trim().is_empty() || req.name.len() > 200 {
        return Err(ApiError::bad_request("name must be 1-200 characters"));
    }
    federation::prepare_config(&req.kind, &mut req.config)?;
    let domains = idps::check_domains(&req.email_domains)?;
    let id = a.link.idp_id;
    let existing = a.idp(&s).await?;
    let sealed = match req.client_secret.as_deref() {
        None => existing.as_ref().and_then(|i| i.client_secret_sealed.clone()),
        Some("") => None,
        Some(c) => Some(s.sealer.seal(&federation::secret_context(id), c.as_bytes())),
    };
    let config = serde_json::to_value(&req.config).internal()?;
    let mut tx = a.begin(&s).await?;
    let (status, event) = if existing.is_some() {
        sqlx::query(
            "UPDATE identity_providers SET kind = $4, name = $5, config = $6, email_domains = $7, enabled = $8,
                    client_secret_sealed = $9, updated_at = now()
              WHERE id = $1 AND tenant_id = $2 AND org_id = $3",
        )
        .bind(id.to_string())
        .bind(a.tenancy.tenant_id.to_string())
        .bind(a.link.org_id.to_string())
        .bind(&req.kind)
        .bind(&req.name)
        .bind(&config)
        .bind(&domains)
        .bind(req.enabled)
        .bind(&sealed)
        .execute(tx.conn())
        .await?;
        (StatusCode::OK, EventType::IdpUpdated)
    } else {
        sqlx::query(
            "INSERT INTO identity_providers (id, tenant_id, org_id, kind, name, config, email_domains, enabled, client_secret_sealed)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(id.to_string())
        .bind(a.tenancy.tenant_id.to_string())
        .bind(a.link.org_id.to_string())
        .bind(&req.kind)
        .bind(&req.name)
        .bind(&config)
        .bind(&domains)
        .bind(req.enabled)
        .bind(&sealed)
        .execute(tx.conn())
        .await?;
        (StatusCode::CREATED, EventType::IdpCreated)
    };
    tx.record(Event::new(event).resource(id).org(a.link.org_id).data(json!({
        "kind": req.kind, "name": req.name, "client_id": req.config.client_id, "enabled": req.enabled, "setup_link_id": a.link.id,
    })));
    tx.commit().await?;
    let idp = federation::get_idp(&s, a.tenancy.tenant_id, id).await?;
    Ok((status, Json(idps::render(&s, &a.tenancy, &idp))))
}

/// Deletes the org's identity provider this link configured.
async fn delete_idp(State(s): State<AppState>, a: SetupAuth) -> Result<StatusCode, ApiError> {
    a.require_sso()?;
    let mut tx = a.begin(&s).await?;
    let gone: Option<(String,)> = sqlx::query_as("DELETE FROM identity_providers WHERE id = $1 AND tenant_id = $2 AND org_id = $3 RETURNING name")
        .bind(a.link.idp_id.to_string())
        .bind(a.tenancy.tenant_id.to_string())
        .bind(a.link.org_id.to_string())
        .fetch_optional(tx.conn())
        .await?;
    let Some((name,)) = gone else { return Err(ApiError::not_found("no identity provider is configured yet")) };
    tx.record(Event::new(EventType::IdpDeleted).resource(a.link.idp_id).org(a.link.org_id).data(json!({"name": name, "setup_link_id": a.link.id})));
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateScimToken {
    name: String,
}

/// Creates a SCIM token bound to the org; its secret is shown once.
async fn create_scim_token(State(s): State<AppState>, a: SetupAuth, Json(req): Json<CreateScimToken>) -> Result<(StatusCode, Json<Value>), ApiError> {
    a.require_scim()?;
    let mut tx = a.begin(&s).await?;
    let (t, secret) = scim::create(&mut tx, Some(a.link.org_id), &req.name, Some(a.link.id)).await?;
    tx.commit().await?;
    let mut v = serde_json::to_value(&t).internal()?;
    v["token"] = json!(secret.plaintext);
    v["base_url"] = json!(a.scim_base(&s));
    Ok((StatusCode::CREATED, Json(v)))
}

/// Revokes a SCIM token this link created; others are not found.
async fn revoke_scim_token(State(s): State<AppState>, a: SetupAuth, Path(id): Path<ScimTokenId>) -> Result<StatusCode, ApiError> {
    a.require_scim()?;
    let mine = scim::list_for_link(&s.db, a.tenancy.tenant_id, a.link.id).await?;
    if !mine.iter().any(|t| t.id == id) {
        return Err(ApiError::not_found("no such SCIM token"));
    }
    let mut tx = a.begin(&s).await?;
    scim::revoke(&mut tx, id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
