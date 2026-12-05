use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use oauthz_domain::Branding;
use serde::Serialize;
use serde_json::{Value, json};

use crate::error::ApiError;
use crate::state::AppState;
use crate::tenancy::Tenancy;

pub fn router(state: AppState) -> Router {
    let ui = state.config.ui_dir.clone();
    let mut r = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/metrics", get(crate::hardening::metrics))
        .route("/readyz", get(readyz))
        .route("/tls/ask", get(tls_ask))
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/.well-known/webauthn", get(webauthn_origins))
        .route("/api/v1/context", get(context))
        .route("/api/v1/branding", get(branding))
        .nest("/api/v1", crate::api::router())
        .merge(crate::oauth::router())
        .merge(crate::login::router())
        .merge(crate::impersonation::login_router())
        .merge(crate::scim::router());
    if let Some(dir) = ui {
        r = r.merge(crate::hardening::ui_service(&dir)).route("/", get(|| async { axum::response::Redirect::to("/ui/") }));
    }
    r.with_state(state)
}

#[derive(serde::Deserialize)]
struct TlsAsk {
    domain: String,
}

/// Caddy `on_demand_tls { ask … }`: 200 only for hosts this server serves.
async fn tls_ask(State(s): State<AppState>, axum::extract::Query(q): axum::extract::Query<TlsAsk>) -> Result<axum::http::StatusCode, ApiError> {
    Ok(if crate::tenancy::serves_host(&s, &q.domain).await? { axum::http::StatusCode::OK } else { axum::http::StatusCode::NOT_FOUND })
}

async fn readyz(State(s): State<AppState>) -> Result<&'static str, ApiError> {
    sqlx::query("SELECT 1").execute(&s.db).await?;
    Ok("ok")
}

/// OpenID Provider metadata for the issuer serving this host. Advertises
/// only what is implemented.
async fn discovery(t: Tenancy) -> Json<Value> {
    let i = &t.issuer;
    let methods = ["client_secret_basic", "client_secret_post", "private_key_jwt", "none"];
    let algs: Vec<&str> = oauthz_oidc::keys::Alg::ALL.iter().map(|a| a.as_str()).collect();
    Json(json!({
        "issuer": i,
        "authorization_endpoint": format!("{i}/oauth/authorize"),
        "token_endpoint": format!("{i}/oauth/token"),
        "userinfo_endpoint": format!("{i}/oauth/userinfo"),
        "jwks_uri": format!("{i}/oauth/jwks"),
        "revocation_endpoint": format!("{i}/oauth/revoke"),
        "introspection_endpoint": format!("{i}/oauth/introspect"),
        "end_session_endpoint": format!("{i}/oauth/logout"),
        "pushed_authorization_request_endpoint": format!("{i}/oauth/par"),
        "device_authorization_endpoint": format!("{i}/oauth/device_authorization"),
        "scopes_supported": ["openid", "profile", "email", "phone", "offline_access", crate::auth::API_SCOPE],
        "backchannel_logout_supported": true,
        "backchannel_logout_session_supported": true,
        "frontchannel_logout_supported": true,
        "frontchannel_logout_session_supported": true,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": oauthz_store::apps::GRANT_TYPES,
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": [crate::signing::DEFAULT_ALG.as_str()],
        "token_endpoint_auth_methods_supported": methods,
        "token_endpoint_auth_signing_alg_values_supported": algs,
        "revocation_endpoint_auth_methods_supported": methods,
        "revocation_endpoint_auth_signing_alg_values_supported": algs,
        "introspection_endpoint_auth_methods_supported": methods,
        "introspection_endpoint_auth_signing_alg_values_supported": algs,
        "dpop_signing_alg_values_supported": algs,
        "code_challenge_methods_supported": ["S256"],
        "prompt_values_supported": ["none", "login"],
        "authorization_response_iss_parameter_supported": true,
        "claims_supported": [
            "sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "amr", "azp", "sid", "at_hash",
            "name", "given_name", "family_name", "preferred_username", "picture", "locale",
            "email", "email_verified", "phone_number", "phone_number_verified",
            "tenant_id", "org_id", "cnf", "act"
        ],
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
        "claims_parameter_supported": false
    }))
}

#[derive(Serialize)]
struct ContextResponse {
    tenant_id: String,
    tenant_slug: String,
    org_id: Option<String>,
    issuer: String,
}

/// What the UI needs to know about the host it was loaded from.
async fn context(t: Tenancy) -> Json<ContextResponse> {
    Json(ContextResponse { tenant_id: t.tenant_id.to_string(), tenant_slug: t.tenant_slug, org_id: t.org_id.map(|o| o.to_string()), issuer: t.issuer })
}

#[derive(sqlx::FromRow)]
struct OrgBrandingRow {
    branding: sqlx::types::Json<Branding>,
}

/// Branding of every org from the root down to `org_id`.
async fn org_branding_chain(db: &sqlx::PgPool, tenant_id: &str, org_id: &str) -> Result<Vec<OrgBrandingRow>, ApiError> {
    Ok(sqlx::query_as(
        "SELECT o.branding
           FROM orgs leaf
           JOIN orgs o ON o.id = ANY(leaf.ancestors || leaf.id)
          WHERE leaf.id = $1 AND leaf.tenant_id = $2 AND o.tenant_id = $2
          ORDER BY cardinality(o.ancestors)",
    )
    .bind(org_id)
    .bind(tenant_id)
    .fetch_all(db)
    .await?)
}

/// Effective branding for this host: defaults ← tenant ← org chain.
pub async fn effective_branding(s: &AppState, t: &Tenancy) -> Result<Branding, ApiError> {
    let tenant_id = t.tenant_id.to_string();
    let (tenant_branding,): (sqlx::types::Json<Branding>,) =
        sqlx::query_as("SELECT branding FROM tenants WHERE id = $1").bind(&tenant_id).fetch_one(&s.db).await?;
    let chain = match t.org_id {
        Some(org) => org_branding_chain(&s.db, &tenant_id, &org.to_string()).await?,
        None => Vec::new(),
    };
    let layers = std::iter::once(&tenant_branding.0).chain(chain.iter().map(|r| &r.branding.0));
    let mut b = Branding::resolve(layers);
    // Stored before the current rules: serve none rather than unsafe CSS.
    if b.custom_css.is_some() && (Branding { custom_css: b.custom_css.clone(), ..Default::default() }).validate().is_err() {
        b.custom_css = None;
    }
    Ok(b)
}

/// WebAuthn Related Origin Requests: on the tenant's shared passkey RP
/// host, the other origins that may use its passkeys.
async fn webauthn_origins(State(s): State<AppState>, t: Tenancy) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse;
    let rp = oauthz_store::tenants::settings(&s.db, t.tenant_id).await?.passkey_rp_id;
    let host = url::Url::parse(&t.issuer).ok().and_then(|u| u.host_str().map(str::to_owned));
    if rp.is_none() || rp != host {
        return Err(ApiError::not_found("no related origins on this host"));
    }
    let origins: Vec<String> = crate::credentials::tenant_origins(&s, t.tenant_id, &t.tenant_slug).await?.into_iter().map(|(_, o)| o).collect();
    Ok(([(axum::http::header::CACHE_CONTROL, "public, max-age=300")], Json(serde_json::json!({"origins": origins}))).into_response())
}

async fn branding(State(s): State<AppState>, t: Tenancy) -> Result<Json<Branding>, ApiError> {
    Ok(Json(effective_branding(&s, &t).await?))
}
