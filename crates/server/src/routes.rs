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
        .route("/api/v1/openapi.json", get(openapi))
        .nest("/api/v1", crate::api::router())
        .merge(crate::oauth::router())
        .merge(crate::login::router())
        .merge(crate::impersonation::login_router())
        .merge(crate::scim::router())
        .merge(crate::setup::router());
    if let Some(dir) = ui {
        let home = format!("{}/", state.config.routes.get("ui"));
        r = r.merge(crate::hardening::ui_service(&dir, &state.config.routes)).route("/", get(move || async move { axum::response::Redirect::to(&home) }));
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

/// The management API's OpenAPI document (generated from the router by
/// `scripts/gen-openapi.py`; the test below keeps the two in step).
pub const OPENAPI: &str = include_str!("../openapi.json");

async fn openapi() -> impl axum::response::IntoResponse {
    ([(axum::http::header::CONTENT_TYPE, "application/json"), (axum::http::header::CACHE_CONTROL, "public, max-age=3600")], OPENAPI)
}

/// OpenID Provider metadata for the issuer serving this host. Advertises
/// only what is implemented.
async fn discovery(State(s): State<AppState>, t: Tenancy) -> Json<Value> {
    let i = &t.issuer;
    let u = |name: &str| s.config.routes.url(i, name);
    // RFC 8705 only where client certificates can reach the server, and
    // `tls_client_auth` only with CAs to check them against.
    let certs = s.config.client_certs_available();
    let mut methods = vec!["client_secret_basic", "client_secret_post", "private_key_jwt"];
    methods.extend(certs.then_some("self_signed_tls_client_auth"));
    methods.extend((certs && s.client_cert_verifier.is_some()).then_some("tls_client_auth"));
    methods.push("none");
    // Clients sign assertions, DPoP proofs and request objects with ML-DSA
    // only (oauthz_oidc::pq).
    let algs: Vec<&str> = oauthz_oidc::pq::PqAlg::ALL.iter().map(|a| a.as_str()).collect();
    // RFC 9396 §10: the tenant's declared types (none if they cannot be read).
    let detail_types: Vec<String> = oauthz_store::tenants::settings(&s.db, t.tenant_id)
        .await
        .map(|v| v.authorization_details_types.into_iter().map(|d| d.kind).collect())
        .unwrap_or_default();
    let claims = [
        "sub",
        "iss",
        "aud",
        "exp",
        "iat",
        "auth_time",
        "nonce",
        "amr",
        "azp",
        "sid",
        "at_hash",
        "name",
        "given_name",
        "family_name",
        "preferred_username",
        "picture",
        "locale",
        "email",
        "email_verified",
        "phone_number",
        "phone_number_verified",
        "tenant_id",
        "org_id",
        "project_id",
        "cnf",
        "act",
        "authorization_details",
    ];
    let mut v = json!({
        "issuer": i,
        "authorization_endpoint": u("authorize"),
        "token_endpoint": u("token"),
        "userinfo_endpoint": u("userinfo"),
        "jwks_uri": u("jwks"),
        "revocation_endpoint": u("revoke"),
        "registration_endpoint": u("register"),
        "introspection_endpoint": u("introspect"),
        "end_session_endpoint": u("end_session"),
        "pushed_authorization_request_endpoint": u("par"),
        "device_authorization_endpoint": u("device_authorization"),
        // CIBA §4.
        "backchannel_authentication_endpoint": u("backchannel_authentication"),
        "backchannel_token_delivery_modes_supported": oauthz_store::apps::DELIVERY_MODES,
        "backchannel_user_code_parameter_supported": false,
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
        "claims_supported": claims,
        "authorization_details_types_supported": detail_types,
        // Request objects (RFC 9101) by value or pushed; never fetched by
        // reference, which is what request_uri_parameter_supported means.
        "request_parameter_supported": true,
        "request_object_signing_alg_values_supported": algs,
        "request_uri_parameter_supported": false,
        "claims_parameter_supported": false
    });
    // RFC 8705 §3.3.
    v["tls_client_certificate_bound_access_tokens"] = json!(certs);
    Json(v)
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
    b.logo_link_url.get_or_insert_with(|| "/".into());
    // Only the tenant chooses a custom login page (orgs cannot set one; any
    // stored before that rule is ignored).
    b.custom_login_url = tenant_branding.0.custom_login_url.clone();
    // Stored before the current rules (it was unused then): use the hosted
    // page rather than one users would type passwords into over plain http.
    if b.custom_login_url.is_some() && (Branding { custom_login_url: b.custom_login_url.clone(), ..Default::default() }).validate().is_err() {
        b.custom_login_url = None;
    }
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    /// The router sources the document is generated from.
    const SOURCES: &[(&str, &str)] = &[
        ("", include_str!("api/actions.rs")),
        ("", include_str!("api/audit.rs")),
        ("", include_str!("api/analytics.rs")),
        ("", include_str!("api/authz.rs")),
        ("", include_str!("api/domains.rs")),
        ("", include_str!("api/idps.rs")),
        ("", include_str!("api/keys.rs")),
        ("", include_str!("api/me.rs")),
        ("", include_str!("api/members.rs")),
        ("", include_str!("api/orgs.rs")),
        ("", include_str!("api/principals.rs")),
        ("", include_str!("api/projects.rs")),
        ("", include_str!("api/roles.rs")),
        ("", include_str!("api/scim_tokens.rs")),
        ("", include_str!("api/setup_links.rs")),
        ("", include_str!("api/registration_tokens.rs")),
        ("/system", include_str!("api/system.rs")),
        ("", include_str!("api/teams.rs")),
        ("", include_str!("api/tenant.rs")),
        ("", include_str!("api/users.rs")),
    ];

    /// (path, method) of every `.route("path", get(h).post(h2))` in `src`.
    fn routes(prefix: &str, src: &str, out: &mut BTreeSet<(String, String)>) {
        let mut rest = src;
        while let Some(i) = rest.find(".route(") {
            let body = &rest[i + ".route(".len()..];
            let mut depth = 1;
            let end = body
                .char_indices()
                .find(|(_, c)| {
                    depth += match c {
                        '(' => 1,
                        ')' => -1,
                        _ => 0,
                    };
                    depth == 0
                })
                .map(|(j, _)| j)
                .expect("balanced");
            let seg = &body[..end];
            let path = seg.split('"').nth(1).expect("route path");
            for m in ["get", "post", "put", "patch", "delete"] {
                let needle = format!("{m}(");
                let found = seg.match_indices(&needle).any(|(k, _)| k > 0 && matches!(seg.as_bytes()[k - 1], b' ' | b'.' | b':' | b'(' | b'\n'));
                if found {
                    out.insert((format!("/api/v1{prefix}{path}"), m.to_owned()));
                }
            }
            rest = &body[end..];
        }
    }

    #[test]
    fn openapi_documents_every_route_and_nothing_else() {
        let mut routed = BTreeSet::new();
        for (prefix, src) in SOURCES {
            routes(prefix, src, &mut routed);
        }
        let imp = include_str!("impersonation.rs");
        let start = imp.find("pub fn api_router").expect("impersonation api router");
        let end = start + imp[start..].find("\n}\n").expect("end of router");
        routes("", &imp[start..end], &mut routed);
        for p in ["/api/v1/context", "/api/v1/branding", "/api/v1/openapi.json"] {
            routed.insert((p.to_owned(), "get".to_owned()));
        }
        let doc: serde_json::Value = serde_json::from_str(super::OPENAPI).expect("valid JSON");
        let mut documented = BTreeSet::new();
        for (path, ops) in doc["paths"].as_object().expect("paths") {
            for (method, op) in ops.as_object().expect("operations") {
                assert!(op["summary"].as_str().is_some_and(|s| !s.is_empty()), "{method} {path} has no summary");
                documented.insert((path.clone(), method.clone()));
            }
        }
        let missing: Vec<_> = routed.difference(&documented).collect();
        let stale: Vec<_> = documented.difference(&routed).collect();
        assert!(missing.is_empty() && stale.is_empty(), "run scripts/gen-openapi.py: undocumented {missing:?}, stale {stale:?}");
        assert!(routed.len() > 100);
    }
}
