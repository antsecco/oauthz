//! The current tenant: name, branding, settings and providers (`/tenant`).

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use oauthz_domain::{Branding, TenantSettings};
use oauthz_store::providers;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/tenant", get(get_tenant).patch(update_tenant))
        .route("/tenant/settings", get(get_settings).put(put_settings))
        .route("/tenant/providers", get(list_providers))
        .route("/tenant/providers/{kind}", put(put_provider).delete(delete_provider))
        .route("/tenant/providers/{kind}/test", post(test_provider))
}

async fn get_tenant(State(s): State<AppState>, auth: Auth) -> Result<Json<Value>, ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    let t = oauthz_store::tenants::get(&s.db, auth.tenancy.tenant_id).await?;
    Ok(Json(json!({"tenant": t, "issuer": auth.tenancy.issuer})))
}

#[derive(Deserialize)]
struct TenantPatch {
    name: Option<String>,
    branding: Option<Branding>,
}

async fn update_tenant(State(s): State<AppState>, auth: Auth, Json(p): Json<TenantPatch>) -> Result<Json<Value>, ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    if let Some(b) = &p.branding {
        b.validate().map_err(ApiError::bad_request)?;
    }
    let mut tx = auth.begin(&s).await?;
    let t = oauthz_store::tenants::update(&mut tx, auth.tenancy.tenant_id, p.name.as_deref(), p.branding.as_ref()).await?;
    tx.commit().await?;
    s.caches.tenancy.clear();
    Ok(Json(json!({"tenant": t})))
}

async fn get_settings(State(s): State<AppState>, auth: Auth) -> Result<Json<TenantSettings>, ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    Ok(Json(oauthz_store::tenants::settings(&s.db, auth.tenancy.tenant_id).await?))
}

async fn put_settings(State(s): State<AppState>, auth: Auth, Json(settings): Json<TenantSettings>) -> Result<Json<TenantSettings>, ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    if let Some(rp) = &settings.passkey_rp_id {
        let hosts = crate::credentials::tenant_origins(&s, auth.tenancy.tenant_id, &auth.tenancy.tenant_slug).await?;
        if !hosts.iter().any(|(h, _)| h == rp) {
            return Err(ApiError::bad_request("passkey_rp_id must be this tenant's host or one of its verified domains"));
        }
    }
    let mut tx = auth.begin(&s).await?;
    oauthz_store::tenants::set_settings(&mut tx, auth.tenancy.tenant_id, &settings).await?;
    tx.commit().await?;
    s.caches.tenancy.clear();
    Ok(Json(settings))
}

async fn list_providers(State(s): State<AppState>, auth: Auth) -> Result<Json<Value>, ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    let mut out = serde_json::Map::new();
    for kind in providers::KINDS {
        let own = crate::providers::redacted(&s, auth.tenancy.tenant_id, kind).await?;
        let default = match kind {
            "email" => s.config.email_provider.is_some(),
            "sms" => s.config.sms_provider.is_some(),
            _ => false,
        };
        out.insert(kind.into(), json!({"config": own, "deployment_default": default}));
    }
    Ok(Json(Value::Object(out)))
}

/// Sets a provider. Secret fields sent as `"***"` keep their stored value,
/// so a redacted configuration can be edited and sent back.
async fn put_provider(State(s): State<AppState>, auth: Auth, Path(kind): Path<String>, Json(mut config): Json<Value>) -> Result<Json<Value>, ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    if let (Some(sealed), Value::Object(m)) = (providers::get_sealed(&s.db, auth.tenancy.tenant_id, &kind).await?, &mut config) {
        let old: Value = s
            .sealer
            .open(&providers::seal_context(auth.tenancy.tenant_id, &kind), &sealed)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        for (k, v) in m.iter_mut() {
            if v == "***"
                && let Some(prev) = old.get(k)
            {
                *v = prev.clone();
            }
        }
    }
    if config.get("provider").and_then(Value::as_str) == Some("log") && !s.config.log_provider_allowed() {
        return Err(ApiError::bad_request("the log provider writes codes to the server log and is disabled on this deployment"));
    }
    let provider = crate::providers::validate(&kind, &config)?;
    let plain = serde_json::to_vec(&config).map_err(|e| ApiError::internal(e.to_string()))?;
    let sealed = s.sealer.seal(&providers::seal_context(auth.tenancy.tenant_id, &kind), &plain);
    let mut tx = auth.begin(&s).await?;
    providers::put(&mut tx, &kind, &sealed, &provider).await?;
    tx.commit().await?;
    s.caches.tenancy.clear();
    Ok(Json(json!({"config": crate::providers::redact(&config)})))
}

async fn delete_provider(State(s): State<AppState>, auth: Auth, Path(kind): Path<String>) -> Result<StatusCode, ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    let mut tx = auth.begin(&s).await?;
    if !providers::delete(&mut tx, &kind).await? {
        return Err(ApiError::not_found("no such provider configured"));
    }
    tx.commit().await?;
    s.caches.tenancy.clear();
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct TestReq {
    to: String,
}

/// Sends a test message through the tenant's provider.
async fn test_provider(State(s): State<AppState>, auth: Auth, Path(kind): Path<String>, Json(req): Json<TestReq>) -> Result<StatusCode, ApiError> {
    auth.require_tenant(&s, "can_manage").await?;
    match kind.as_str() {
        "email" => {
            crate::providers::send_email(
                &s,
                auth.tenancy.tenant_id,
                &oauthz_authn::sender::EmailMessage {
                    to: req.to,
                    subject: "oauthz test message".into(),
                    text: "Your email provider is configured correctly.".into(),
                    html: None,
                },
            )
            .await?
        }
        "sms" => {
            crate::providers::send_sms(&s, auth.tenancy.tenant_id, &oauthz_authn::sender::SmsMessage { to: req.to, text: "oauthz test message".into() }).await?
        }
        _ => return Err(ApiError::bad_request("only email and sms providers can be tested")),
    }
    Ok(StatusCode::NO_CONTENT)
}
