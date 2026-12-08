//! Delivery (email, SMS) and CAPTCHA providers of a tenant. A tenant's own
//! sealed configuration wins; otherwise the deployment default from the
//! environment applies (`OAUTHZ_EMAIL_PROVIDER`, `OAUTHZ_SMS_PROVIDER`).

use oauthz_authn::captcha::{CaptchaConfig, CaptchaVerifier, Expectation};
use oauthz_authn::sender::{EmailMessage, EmailProvider, SmsMessage, SmsProvider};
use oauthz_store::providers;
use oauthz_zid::TenantId;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::error::ApiError;
use crate::outbound::check_url;
use crate::state::AppState;

async fn load<T: DeserializeOwned>(s: &AppState, tenant_id: TenantId, kind: &str) -> Result<Option<T>, ApiError> {
    let Some(sealed) = providers::get_sealed(&s.db, tenant_id, kind).await? else { return Ok(None) };
    let plain = s.sealer.open(&providers::seal_context(tenant_id, kind), &sealed).map_err(|e| ApiError::internal(format!("provider {kind}: {e}")))?;
    serde_json::from_slice(&plain).map(Some).map_err(|e| ApiError::internal(format!("provider {kind}: {e}")))
}

pub async fn email(s: &AppState, tenant_id: TenantId) -> Result<Option<EmailProvider>, ApiError> {
    Ok(load(s, tenant_id, "email").await?.or_else(|| s.config.email_provider.clone()))
}

pub async fn sms(s: &AppState, tenant_id: TenantId) -> Result<Option<SmsProvider>, ApiError> {
    Ok(load(s, tenant_id, "sms").await?.or_else(|| s.config.sms_provider.clone()))
}

pub async fn captcha(s: &AppState, tenant_id: TenantId) -> Result<Option<CaptchaConfig>, ApiError> {
    load(s, tenant_id, "captcha").await
}

/// Validates a provider configuration and returns its type name.
pub fn validate(kind: &str, config: &Value) -> Result<String, ApiError> {
    let bad = |e: serde_json::Error| ApiError::bad_request(format!("invalid {kind} provider: {e}"));
    match kind {
        "email" => {
            if let EmailProvider::Api(a) = serde_json::from_value::<EmailProvider>(config.clone()).map_err(bad)? {
                a.url().map_err(|e| ApiError::bad_request(format!("invalid {kind} provider: {e}")))?;
            }
        }
        "sms" => {
            serde_json::from_value::<SmsProvider>(config.clone()).map_err(bad)?;
        }
        "captcha" => {
            serde_json::from_value::<CaptchaConfig>(config.clone()).map_err(bad)?;
        }
        _ => return Err(ApiError::not_found("unknown provider kind (email, sms, captcha)")),
    }
    Ok(config.get("provider").and_then(Value::as_str).unwrap_or_default().to_owned())
}

/// A provider configuration with every secret replaced by `"***"`.
pub fn redact(config: &Value) -> Value {
    const SECRET_KEYS: [&str; 8] = ["secret", "password", "auth_token", "signing_key", "api_key", "server_token", "secret_key", "secret_access_key"];
    match config {
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, v)| {
                    let v = if SECRET_KEYS.contains(&k.as_str()) && !v.is_null() { json!("***") } else { redact(v) };
                    (k.clone(), v)
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

pub async fn redacted(s: &AppState, tenant_id: TenantId, kind: &str) -> Result<Option<Value>, ApiError> {
    Ok(load::<Value>(s, tenant_id, kind).await?.map(|v| redact(&v)))
}

fn to_outbox(s: &AppState, o: crate::state::Outgoing) {
    // Development delivery: the message (including any one-time code) goes to
    // the log so it can be read. Never configure the log provider in production.
    tracing::warn!(to = %o.to, subject = ?o.subject, text = %o.text, "log provider: message not sent (development delivery)");
    let mut q = s.outbox.lock().expect("outbox lock");
    if q.len() >= 100 {
        q.pop_front();
    }
    q.push_back(o);
}

pub async fn send_email(s: &AppState, tenant_id: TenantId, msg: &EmailMessage) -> Result<(), ApiError> {
    let p = email(s, tenant_id).await?.ok_or_else(|| ApiError::bad_request("no email provider is configured"))?;
    if matches!(p, EmailProvider::Log) {
        if !s.config.log_provider_allowed() {
            return Err(ApiError::new(axum::http::StatusCode::SERVICE_UNAVAILABLE, "delivery_failed", "the log provider is disabled on this deployment"));
        }
        to_outbox(s, crate::state::Outgoing { to: msg.to.clone(), subject: Some(msg.subject.clone()), text: msg.text.clone() });
        return Ok(());
    }
    let failed = |e: oauthz_authn::sender::SendError| ApiError::new(axum::http::StatusCode::BAD_GATEWAY, "delivery_failed", e.to_string());
    match &p {
        EmailProvider::Http { endpoint, .. } => check_url(&s.config, endpoint).await?,
        EmailProvider::Api(a) => check_url(&s.config, &a.url().map_err(failed)?).await?,
        _ => {}
    }
    p.send(&s.http, &s.client_tls.smtp, msg).await.map_err(failed)
}

pub async fn send_sms(s: &AppState, tenant_id: TenantId, msg: &SmsMessage) -> Result<(), ApiError> {
    let p = sms(s, tenant_id).await?.ok_or_else(|| ApiError::bad_request("no SMS provider is configured"))?;
    if matches!(p, SmsProvider::Log) {
        if !s.config.log_provider_allowed() {
            return Err(ApiError::new(axum::http::StatusCode::SERVICE_UNAVAILABLE, "delivery_failed", "the log provider is disabled on this deployment"));
        }
        to_outbox(s, crate::state::Outgoing { to: msg.to.clone(), subject: None, text: msg.text.clone() });
        return Ok(());
    }
    if let SmsProvider::Http { endpoint, .. } = &p {
        check_url(&s.config, endpoint).await?;
    }
    p.send(&s.http, msg).await.map_err(|e| ApiError::new(axum::http::StatusCode::BAD_GATEWAY, "delivery_failed", e.to_string()))
}

/// Checks a CAPTCHA token if the tenant requires one and has a provider.
pub async fn check_captcha(s: &AppState, tenant_id: TenantId, required: bool, token: Option<&str>, expect: Expectation<'_>) -> Result<(), ApiError> {
    if !required {
        return Ok(());
    }
    let Some(cfg) = captcha(s, tenant_id).await? else { return Ok(()) };
    let token =
        token.filter(|t| !t.is_empty()).ok_or_else(|| ApiError::new(axum::http::StatusCode::BAD_REQUEST, "captcha_required", "complete the CAPTCHA"))?;
    let mut v = CaptchaVerifier::new(cfg, s.http.clone());
    if let Some(ep) = &s.config.captcha_endpoint {
        v = v.with_endpoint(ep.clone());
    }
    v.verify(token, &expect).await.map_err(|e| ApiError::new(axum::http::StatusCode::BAD_REQUEST, "captcha_failed", e.to_string()))
}
