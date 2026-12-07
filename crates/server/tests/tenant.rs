//! Tenant settings and delivery providers (`api/tenant.rs`): branding
//! validation, editing a redacted provider configuration, test messages,
//! removing a provider and the log provider on public deployments.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use oauthz_domain::webhook::{SIGNATURE_HEADER, verify};
use serde_json::{Value, json};

#[tokio::test]
async fn providers_keep_secrets_send_and_go() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = |m: Method, path: &'static str, body: Option<Value>| {
        let (app, tok) = (app.clone(), super_token.clone());
        async move { call(&app, m, BASE, path, Some(&tok), body).await }
    };

    let (s, e) = su(Method::PATCH, "/api/v1/tenant", Some(json!({"branding": {"logo_url": "javascript:alert(1)"}}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");

    // A redacted configuration sent back keeps the stored secret.
    let key = "k".repeat(32);
    let (url, seen) = receiver(json!({})).await;
    let (s, b) =
        su(Method::PUT, "/api/v1/tenant/providers/email", Some(json!({"provider": "http", "endpoint": "http://127.0.0.1:1/x", "signing_key": key}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["config"]["signing_key"], "***");
    let (s, b) = su(Method::PUT, "/api/v1/tenant/providers/email", Some(json!({"provider": "http", "endpoint": url, "signing_key": "***"}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, _) = su(Method::POST, "/api/v1/tenant/providers/email/test", Some(json!({"to": "ops@example.com"}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    {
        let seen = seen.lock().unwrap();
        let (h, v) = seen.last().unwrap();
        assert_eq!(v["to"], "ops@example.com", "{v}");
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        verify(h[SIGNATURE_HEADER].to_str().unwrap(), &key, h["x-raw-body"].as_bytes(), now, 300).expect("signed with the original key");
    }

    // SMS goes the same way; other kinds cannot be tested.
    let (s, b) = su(Method::PUT, "/api/v1/tenant/providers/sms", Some(json!({"provider": "http", "endpoint": url, "signing_key": key}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, _) = su(Method::POST, "/api/v1/tenant/providers/sms/test", Some(json!({"to": "+15555550100"}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(seen.lock().unwrap().last().unwrap().1["to"], "+15555550100");
    let (s, _) = su(Method::POST, "/api/v1/tenant/providers/captcha/test", Some(json!({"to": "x"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = su(Method::PUT, "/api/v1/tenant/providers/sms", Some(json!({"provider": "http"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "incomplete configurations are refused");
    let (s, _) = su(Method::PUT, "/api/v1/tenant/providers/pigeon", Some(json!({"provider": "log"}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // The development outbox keeps the latest 100 messages.
    let (s, _) = su(Method::PUT, "/api/v1/tenant/providers/sms", Some(json!({"provider": "log"}))).await;
    assert_eq!(s, StatusCode::OK);
    for i in 0..101 {
        let (s, _) = call(&app, Method::POST, BASE, "/api/v1/tenant/providers/sms/test", Some(&super_token), Some(json!({"to": format!("+1555{i:07}")}))).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
    }
    let (kept, oldest) = {
        let outbox = state.outbox.lock().unwrap();
        (outbox.len(), outbox.front().unwrap().to.clone())
    };
    assert_eq!(kept, 100);
    assert_eq!(oldest, "+15550000001", "the oldest message went");

    // Removing a provider works once.
    let (s, _) = su(Method::DELETE, "/api/v1/tenant/providers/sms", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = su(Method::DELETE, "/api/v1/tenant/providers/sms", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, b) = su(Method::GET, "/api/v1/tenant/providers", None).await;
    assert!(b["sms"]["config"].is_null(), "{b}");
    assert_eq!(b["email"]["config"]["signing_key"], "***", "{b}");
}

#[tokio::test]
async fn public_deployments_refuse_the_log_provider() {
    let Some(Ctx { app, state, super_token, _guard: _g, .. }) = setup_with(|c| {
        c.allow_log_provider = false;
        c.email_provider = None;
        c.sms_provider = None;
    })
    .await
    else {
        return;
    };
    let (s, e) = call(&app, Method::PUT, BASE, "/api/v1/tenant/providers/email", Some(&super_token), Some(json!({"provider": "log"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
    assert!(e["detail"].as_str().unwrap().contains("log provider"), "{e}");

    // A log provider stored earlier no longer delivers.
    let (_, t) = call(&app, Method::GET, BASE, "/api/v1/tenant", Some(&super_token), None).await;
    let tenant: oauthz_zid::TenantId = t["tenant"]["id"].as_str().unwrap().parse().unwrap();
    for kind in ["email", "sms"] {
        let sealed = state.sealer.seal(&oauthz_store::providers::seal_context(tenant, kind), br#"{"provider": "log"}"#);
        sqlx::query("INSERT INTO tenant_providers (tenant_id, kind, config_sealed) VALUES ($1, $2, $3)")
            .bind(tenant.to_string())
            .bind(kind)
            .bind(sealed)
            .execute(&state.db)
            .await
            .unwrap();
        let (s, e) =
            call(&app, Method::POST, BASE, &format!("/api/v1/tenant/providers/{kind}/test"), Some(&super_token), Some(json!({"to": "+15555550100"}))).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{e}");
    }
}
