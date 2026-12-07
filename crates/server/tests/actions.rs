//! Actions (`actions_runtime.rs`, `store/actions.rs`, `api/actions.rs`):
//! deliveries that fail and are retried, fire-and-forget targets, managing
//! targets and executions, synchronous calls that misbehave, and the worker
//! without a database.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

/// An endpoint answering every POST with `status` and `body`; counts hits.
async fn endpoint(status: u16, body: &'static str) -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let app = axum::Router::new().fallback(move || {
        let h = h.clone();
        async move {
            h.fetch_add(1, Ordering::SeqCst);
            (StatusCode::from_u16(status).unwrap(), body)
        }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}/hook"), hits)
}

/// A URL nothing listens on.
async fn closed() -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    drop(l);
    format!("http://{addr}/hook")
}

#[tokio::test]
async fn deliveries_targets_and_calls() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = |m: Method, path: &str, body: Option<Value>| {
        let (app, tok, path) = (app.clone(), super_token.clone(), path.to_owned());
        async move { call(&app, m, BASE, &path, Some(&tok), body).await }
    };
    let target = |name: &'static str, kind: &'static str, url: String, interrupt: bool| async move {
        let (s, t) = su(
            Method::POST,
            "/api/v1/actions/targets",
            Some(json!({"name": name, "target_type": kind, "endpoint": url, "timeout_ms": 2000, "interrupt_on_error": interrupt})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{t}");
        t["id"].as_str().unwrap().to_owned()
    };

    // Only http(s) endpoints.
    let (s, _) = su(Method::POST, "/api/v1/actions/targets", Some(json!({"name": "x", "target_type": "webhook", "endpoint": "ftp://hooks.example"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Event deliveries: a failing webhook is retried later, an unreachable
    // one too; an async target counts any answer as delivered.
    let (fail_url, fail_hits) = endpoint(503, "busy").await;
    let (async_url, async_hits) = endpoint(500, "ignored").await;
    let failing = target("failing", "webhook", fail_url, false).await;
    let unreachable = target("unreachable", "webhook", closed().await, false).await;
    let fire = target("fire", "async", async_url, false).await;
    let (s, e) = su(Method::PUT, "/api/v1/actions/executions", Some(json!({"condition": "event:user.*", "target_ids": [failing, unreachable, fire]}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{e}");
    let (s, _) = su(Method::POST, "/api/v1/users", Some(json!({"username": "ann", "email": "ann@example.com"}))).await;
    assert_eq!(s, StatusCode::CREATED);
    assert!(oauthz_server::actions_runtime::run_once(&state).await.unwrap() >= 3);
    assert!(fail_hits.load(Ordering::SeqCst) >= 1 && async_hits.load(Ordering::SeqCst) >= 1);
    let deliveries = |id: String| async move { su(Method::GET, &format!("/api/v1/actions/targets/{id}/deliveries"), None).await.1["deliveries"][0].clone() };
    let d = deliveries(failing.clone()).await;
    assert_eq!((d["status"].as_str(), d["last_status"].as_i64()), (Some("pending"), Some(503)), "{d}");
    assert!(d["last_error"].as_str().unwrap().contains("busy"), "{d}");
    let d = deliveries(unreachable.clone()).await;
    assert_eq!(d["status"], "pending", "{d}");
    assert!(d["last_status"].is_null() && !d["last_error"].as_str().unwrap().is_empty(), "{d}");
    let d = deliveries(fire.clone()).await;
    assert_eq!(d["status"], "succeeded", "{d}");

    // Executions: unknown targets are refused, an empty list removes one,
    // and deleting a target takes it out of every execution.
    let missing = format!("{}zzzz", &failing[..failing.len() - 4]);
    let (s, _) = su(Method::PUT, "/api/v1/actions/executions", Some(json!({"condition": "event:org.*", "target_ids": [missing]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    su(Method::PUT, "/api/v1/actions/executions", Some(json!({"condition": "event:org.*", "target_ids": [failing]}))).await;
    let (s, _) = su(Method::PUT, "/api/v1/actions/executions", Some(json!({"condition": "event:org.*", "target_ids": []}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    for id in [&failing, &unreachable] {
        let (s, _) = su(Method::DELETE, &format!("/api/v1/actions/targets/{id}"), None).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
    }
    let (s, _) = su(Method::DELETE, &format!("/api/v1/actions/targets/{failing}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, ex) = su(Method::GET, "/api/v1/actions/executions", None).await;
    assert_eq!(ex["executions"], json!([{"condition": "event:user.*", "target_ids": [fire]}]), "{ex}");
    let (s, _) = su(Method::DELETE, &format!("/api/v1/actions/targets/{fire}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, ex) = su(Method::GET, "/api/v1/actions/executions", None).await;
    assert_eq!(ex["executions"], json!([]), "an execution without targets is gone: {ex}");

    // Synchronous calls: a webhook's answer is ignored, a call's bad JSON,
    // error status or silence is skipped, unless the target interrupts.
    let tenant: oauthz_zid::TenantId = get(&app, BASE, "/api/v1/context").await.1["tenant_id"].as_str().unwrap().parse().unwrap();
    let (ok_url, _) = endpoint(200, r#"{"replaced": true}"#).await;
    let (bad_json, _) = endpoint(200, "not json").await;
    let (err_url, _) = endpoint(500, "").await;
    let ids = [
        target("notify", "webhook", ok_url, false).await,
        target("bad-json", "call", bad_json, false).await,
        target("error", "call", err_url.clone(), false).await,
        target("silent", "call", closed().await, false).await,
    ];
    let (s, e) = su(Method::PUT, "/api/v1/actions/executions", Some(json!({"condition": "request:orgs.create", "target_ids": ids}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{e}");
    let candidates = ["request:orgs.create".to_owned()];
    let out = oauthz_server::actions_runtime::invoke_sync(&state, tenant, &candidates, json!({"org": "a"})).await.unwrap();
    assert_eq!(out, json!({"org": "a"}), "nothing replaced the payload");
    let strict = target("strict", "call", err_url, true).await;
    su(Method::PUT, "/api/v1/actions/executions", Some(json!({"condition": "request:orgs.create", "target_ids": [strict]}))).await;
    let err = oauthz_server::actions_runtime::invoke_sync(&state, tenant, &candidates, json!({"org": "a"})).await.unwrap_err();
    assert!(err.to_string().contains("HTTP 500"), "{err}");

    // A chain runs in the order given, a target listed twice twice.
    let (a, b) = (ids[1].clone(), ids[2].clone());
    let (s, e) = su(Method::PUT, "/api/v1/actions/executions", Some(json!({"condition": "request:orgs.create", "target_ids": [b, a, b]}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{e}");
    let chain = oauthz_store::actions::resolve_sync(&state.db, &state.sealer, tenant, &candidates).await.unwrap();
    let names: Vec<_> = chain.iter().map(|t| t.target.name.as_str()).collect();
    assert_eq!(names, ["error", "bad-json", "error"]);
}

#[tokio::test]
async fn worker_without_a_database() {
    let Ctx { state, _guard: _g, .. } = skip_without_db!();
    state.db.close().await;
    let (tx, rx) = tokio::sync::watch::channel(false);
    let worker = oauthz_server::actions_runtime::spawn_worker(state.clone(), rx);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    tx.send(true).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), worker).await.expect("stops").unwrap();
}

#[tokio::test]
async fn worker_delivers_on_notify() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let (url, hits) = endpoint(204, "").await;
    let (_, t) =
        call(&app, Method::POST, BASE, "/api/v1/actions/targets", Some(&super_token), Some(json!({"name": "hook", "target_type": "webhook", "endpoint": url})))
            .await;
    let (s, _) =
        call(&app, Method::PUT, BASE, "/api/v1/actions/executions", Some(&super_token), Some(json!({"condition": "event:user.*", "target_ids": [t["id"]]})))
            .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (tx, rx) = tokio::sync::watch::channel(false);
    let worker = oauthz_server::actions_runtime::spawn_worker(state.clone(), rx);
    // Let it go idle (listening), then wake it with new events.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    for name in ["ann", "ben"] {
        let (s, _) =
            call(&app, Method::POST, BASE, "/api/v1/users", Some(&super_token), Some(json!({"username": name, "email": format!("{name}@example.com")}))).await;
        assert_eq!(s, StatusCode::CREATED);
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while hits.load(Ordering::SeqCst) < 2 {
        assert!(std::time::Instant::now() < deadline, "delivered after NOTIFY");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    tx.send(true).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), worker).await.expect("stops").unwrap();
}

/// A raw HTTP endpoint that answers `200` with a body shorter than its
/// `Content-Length`, then hangs up.
async fn truncated() -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let mut buf = vec![0u8; 64 * 1024];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nabc").await;
        }
    });
    format!("http://{addr}/hook")
}

/// Delivery failures past the request: an endpoint refused when sending
/// (it changed since it was registered), a response cut off mid-body, and
/// an outcome that cannot be recorded. Each leaves the delivery to retry.
#[tokio::test]
async fn delivery_failures_are_retried() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = |m: Method, path: &str, body: Option<Value>| {
        let (app, tok, path) = (app.clone(), super_token.clone(), path.to_owned());
        async move { call(&app, m, BASE, &path, Some(&tok), body).await }
    };
    let target = async |name: &str, url: String| {
        let (s, t) = su(Method::POST, "/api/v1/actions/targets", Some(json!({"name": name, "target_type": "webhook", "endpoint": url}))).await;
        assert_eq!(s, StatusCode::CREATED, "{t}");
        t["id"].as_str().unwrap().to_owned()
    };
    // The endpoint that breaks the deliveries table while it is called.
    let db = state.db.clone();
    let breaker = axum::Router::new().fallback(move || {
        let db = db.clone();
        async move {
            sqlx::query("ALTER TABLE action_deliveries RENAME TO action_deliveries_gone").execute(&db).await.unwrap();
            StatusCode::OK
        }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let breaker_url = format!("http://{}/hook", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, breaker).await.unwrap() });

    let refused = target("refused", "https://hooks.example/x".into()).await;
    let cut = target("cut", truncated().await).await;
    let (s, e) = su(Method::PUT, "/api/v1/actions/executions", Some(json!({"condition": "event:user.*", "target_ids": [refused, cut]}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{e}");
    sqlx::query("UPDATE action_targets SET endpoint = 'ftp://hooks.example/x' WHERE id = $1").bind(&refused).execute(&state.db).await.unwrap();
    assert_eq!(su(Method::POST, "/api/v1/users", Some(json!({"username": "ann"}))).await.0, StatusCode::CREATED);
    assert_eq!(oauthz_server::actions_runtime::run_once(&state).await.unwrap(), 2);
    let delivery = async |id: &str| su(Method::GET, &format!("/api/v1/actions/targets/{id}/deliveries"), None).await.1["deliveries"][0].clone();
    let d = delivery(&refused).await;
    assert_eq!(d["status"], "pending", "{d}");
    assert!(d["last_status"].is_null() && d["last_error"].as_str().unwrap().contains("endpoint refused"), "{d}");
    let d = delivery(&cut).await;
    assert_eq!((d["status"].as_str(), d["last_status"].as_i64()), (Some("pending"), Some(200)), "a cut-off answer is no delivery: {d}");
    // Both retries would come due again if the calls below took longer than
    // the backoff; drop them so that the next run claims only the breaker's.
    sqlx::query("DELETE FROM action_deliveries WHERE target_id = ANY($1)").bind([&refused, &cut]).execute(&state.db).await.unwrap();

    // The outcome of a delivery that can't be recorded is logged; the
    // delivery stays claimed and comes back when its lease runs out.
    let (s, e) = su(Method::PUT, "/api/v1/actions/executions", Some(json!({"condition": "event:user.*", "target_ids": []}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{e}");
    let broken = target("breaker", breaker_url).await;
    su(Method::PUT, "/api/v1/actions/executions", Some(json!({"condition": "event:org.*", "target_ids": [broken]}))).await;
    assert_eq!(su(Method::POST, "/api/v1/orgs", Some(json!({"slug": "o", "name": "O"}))).await.0, StatusCode::CREATED);
    assert_eq!(oauthz_server::actions_runtime::run_once(&state).await.unwrap(), 1);
    sqlx::query("ALTER TABLE action_deliveries_gone RENAME TO action_deliveries").execute(&state.db).await.unwrap();
    let d = delivery(&broken).await;
    assert_ne!(d["status"], "succeeded", "{d}");
    assert!(d["last_status"].is_null(), "{d}");
}
