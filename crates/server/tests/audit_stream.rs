//! Audit streaming workers (`audit_stream::spawn_workers`) and the
//! transports `http.rs` does not reach: TCP over TLS, standard output, an
//! endpoint that refuses, a file that cannot be opened and a sink that
//! cannot be set up.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use std::sync::{Arc, Mutex};

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

/// A TLS listener collecting the lines it receives.
async fn tls_receiver(dir: &std::path::Path) -> (std::net::SocketAddr, std::path::PathBuf, Arc<Mutex<Vec<String>>>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["logs.internal".to_owned()]).unwrap().self_signed(&key).unwrap();
    let ca = dir.join("logs-ca.pem");
    std::fs::write(&ca, cert.pem()).unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()))
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let got = lines.clone();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else { continue };
            let (acceptor, got) = (acceptor.clone(), got.clone());
            tokio::spawn(async move {
                use tokio::io::AsyncBufReadExt as _;
                let Ok(tls) = acceptor.accept(sock).await else { return };
                let mut r = tokio::io::BufReader::new(tls).lines();
                while let Ok(Some(l)) = r.next_line().await {
                    got.lock().unwrap().push(l);
                }
            });
        }
    });
    (addr, ca, lines)
}

/// A TCP listener that hangs up on every connection.
async fn hanging_up() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            drop(sock);
        }
    });
    addr
}

/// An HTTP endpoint that answers 503 to everything.
async fn refusing_endpoint() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new().fallback(|| async { StatusCode::SERVICE_UNAVAILABLE });
    tokio::spawn(async move { axum::serve(listener, app).await });
    addr
}

#[tokio::test]
async fn workers_ship_and_retry() {
    let dir = std::env::temp_dir().join(format!("oauthz-audit-stream-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let (tls_addr, ca, tls_lines) = tls_receiver(&dir).await;
    let refusing = refusing_endpoint().await;
    let hangup = hanging_up().await;
    let sinks = json!([
        {"name": "vector", "type": "tcp", "address": format!("localhost:{}", tls_addr.port()), "tls": true,
         "server_name": "logs.internal", "ca_file": ca, "poll_interval_ms": 50},
        {"name": "siem", "type": "http", "url": format!("http://{refusing}/ingest"), "poll_interval_ms": 50},
        {"name": "nowhere", "type": "file", "path": dir.join("missing/dir/audit.jsonl")},
        {"name": "out", "type": "stdout", "event_types": ["org.*"]},
        {"name": "hangup", "type": "tcp", "address": hangup.to_string(), "batch_size": 1, "poll_interval_ms": 50},
        {"name": "broken", "type": "tcp", "address": "localhost:1", "tls": true, "ca_file": dir.join("no-such-ca.pem")},
        // TLS without server_name: the address's host (an IPv6 literal) is the name.
        {"name": "literal", "type": "tcp", "address": "[::1]:1", "tls": true, "ca_file": ca, "poll_interval_ms": 50}
    ]);
    let parsed = oauthz_server::audit_stream::parse(&sinks.to_string()).unwrap();
    let Some(Ctx { app, state, super_token, _guard: _g, .. }) = setup_with(move |c| c.audit_sinks = parsed).await else {
        return;
    };
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let workers = oauthz_server::audit_stream::spawn_workers(state.clone(), stopped);
    let (s, org) = call(&app, Method::POST, BASE, "/api/v1/orgs", Some(&super_token), Some(json!({"slug": "logged", "name": "Logged"}))).await;
    assert_eq!(s, StatusCode::CREATED);

    // TLS: the org's creation arrives, verified against the sink's CA.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let found = tls_lines.lock().unwrap().iter().filter_map(|l| serde_json::from_str::<Value>(l).ok()).any(|e| e["resource_id"] == org["id"]);
        if found {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "nothing streamed over TLS");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    // Standard output takes its share; refusing sinks keep theirs queued.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while oauthz_store::audit::stream::backlog(&state.db, "out").await.unwrap() > 0 {
        assert!(std::time::Instant::now() < deadline, "stdout sink did not drain");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    for sink in ["siem", "nowhere", "literal"] {
        assert!(oauthz_store::audit::stream::backlog(&state.db, sink).await.unwrap() > 0, "{sink}");
    }
    // Failures are counted once a delivery attempt returns: the refusing
    // HTTP sink's, and those of a peer that hangs up, which fails a write
    // sooner or later (the sink reconnects and keeps the batch).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let m = raw(&app, Method::GET, "/metrics", &[], None).await;
        let text = String::from_utf8_lossy(&m.body).into_owned();
        // The series appear at a sink's first use, so read the counts.
        let failures = |k: &str| -> f64 {
            let series = format!(r#"oauthz_audit_sink_failures_total{{sink="{k}"}} "#);
            text.lines().find_map(|l| l.strip_prefix(&series)).and_then(|v| v.trim().parse().ok()).unwrap_or(0.0)
        };
        if failures("siem") > 0.0 && failures("hangup") > 0.0 {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "sink failures were not counted: {text}");
        call(&app, Method::POST, BASE, "/api/v1/orgs", Some(&super_token), Some(json!({"slug": format!("o{}", rand::random::<u32>()), "name": "More"}))).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    // Workers stop with the server.
    stop.send(true).unwrap();
    for w in workers {
        tokio::time::timeout(std::time::Duration::from_secs(5), w).await.expect("worker stopped").unwrap();
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// A worker whose queue cannot be read keeps retrying: it neither ships
/// nor samples a backlog, the events stay queued and it still stops with
/// the server.
#[tokio::test]
async fn workers_survive_an_unreadable_queue() {
    let parsed = oauthz_server::audit_stream::parse(&json!([{"name": "out", "type": "stdout", "poll_interval_ms": 50}]).to_string()).unwrap();
    let Some(Ctx { app, state, super_token, _guard: _g, .. }) = setup_with(move |c| c.audit_sinks = parsed).await else {
        return;
    };
    assert_eq!(call(&app, Method::POST, BASE, "/api/v1/orgs", Some(&super_token), Some(json!({"slug": "q", "name": "Q"}))).await.0, StatusCode::CREATED);
    sqlx::query("ALTER TABLE audit_sink_queue RENAME TO audit_sink_queue_gone").execute(&state.db).await.unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let workers = oauthz_server::audit_stream::spawn_workers(state.clone(), stopped);
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let m = raw(&app, Method::GET, "/metrics", &[], None).await;
    let text = String::from_utf8_lossy(&m.body).into_owned();
    assert!(!text.contains(r#"oauthz_audit_sink_backlog{sink="out"}"#), "no backlog could be sampled: {text}");
    stop.send(true).unwrap();
    for w in workers {
        tokio::time::timeout(std::time::Duration::from_secs(5), w).await.expect("worker stopped").unwrap();
    }
    sqlx::query("ALTER TABLE audit_sink_queue_gone RENAME TO audit_sink_queue").execute(&state.db).await.unwrap();
    assert!(oauthz_store::audit::stream::backlog(&state.db, "out").await.unwrap() > 0, "the events wait for the next start");
}
