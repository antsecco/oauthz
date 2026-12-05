//! OpenTelemetry export and W3C trace context propagation (own process:
//! it sets the OTLP environment variables and a global tracer).

use std::sync::{Arc, Mutex};

use tracing_subscriber::layer::SubscriberExt as _;

#[tokio::test(flavor = "multi_thread")]
async fn traces_are_exported_and_propagated() {
    // A stand-in OTLP/HTTP collector.
    let seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let s2 = seen.clone();
    let app = axum::Router::new().route(
        "/v1/traces",
        axum::routing::post(move |body: axum::body::Bytes| {
            let seen = s2.clone();
            async move {
                seen.lock().unwrap().push(body.to_vec());
                ""
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    // SAFETY: set before any other thread reads the environment.
    unsafe { std::env::set_var("OTEL_EXPORTER_OTLP_ENDPOINT", format!("http://{addr}")) };

    let provider = tokio::task::spawn_blocking(|| oauthz_server::telemetry::provider().unwrap().expect("enabled")).await.unwrap();
    let subscriber = tracing_subscriber::registry().with(oauthz_server::telemetry::layer(&provider));
    let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let injected = tracing::subscriber::with_default(subscriber, || {
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/oauth/token?code=secret-code")
            .header("traceparent", format!("00-{trace_id}-00f067aa0ba902b7-01"))
            .body(())
            .unwrap();
        let span = oauthz_server::telemetry::request_span(&req);
        let _g = span.enter();
        let mut h = reqwest::header::HeaderMap::new();
        oauthz_server::telemetry::inject(&mut h);
        h.get("traceparent").map(|v| v.to_str().unwrap().to_owned())
    });
    // Outgoing calls continue the caller's trace, as a child span.
    let tp = injected.expect("traceparent injected");
    assert!(tp.starts_with(&format!("00-{trace_id}-")), "{tp}");
    assert!(!tp.contains("00f067aa0ba902b7"), "a new span id: {tp}");

    tokio::task::spawn_blocking(move || provider.force_flush().unwrap()).await.unwrap();
    let bodies = seen.lock().unwrap().concat();
    let id: Vec<u8> = (0..16).map(|i| u8::from_str_radix(&trace_id[2 * i..2 * i + 2], 16).unwrap()).collect();
    assert!(bodies.windows(16).any(|w| w == id.as_slice()), "the exported span carries the incoming trace id");
    assert!(bodies.windows(15).any(|w| w == b"POST /oauth/tok"), "span named after method and path");
    assert!(!bodies.windows(11).any(|w| w == b"secret-code"), "query strings are never recorded");
}
