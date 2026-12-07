//! The breached-password check (`passwords.rs`) fails open: when the range
//! service can't be called, or answers with an error, a new password is
//! judged on the rest of the policy alone.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::json;

/// Creates a user with the breach check on; returns the response status.
async fn create_user(c: Ctx) -> StatusCode {
    let su = Some(c.super_token.as_str());
    let (_, mut settings) = call(&c.app, Method::GET, BASE, "/api/v1/tenant/settings", su, None).await;
    settings["password_check_breached"] = json!(true);
    let (s, b) = call(&c.app, Method::PUT, BASE, "/api/v1/tenant/settings", su, Some(settings)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, b) = call(&c.app, Method::POST, BASE, "/api/v1/users", su, Some(json!({"username": "kim", "password": "kim's long password"}))).await;
    assert!(s != StatusCode::BAD_REQUEST, "{b}");
    s
}

#[tokio::test]
async fn breach_check_fails_open() {
    if std::env::var("OAUTHZ_TEST_DATABASE_URL").is_err() {
        return;
    }
    // The service answers 500.
    let down = axum::Router::new().fallback(|| async { StatusCode::INTERNAL_SERVER_ERROR });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/range/", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, down).await.unwrap() });
    let c = setup_with(move |c| c.breach_range_url = url).await.unwrap();
    assert_eq!(create_user(c).await, StatusCode::CREATED);

    // The outbound guard refuses the service's URL (plain http to a
    // private address).
    let c = setup_with(|c| {
        c.breach_range_url = "http://127.0.0.1:1/range/".into();
        c.allow_private_outbound = false;
    })
    .await
    .unwrap();
    assert_eq!(create_user(c).await, StatusCode::CREATED);
}
