//! User administration (`api/users.rs`): what administrators may do to
//! other accounts and to their own, sessions, credentials, invitations and
//! personal access tokens.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

#[tokio::test]
async fn administering_users() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = |m: Method, path: String, body: Option<Value>| {
        let (app, tok) = (app.clone(), super_token.clone());
        async move { call(&app, m, BASE, &path, Some(&tok), body).await }
    };
    let user = |name: &'static str| async move {
        let (s, u) = su(
            Method::POST,
            "/api/v1/users".into(),
            Some(json!({"username": name, "email": format!("{name}@example.com"), "password": format!("{name}'s long password")})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{u}");
        u["id"].as_str().unwrap().to_owned()
    };
    let admin = user("admin").await;
    let alice = user("alice").await;
    let bob = user("bob").await;
    let tenant = get(&app, BASE, "/api/v1/context").await.1["tenant_id"].as_str().unwrap().to_owned();
    let (s, e) = su(Method::POST, "/api/v1/authz/tuples".into(), Some(json!({"writes": [format!("tenant:{tenant}#admin@user:{admin}")]}))).await;
    assert!(s.is_success(), "{e}");
    let ac = browser_sign_in(&app, BASE, "admin", "admin's long password").await;
    let ui = |m: Method, path: String, body: Option<Value>| {
        let (app, ac) = (app.clone(), ac.clone());
        async move { ui_call(&app, BASE, m, &path, &ac, body).await }
    };

    // Administrators can't lock themselves out or delete themselves.
    let r = ui(Method::PUT, format!("/api/v1/users/{admin}/state"), Some(json!({"state": "disabled"}))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&r.body));
    let r = ui(Method::DELETE, format!("/api/v1/users/{admin}"), None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // Anyone reads their own account and tokens.
    let ali = browser_sign_in(&app, BASE, "alice", "alice's long password").await;
    let r = ui_call(&app, BASE, Method::GET, &format!("/api/v1/users/{alice}"), &ali, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["id"], alice.as_str());
    let r = ui_call(&app, BASE, Method::GET, &format!("/api/v1/users/{bob}"), &ali, None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let pat = ui_call(&app, BASE, Method::POST, "/api/v1/me/tokens", &ali, Some(json!({"name": "cli"}))).await.json();
    let pat_id = pat["id"].as_str().unwrap_or_else(|| panic!("{pat}")).to_owned();
    let r = ui_call(&app, BASE, Method::GET, &format!("/api/v1/users/{alice}/tokens"), &ali, None).await;
    assert_eq!(r.json()["tokens"].as_array().map(Vec::len), Some(1), "{}", r.json());
    // An administrator revokes it; the owner can revoke their own too.
    let r = ui(Method::DELETE, format!("/api/v1/users/{alice}/tokens/{pat_id}"), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", String::from_utf8_lossy(&r.body));
    let pat = ui_call(&app, BASE, Method::POST, "/api/v1/me/tokens", &ali, Some(json!({"name": "cli2"}))).await.json();
    let r = ui_call(&app, BASE, Method::DELETE, &format!("/api/v1/users/{alice}/tokens/{}", pat["id"].as_str().unwrap()), &ali, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = ui_call(&app, BASE, Method::GET, &format!("/api/v1/users/{alice}/tokens"), &ali, None).await;
    assert_eq!(r.json()["tokens"].as_array().map(|t| t.iter().filter(|t| t["revoked_at"].is_null()).count()), Some(0), "{}", r.json());

    // Credentials: an administrator removes a user's authenticator.
    let enroll = ui_call(&app, BASE, Method::POST, "/api/v1/me/totp", &ali, Some(json!({}))).await;
    assert!(enroll.status.is_success(), "{}", String::from_utf8_lossy(&enroll.body));
    let creds = ui(Method::GET, format!("/api/v1/users/{alice}/credentials"), None).await.json();
    let cid =
        creds["credentials"].as_array().unwrap().iter().find(|c| c["kind"] == "totp").unwrap_or_else(|| panic!("{creds}"))["id"].as_str().unwrap().to_owned();
    let r = ui(Method::DELETE, format!("/api/v1/users/{alice}/credentials/{cid}"), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", String::from_utf8_lossy(&r.body));
    let creds = ui(Method::GET, format!("/api/v1/users/{alice}/credentials"), None).await.json();
    assert!(creds["credentials"].as_array().unwrap().iter().all(|c| c["kind"] != "totp"), "{creds}");

    // Sessions: one ended by an administrator, a foreign one not found.
    let sessions = ui(Method::GET, format!("/api/v1/users/{alice}/sessions"), None).await.json();
    let sid = sessions["sessions"][0]["id"].as_str().unwrap_or_else(|| panic!("{sessions}")).to_owned();
    let admin_sid = ui(Method::GET, format!("/api/v1/users/{admin}/sessions"), None).await.json()["sessions"][0]["id"].as_str().unwrap().to_owned();
    let r = ui(Method::DELETE, format!("/api/v1/users/{alice}/sessions/{admin_sid}"), None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "another user's session");
    let r = ui(Method::DELETE, format!("/api/v1/users/{alice}/sessions/{sid}"), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = ui_call(&app, BASE, Method::GET, "/api/v1/me", &ali, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "signed out");

    // A new password, keeping the user's sessions.
    let bc = browser_sign_in(&app, BASE, "bob", "bob's long password").await;
    let r = ui(Method::PUT, format!("/api/v1/users/{bob}/password"), Some(json!({"password": "bob's brand new password", "end_sessions": false}))).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(ui_call(&app, BASE, Method::GET, "/api/v1/me", &bc, None).await.status, StatusCode::OK);
    // By default a new password signs the user out.
    let r = ui(Method::PUT, format!("/api/v1/users/{bob}/password"), Some(json!({"password": "bob's third long password"}))).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(ui_call(&app, BASE, Method::GET, "/api/v1/me", &bc, None).await.status, StatusCode::UNAUTHORIZED);
    // Only active users get invitations.
    let r = ui(Method::PUT, format!("/api/v1/users/{bob}/state"), Some(json!({"state": "disabled"}))).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = ui(Method::POST, format!("/api/v1/users/{bob}/invite"), None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Deleting a user signs them out everywhere.
    let r = ui(Method::DELETE, format!("/api/v1/users/{bob}"), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = ui(Method::GET, format!("/api/v1/users/{bob}"), None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let (_, audit) = su(Method::GET, format!("/api/v1/audit?event_type=user.deleted&resource_id={bob}"), None).await;
    assert_eq!(audit["events"].as_array().map(Vec::len), Some(1), "{audit}");
}

#[tokio::test]
async fn impersonators_find_users() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let (s, u) = call(
        &app,
        Method::POST,
        BASE,
        "/api/v1/users",
        Some(&super_token),
        Some(json!({"username": "support", "email": "support@example.com", "password": "support's long password"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let support = u["id"].as_str().unwrap().to_owned();
    let (_, role) =
        call(&app, Method::POST, BASE, "/api/v1/roles", Some(&super_token), Some(json!({"key": "s", "name": "S", "permissions": ["impersonator"]}))).await;
    call(
        &app,
        Method::POST,
        BASE,
        &format!("/api/v1/roles/{}/assignees", role["id"].as_str().unwrap()),
        Some(&super_token),
        Some(json!({"assignee_id": support})),
    )
    .await;
    let c = browser_sign_in(&app, BASE, "support", "support's long password").await;
    let r = ui_call(&app, BASE, Method::GET, "/api/v1/users?q=supp", &c, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["total"], 1);
}
