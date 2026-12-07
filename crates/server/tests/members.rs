//! Org membership (`api/members.rs`, `store/members.rs`): service accounts
//! as members, validation, removing someone who is not a member, and
//! replacing a member's roles.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

#[tokio::test]
async fn members_and_their_roles() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = |m: Method, path: String, body: Option<Value>| {
        let (app, tok) = (app.clone(), super_token.clone());
        async move { call(&app, m, BASE, &path, Some(&tok), body).await }
    };
    let (_, alpha) = su(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "alpha", "name": "Alpha"}))).await;
    let (_, beta) = su(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "beta", "name": "Beta"}))).await;
    let (alpha, beta) = (alpha["id"].as_str().unwrap().to_owned(), beta["id"].as_str().unwrap().to_owned());
    let members = format!("/api/v1/orgs/{alpha}/members");
    let (s, sa) = su(Method::POST, "/api/v1/service-accounts".into(), Some(json!({"name": "bot", "org_id": beta}))).await;
    assert_eq!(s, StatusCode::CREATED, "{sa}");
    let sa = sa["id"].as_str().unwrap().to_owned();
    let (_, u) =
        su(Method::POST, "/api/v1/users".into(), Some(json!({"username": "ann", "email": "ann@example.com", "password": "ann's long password"}))).await;
    let ann = u["id"].as_str().unwrap().to_owned();

    // A service account of another org can be added; bad roles, other
    // kinds of id and principals of no tenant cannot.
    let (s, e) = su(Method::POST, members.clone(), Some(json!({"principal_id": sa, "role": "admin"}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{e}");
    let (s, _) = su(Method::POST, members.clone(), Some(json!({"principal_id": ann, "role": "emperor"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = su(Method::POST, members.clone(), Some(json!({"principal_id": beta}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let ghost = format!("{}zzzz", &ann[..ann.len() - 4]);
    let (s, e) = su(Method::POST, members.clone(), Some(json!({"principal_id": ghost}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(e["detail"].as_str().unwrap().contains("does not exist"), "{e}");
    let (_, list) = su(Method::GET, members.clone(), None).await;
    assert!(list["members"].as_array().unwrap().iter().any(|m| m["principal_id"] == sa.as_str() && m["principal_type"] == "sa"), "{list}");

    // Replacing roles: members only, a non-empty set of known roles.
    let (s, _) = su(Method::PUT, format!("{members}/{ann}"), Some(json!({"roles": ["admin"]}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "not a member yet");
    su(Method::POST, members.clone(), Some(json!({"principal_id": ann}))).await;
    for bad in [json!([]), json!(["emperor"])] {
        let (s, _) = su(Method::PUT, format!("{members}/{ann}"), Some(json!({"roles": bad}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    // Handing out ownership takes ownership, which the platform token
    // does not have.
    let (s, _) = su(Method::PUT, format!("{members}/{ann}"), Some(json!({"roles": ["admin", "owner"]}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, e) = su(Method::PUT, format!("{members}/{ann}"), Some(json!({"roles": ["admin"]}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{e}");
    let ann_session = browser_sign_in(&app, BASE, "ann", "ann's long password").await;
    let r = ui_call(&app, BASE, Method::PATCH, &format!("/api/v1/orgs/{alpha}"), &ann_session, Some(json!({"name": "Alpha Inc"}))).await;
    assert_eq!(r.status, StatusCode::OK, "an admin now: {}", String::from_utf8_lossy(&r.body));
    let (s, _) = su(Method::PUT, format!("{members}/{ann}"), Some(json!({"roles": ["member"]}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let r = ui_call(&app, BASE, Method::PATCH, &format!("/api/v1/orgs/{alpha}"), &ann_session, Some(json!({"name": "Alpha Ltd"}))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "admin was taken away");

    // Removing works once.
    let (s, _) = su(Method::DELETE, format!("{members}/{sa}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = su(Method::DELETE, format!("{members}/{sa}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}
