//! Custom roles (`api/roles.rs`, `store/roles.rs`): validation, unique keys,
//! who sees and changes a role, assigning to users, service accounts and
//! teams, unassigning and deleting. Impersonation through roles is in
//! `http::custom_roles_and_impersonation`.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

#[tokio::test]
async fn role_lifecycle_and_assignees() {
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
    let alice = user("alice").await;
    let carol = user("carol").await;
    user("bob").await;
    let (_, org) = su(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "alpha", "name": "Alpha"}))).await;
    let alpha = org["id"].as_str().unwrap().to_owned();
    let (s, _) = su(Method::POST, format!("/api/v1/orgs/{alpha}/members"), Some(json!({"principal_id": carol, "role": "admin"}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    // Validation and unique keys.
    let (s, e) = su(Method::POST, "/api/v1/roles".into(), Some(json!({"key": "blank", "name": "  ", "permissions": []}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
    let (s, role) = su(Method::POST, "/api/v1/roles".into(), Some(json!({"key": "auditors", "name": "Auditors", "permissions": ["auditor"]}))).await;
    assert_eq!(s, StatusCode::CREATED, "{role}");
    let id = role["id"].as_str().unwrap().to_owned();
    let (s, e) = su(Method::POST, "/api/v1/roles".into(), Some(json!({"key": "auditors", "name": "Again", "permissions": []}))).await;
    assert_eq!(s, StatusCode::CONFLICT, "{e}");
    assert!(e["detail"].as_str().unwrap().contains("\"auditors\" already exists"), "{e}");
    let missing_org = format!("{}zzzz", &alpha[..alpha.len() - 4]);
    let (s, e) = su(Method::POST, "/api/v1/roles".into(), Some(json!({"org_id": missing_org, "key": "x", "name": "X"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{e}");

    // Patching: the name is checked when given; permissions alone are fine.
    let (s, _) = su(Method::PATCH, format!("/api/v1/roles/{id}"), Some(json!({"name": ""}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, r) = su(Method::PATCH, format!("/api/v1/roles/{id}"), Some(json!({"permissions": ["auditor", "impersonator"]}))).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["name"], "Auditors");

    // Assignees: users, service accounts and teams; nothing else, nothing missing.
    let (_, sa) = su(Method::POST, "/api/v1/service-accounts".into(), Some(json!({"name": "bot", "org_id": alpha}))).await;
    let sa = sa["id"].as_str().unwrap().to_owned();
    let (s, team) = su(Method::POST, "/api/v1/teams".into(), Some(json!({"org_id": alpha, "slug": "ops", "name": "Ops"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{team}");
    let team = team["id"].as_str().unwrap().to_owned();
    for a in [&alice, &sa, &team] {
        let (s, e) = su(Method::POST, format!("/api/v1/roles/{id}/assignees"), Some(json!({"assignee_id": a}))).await;
        assert_eq!(s, StatusCode::NO_CONTENT, "{a}: {e}");
    }
    let (s, e) = su(Method::POST, format!("/api/v1/roles/{id}/assignees"), Some(json!({"assignee_id": alpha}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "an org is not an assignee: {e}");
    let gone = format!("{}zzzz", &alice[..alice.len() - 4]);
    let (s, e) = su(Method::POST, format!("/api/v1/roles/{id}/assignees"), Some(json!({"assignee_id": gone}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
    assert!(e["detail"].as_str().unwrap().contains("does not exist"), "{e}");
    let (_, list) = su(Method::GET, format!("/api/v1/roles/{id}/assignees"), None).await;
    assert_eq!(list["assignees"].as_array().map(Vec::len), Some(3), "{list}");
    let (_, mine) = su(Method::GET, format!("/api/v1/roles?assignee_id={alice}"), None).await;
    assert_eq!(mine["roles"].as_array().unwrap().iter().map(|r| r["key"].as_str().unwrap()).collect::<Vec<_>>(), ["auditors"]);

    // Unassigning, twice.
    let (s, _) = su(Method::DELETE, format!("/api/v1/roles/{id}/assignees/{sa}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = su(Method::DELETE, format!("/api/v1/roles/{id}/assignees/{sa}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // A tenant role is invisible to someone without rights on the tenant; an org role is
    // theirs to change, with permissions they hold.
    let bc = browser_sign_in(&app, BASE, "bob", "bob's long password").await;
    let r = ui_call(&app, BASE, Method::GET, &format!("/api/v1/roles/{id}"), &bc, None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let cc = browser_sign_in(&app, BASE, "carol", "carol's long password").await;
    let r =
        ui_call(&app, BASE, Method::POST, "/api/v1/roles", &cc, Some(json!({"org_id": alpha, "key": "helpers", "name": "Helpers", "permissions": []}))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    let helpers = r.json()["id"].as_str().unwrap().to_owned();
    let r = ui_call(&app, BASE, Method::PATCH, &format!("/api/v1/roles/{helpers}"), &cc, Some(json!({"permissions": ["member"]}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let r = ui_call(&app, BASE, Method::PATCH, &format!("/api/v1/roles/{helpers}"), &cc, Some(json!({"permissions": ["member", "owner"]}))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "not held: {}", String::from_utf8_lossy(&r.body));

    // Deleting takes the grants with it.
    let (s, _) = su(Method::DELETE, format!("/api/v1/roles/{id}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = su(Method::GET, format!("/api/v1/roles/{id}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, mine) = su(Method::GET, format!("/api/v1/roles?assignee_id={alice}"), None).await;
    assert_eq!(mine["roles"].as_array().map(Vec::len), Some(0));
    let (_, audit) = su(Method::GET, "/api/v1/audit?event_type=role.*".into(), None).await;
    let kinds: Vec<&str> = audit["events"].as_array().unwrap().iter().map(|e| e["event_type"].as_str().unwrap()).collect();
    for k in ["role.created", "role.updated", "role.assigned", "role.unassigned", "role.deleted"] {
        assert!(kinds.contains(&k), "{k}: {kinds:?}");
    }
}

#[tokio::test]
async fn impersonators_cannot_hand_out_impersonation() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = |m: Method, path: String, body: Option<Value>| {
        let (app, tok) = (app.clone(), super_token.clone());
        async move { call(&app, m, BASE, &path, Some(&tok), body).await }
    };
    let mut ids = Vec::new();
    for name in ["boss", "dave"] {
        let (_, u) = su(
            Method::POST,
            "/api/v1/users".into(),
            Some(json!({"username": name, "email": format!("{name}@example.com"), "password": format!("{name}'s long password")})),
        )
        .await;
        ids.push(u["id"].as_str().unwrap().to_owned());
    }
    let tenant = get(&app, BASE, "/api/v1/context").await.1["tenant_id"].as_str().unwrap().to_owned();
    // Both administer the tenant; boss may also impersonate.
    let writes: Vec<String> = ids.iter().map(|u| format!("tenant:{tenant}#admin@user:{u}")).collect();
    let (s, e) = su(Method::POST, "/api/v1/authz/tuples".into(), Some(json!({"writes": writes}))).await;
    assert!(s.is_success(), "{e}");
    let (_, role) = su(Method::POST, "/api/v1/roles".into(), Some(json!({"key": "imp", "name": "Imp", "permissions": ["impersonator"]}))).await;
    su(Method::POST, format!("/api/v1/roles/{}/assignees", role["id"].as_str().unwrap()), Some(json!({"assignee_id": ids[0]}))).await;

    let boss = browser_sign_in(&app, BASE, "boss", "boss's long password").await;
    let r = ui_call(&app, BASE, Method::POST, &format!("/api/v1/users/{}/impersonate", ids[1]), &boss, Some(json!({"reason": "check roles"}))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    let url = url::Url::parse(r.json()["url"].as_str().unwrap()).unwrap();
    let r = hraw(&app, Method::GET, BASE, &format!("{}?{}", url.path(), url.query().unwrap()), &[], None).await;
    let imp = named_cookie(&r, "__Host-oauthz_session").unwrap();
    // Acting as dave, a tenant administrator: roles yes, impersonation no.
    let r = ui_call(&app, BASE, Method::POST, "/api/v1/roles", &imp, Some(json!({"key": "aud", "name": "Aud", "permissions": ["auditor"]}))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    let r = ui_call(&app, BASE, Method::POST, "/api/v1/roles", &imp, Some(json!({"key": "imp2", "name": "Imp2", "permissions": ["impersonator"]}))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&r.body));
}
