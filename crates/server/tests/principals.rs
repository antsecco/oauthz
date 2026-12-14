//! Service accounts, personal access tokens, tenant administration and
//! project deletion (`api/principals.rs`, `api/system.rs`,
//! `store/projects.rs`): org confinement of tokens, who sees which service
//! account, accounts that would disable or delete themselves, and the
//! confirmation a tenant deletion needs.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

#[tokio::test]
async fn service_accounts_and_tokens() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = |m: Method, path: String, body: Option<Value>| {
        let (app, tok) = (app.clone(), super_token.clone());
        async move { call(&app, m, BASE, &path, Some(&tok), body).await }
    };
    let org = |slug: &'static str, parent: Option<String>| async move {
        let (s, o) = su(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": slug, "name": slug, "parent_id": parent}))).await;
        assert_eq!(s, StatusCode::CREATED, "{o}");
        o["id"].as_str().unwrap().to_owned()
    };
    let alpha = org("alpha", None).await;
    let child = org("child", Some(alpha.clone())).await;
    let beta = org("beta", None).await;
    let sa = |name: &'static str, org: Option<String>| async move {
        let (s, a) = su(Method::POST, "/api/v1/service-accounts".into(), Some(json!({"name": name, "org_id": org}))).await;
        assert_eq!(s, StatusCode::CREATED, "{a}");
        a["id"].as_str().unwrap().to_owned()
    };
    let bot = sa("bot", Some(alpha.clone())).await;
    sa("bot2", Some(alpha.clone())).await;
    sa("beta-bot", Some(beta.clone())).await;
    sa("tenant-bot", None).await;

    // An org's service account mints tokens for its org's subtree only.
    let tokens = format!("/api/v1/service-accounts/{bot}/tokens");
    let (s, t) = su(Method::POST, tokens.clone(), Some(json!({"name": "child", "org_id": child}))).await;
    assert_eq!((s, t["org_id"].as_str()), (StatusCode::CREATED, Some(child.as_str())), "{t}");
    let (s, _) = su(Method::POST, tokens.clone(), Some(json!({"name": "beta", "org_id": beta}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = su(Method::POST, tokens.clone(), Some(json!({"name": "forever", "expires_in_days": 0}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // An org admin sees the service accounts of the orgs they manage.
    let (_, u) =
        su(Method::POST, "/api/v1/users".into(), Some(json!({"username": "olga", "email": "olga@example.com", "password": "olga's long password"}))).await;
    su(Method::POST, format!("/api/v1/orgs/{alpha}/members"), Some(json!({"principal_id": u["id"], "role": "admin"}))).await;
    let olga = browser_sign_in(&app, BASE, "olga", "olga's long password").await;
    let list = |q: &'static str| {
        let (app, olga) = (app.clone(), olga.clone());
        async move { ui_call(&app, BASE, Method::GET, &format!("/api/v1/service-accounts{q}"), &olga, None).await.json() }
    };
    let names = |v: &Value| v["service_accounts"].as_array().unwrap().iter().map(|a| a["name"].as_str().unwrap().to_owned()).collect::<Vec<_>>();
    let all = list("").await;
    assert_eq!(names(&all), ["bot", "bot2"], "{all}");
    let first = list("?limit=1").await;
    assert_eq!(names(&first), ["bot"], "{first}");
    assert!(first["next"].is_string(), "{first}");

    // A service account cannot disable or delete itself.
    su(Method::POST, format!("/api/v1/orgs/{alpha}/members"), Some(json!({"principal_id": bot, "role": "admin"}))).await;
    let (_, t) = su(Method::POST, tokens.clone(), Some(json!({"name": "self"}))).await;
    let own = t["token"].as_str().unwrap().to_owned();
    let (s, me) = call(&app, Method::GET, BASE, "/api/v1/me", Some(&own), None).await;
    assert_eq!(s, StatusCode::OK, "{me}");
    assert_eq!(me["token"]["type"], "pat", "{me}");
    assert_eq!(me["principal"]["type"], "service_account", "{me}");
    let (s, e) = call(&app, Method::PATCH, BASE, &format!("/api/v1/service-accounts/{bot}"), Some(&own), Some(json!({"disabled": true}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
    let (s, e) = call(&app, Method::DELETE, BASE, &format!("/api/v1/service-accounts/{bot}"), Some(&own), None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");

    // People's own tokens: not from a token, within a year, revocable.
    let r = ui_call(&app, BASE, Method::POST, "/api/v1/me/tokens", &olga, Some(json!({"name": "cli"}))).await;
    let pat = r.json();
    assert_eq!(r.status, StatusCode::CREATED, "{pat}");
    let (s, _) = call(&app, Method::POST, BASE, "/api/v1/me/tokens", pat["token"].as_str(), Some(json!({"name": "again"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let r = ui_call(&app, BASE, Method::POST, "/api/v1/me/tokens", &olga, Some(json!({"name": "long", "expires_in_days": 400}))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = ui_call(&app, BASE, Method::DELETE, &format!("/api/v1/me/tokens/{}", pat["id"].as_str().unwrap()), &olga, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let (s, _) = call(&app, Method::GET, BASE, "/api/v1/me", pat["token"].as_str(), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "revoked");

    // Only platform administrators list tenants.
    let r = ui_call(&app, BASE, Method::GET, "/api/v1/system/tenants", &olga, None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn tenants_and_projects_go_away() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = |m: Method, path: String, body: Option<Value>| {
        let (app, tok) = (app.clone(), super_token.clone());
        async move { call(&app, m, BASE, &path, Some(&tok), body).await }
    };
    let (s, t) = su(Method::POST, "/api/v1/system/tenants".into(), Some(json!({"slug": "gone", "name": "Gone", "create_admin": false}))).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    assert!(t["admin"].is_null(), "{t}");
    let path = format!("/api/v1/system/tenants/{}", t["tenant"]["id"].as_str().unwrap());
    let (s, _) = su(Method::PATCH, path.clone(), Some(json!({"branding": {"logo_url": "javascript:alert(1)"}}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, e) = su(Method::DELETE, format!("{path}?confirm=wrong"), None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
    let (s, _) = su(Method::DELETE, format!("{path}?confirm=gone"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = su(Method::GET, path, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // A project goes with its apps, once; its name is checked on update.
    let (_, o) = su(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "o", "name": "O"}))).await;
    let (_, p) = su(Method::POST, "/api/v1/projects".into(), Some(json!({"org_id": o["id"], "slug": "p", "name": "P"}))).await;
    let project = format!("/api/v1/projects/{}", p["id"].as_str().unwrap());
    let (s, _) = su(Method::PATCH, project.clone(), Some(json!({"name": ""}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (_, a) = su(Method::POST, format!("{project}/apps"), Some(json!({"name": "svc", "app_type": "service"}))).await;
    let (s, _) = su(Method::DELETE, project.clone(), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = su(Method::GET, format!("/api/v1/apps/{}", a["id"].as_str().unwrap()), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "the app went with it");
    let (s, _) = su(Method::DELETE, project, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}
