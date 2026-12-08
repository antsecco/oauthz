//! The relationship API (`api/authz.rs`) refusals: empty and oversized
//! writes, tuples the schema does not allow, impersonation grants while
//! impersonating, and checks when the relationships can't be read.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

#[tokio::test]
async fn tuple_writes_and_checks() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = |m: Method, path: &str, body: Option<Value>| {
        let (app, tok, path) = (app.clone(), super_token.clone(), path.to_owned());
        async move { call(&app, m, BASE, &path, Some(&tok), body).await }
    };
    let user = |name: &'static str| async move {
        let (s, u) = su(Method::POST, "/api/v1/users", Some(json!({"username": name, "password": format!("{name}'s long password")}))).await;
        assert_eq!(s, StatusCode::CREATED, "{u}");
        u["id"].as_str().unwrap().to_owned()
    };
    let tenant = get(&app, BASE, "/api/v1/context").await.1["tenant_id"].as_str().unwrap().to_owned();
    let (_, org) = su(Method::POST, "/api/v1/orgs", Some(json!({"slug": "o", "name": "O"}))).await;
    let org = org["id"].as_str().unwrap().to_owned();
    let (adm, boss) = (user("adm").await, user("boss").await);
    let (s, b) = su(Method::POST, "/api/v1/authz/tuples", Some(json!({"writes": [format!("tenant:{tenant}#admin@user:{adm}")]}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");

    // Nothing, too much, and what the schema does not allow.
    let refused = |body: Value, why: &'static str| async move {
        let (s, e) = su(Method::POST, "/api/v1/authz/tuples", Some(body)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
        assert!(e["detail"].as_str().unwrap_or_default().contains(why), "{e}");
    };
    refused(json!({"writes": []}), "nothing to write").await;
    let many: Vec<String> = (0..1001).map(|i| format!("org:{org}#member@user:u{i}")).collect();
    refused(json!({"writes": many}), "at most 1000 tuples").await;
    refused(json!({"writes": [format!("org:{org}#bogus@user:{adm}")]}), "unknown relation").await;
    refused(json!({"writes": [format!("org:{org}#admin@org:{org}")]}), "not allowed by the schema").await;

    // An impersonated tenant admin can't change who may impersonate.
    sqlx::query(
        "INSERT INTO relation_tuples (tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_relation)
         VALUES ($1, 'system', 'platform', 'super_admin', 'user', $2, '')",
    )
    .bind(&tenant)
    .bind(&boss)
    .execute(&state.db)
    .await
    .unwrap();
    let boss_c = browser_sign_in(&app, BASE, "boss", "boss's long password").await;
    let r = ui_call(&app, BASE, Method::POST, &format!("/api/v1/users/{adm}/impersonate"), &boss_c, Some(json!({"reason": "ticket 1"}))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    let ticket = url::Url::parse(r.json()["url"].as_str().unwrap()).unwrap();
    let r = raw(&app, Method::GET, &format!("{}?{}", ticket.path(), ticket.query().unwrap()), &[], None).await;
    let imp = named_cookie(&r, "__Host-oauthz_session").expect("impersonation session");
    let body = json!({"writes": [format!("tenant:{tenant}#impersonator@user:{adm}")]});
    let r = ui_call(&app, BASE, Method::POST, "/api/v1/authz/tuples", &imp, Some(body)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json()["detail"].as_str().unwrap_or_default().contains("while impersonating"), "{}", r.json());

    // Relationships that can't be read: a server error, never a "no". The
    // caller checks itself, so no admin guard runs before the engine.
    let check = json!({"object": format!("org:{org}"), "relation": "can_view"});
    let r = ui_call(&app, BASE, Method::POST, "/api/v1/authz/check", &boss_c, Some(check.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    sqlx::query("ALTER TABLE relation_tuples RENAME TO relation_tuples_gone").execute(&state.db).await.unwrap();
    let r = ui_call(&app, BASE, Method::POST, "/api/v1/authz/check", &boss_c, Some(check)).await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", String::from_utf8_lossy(&r.body));
    sqlx::query("ALTER TABLE relation_tuples_gone RENAME TO relation_tuples").execute(&state.db).await.unwrap();
}
