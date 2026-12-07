//! Teams (`api/teams.rs`) and custom domains (`api/domains.rs`) beyond the
//! walk-throughs in `http.rs`: team membership changes and who may make
//! them, paging, and verifying and deleting a domain.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

#[tokio::test]
async fn team_members_come_and_go() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = |m: Method, path: String, body: Option<Value>| {
        let (app, tok) = (app.clone(), super_token.clone());
        async move { call(&app, m, BASE, &path, Some(&tok), body).await }
    };
    let user = |name: &'static str| {
        async move {
            let (s, u) = su(Method::POST, "/api/v1/users".into(), Some(json!({"username": name, "password": format!("{name}'s long password")}))).await;
            assert_eq!(s, StatusCode::CREATED, "{u}");
            u["id"].as_str().unwrap().to_owned()
        }
    };
    let (_, org) = su(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "o", "name": "O"}))).await;
    let org = org["id"].as_str().unwrap().to_owned();
    let (s, team) = su(Method::POST, "/api/v1/teams".into(), Some(json!({"org_id": org, "slug": "eng", "name": "Eng"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{team}");
    let tid = team["id"].as_str().unwrap().to_owned();
    su(Method::POST, "/api/v1/teams".into(), Some(json!({"org_id": org, "slug": "ops", "name": "Ops"}))).await;
    let (tom, mia, sam) = (user("tom").await, user("mia").await, user("sam").await);
    for u in [&tom, &mia, &sam] {
        su(Method::POST, format!("/api/v1/orgs/{org}/members"), Some(json!({"principal_id": u}))).await;
    }
    let (_, bot) = su(Method::POST, "/api/v1/service-accounts".into(), Some(json!({"name": "bot"}))).await;
    let bot = bot["id"].as_str().unwrap().to_owned();

    // Users and service accounts of the tenant join; anyone else is not found.
    let members = format!("/api/v1/teams/{tid}/members");
    for (p, role) in [(&tom, "member"), (&bot, "member"), (&mia, "maintainer")] {
        let (s, b) = su(Method::POST, members.clone(), Some(json!({"principal_id": p, "role": role}))).await;
        assert_eq!(s, StatusCode::NO_CONTENT, "{b}");
    }
    let ghost = format!("{}zzzz", &tom[..tom.len() - 4]);
    let (s, _) = su(Method::POST, members.clone(), Some(json!({"principal_id": ghost}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let listed = |v: &Value| -> Vec<String> { v["members"].as_array().unwrap().iter().map(|m| m["principal_id"].as_str().unwrap().to_owned()).collect() };
    let (_, m) = su(Method::GET, members.clone(), None).await;
    assert!([&tom, &bot, &mia].iter().all(|p| listed(&m).contains(p)), "{m}");

    // Removing a member takes a maintainer: not a plain org member.
    let sam_c = browser_sign_in(&app, BASE, "sam", "sam's long password").await;
    let mia_c = browser_sign_in(&app, BASE, "mia", "mia's long password").await;
    let remove = |cookie: String, p: String| {
        let (app, path) = (app.clone(), format!("{members}/{p}"));
        async move { ui_call(&app, BASE, Method::DELETE, &path, &cookie, None).await.status }
    };
    assert_eq!(remove(sam_c, tom.clone()).await, StatusCode::FORBIDDEN);
    assert_eq!(remove(mia_c.clone(), tom.clone()).await, StatusCode::NO_CONTENT);
    assert_eq!(remove(mia_c.clone(), bot.clone()).await, StatusCode::NO_CONTENT);
    let (_, m) = su(Method::GET, members.clone(), None).await;
    assert_eq!(listed(&m), vec![mia.clone()], "{m}");
    assert_eq!(remove(mia_c.clone(), "not-a-principal".into()).await, StatusCode::BAD_REQUEST);
    let (_, audit) = su(Method::GET, "/api/v1/audit?event_type=team.member_removed".into(), None).await;
    assert_eq!(audit["events"].as_array().unwrap().len(), 2, "{audit}");

    // Teams page like everything else.
    let (_, page) = su(Method::GET, "/api/v1/teams?limit=1".into(), None).await;
    assert_eq!(page["teams"].as_array().unwrap().len(), 1, "{page}");
    let (_, rest) = su(Method::GET, format!("/api/v1/teams?limit=1&after={}", page["next"].as_str().unwrap()), None).await;
    assert_eq!(rest["teams"].as_array().unwrap().len(), 1, "{rest}");
    assert_ne!(rest["teams"][0]["id"], page["teams"][0]["id"]);
}

#[tokio::test]
async fn domains_verified_and_deleted() {
    let Ctx { app, super_token, dns, _guard: _g, .. } = skip_without_db!();
    let su = |m: Method, path: String, body: Option<Value>| {
        let (app, tok) = (app.clone(), super_token.clone());
        async move { call(&app, m, BASE, &path, Some(&tok), body).await }
    };
    let (_, org) = su(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "o", "name": "O"}))).await;
    let org = org["id"].as_str().unwrap().to_owned();
    let (_, other) = su(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "x", "name": "X"}))).await;
    let (_, u) = su(Method::POST, "/api/v1/users".into(), Some(json!({"username": "oz", "password": "oz's long password"}))).await;
    su(Method::POST, format!("/api/v1/orgs/{}/members", other["id"].as_str().unwrap()), Some(json!({"principal_id": u["id"], "role": "admin"}))).await;
    let (s, d) = su(Method::POST, "/api/v1/domains".into(), Some(json!({"hostname": "login.o.example", "org_id": org}))).await;
    assert_eq!(s, StatusCode::CREATED, "{d}");
    let path = format!("/api/v1/domains/{}", d["id"].as_str().unwrap());
    let record = d["verification"]["name"].as_str().unwrap().to_owned();

    // A record with the wrong value, and a lookup that fails, leave it unverified.
    dns.set(&record, vec!["something else".into()]);
    let (_, v) = su(Method::POST, format!("{path}/verify"), None).await;
    assert_eq!((v["status"].as_str(), v["detail"].as_str()), (Some("failed"), Some("TXT record present but value does not match")), "{v}");
    dns.fail(&record, "SERVFAIL");
    let (_, v) = su(Method::POST, format!("{path}/verify"), None).await;
    assert_eq!((v["status"].as_str(), v["detail"].as_str()), (Some("failed"), Some("DNS lookup failed: SERVFAIL")), "{v}");
    dns.set(&record, vec![d["verification"]["value"].as_str().unwrap().to_owned()]);
    let (_, v) = su(Method::POST, format!("{path}/verify"), None).await;
    assert_eq!(v["status"], "verified", "{v}");
    assert_eq!(get(&app, "login.o.example", "/api/v1/context").await.1["org_id"], org.as_str());

    // Only someone who manages the org deletes it; then it no longer routes.
    let oz = browser_sign_in(&app, BASE, "oz", "oz's long password").await;
    assert_eq!(ui_call(&app, BASE, Method::DELETE, &path, &oz, None).await.status, StatusCode::FORBIDDEN);
    assert_eq!(su(Method::DELETE, path.clone(), None).await.0, StatusCode::NO_CONTENT);
    assert_eq!(su(Method::GET, path.clone(), None).await.0, StatusCode::NOT_FOUND);
    assert_ne!(get(&app, "login.o.example", "/api/v1/context").await.1["org_id"], org.as_str());
    let (_, audit) = su(Method::GET, "/api/v1/audit?event_type=domain.*".into(), None).await;
    assert!(audit["events"].as_array().unwrap().iter().any(|e| e["event_type"] == "domain.removed"), "{audit}");
}
