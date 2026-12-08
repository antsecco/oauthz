//! OIDC Back-Channel Logout (`oauth::backchannel_logout`): the logout
//! token each app that a session signed in to receives, endpoints that
//! fail or that the outbound policy refuses, and cookie names on plain
//! http deployments.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use std::sync::{Arc, Mutex};

use axum::http::{Method, StatusCode};
use base64::Engine as _;
use serde_json::{Value, json};

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// A back-channel logout endpoint that keeps the tokens it is sent and
/// answers `status`.
async fn bcl_endpoint(status: u16) -> (String, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    let app = axum::Router::new().fallback(move |axum::Form(f): axum::Form<std::collections::HashMap<String, String>>| {
        let seen = s2.clone();
        async move {
            seen.lock().unwrap().extend(f.get("logout_token").cloned());
            StatusCode::from_u16(status).unwrap()
        }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}/bcl"), seen)
}

fn part(jwt: &str, i: usize) -> Value {
    serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(jwt.split('.').nth(i).unwrap()).unwrap()).unwrap()
}

struct World {
    app: axum::Router,
    su: String,
    apps: String,
    org: String,
}

impl World {
    async fn new(app: axum::Router, su: String) -> Self {
        let call_su = |m: Method, path: String, body: Value| {
            let (app, su) = (app.clone(), su.clone());
            async move { call(&app, m, BASE, &path, Some(&su), Some(body)).await.1 }
        };
        let u = call_su(Method::POST, "/api/v1/users".into(), json!({"username": "alice", "email": "alice@example.com", "password": "alice's long password"}))
            .await;
        let o = call_su(Method::POST, "/api/v1/orgs".into(), json!({"slug": "alpha", "name": "Alpha"})).await;
        let org = o["id"].as_str().unwrap().to_owned();
        call_su(Method::POST, format!("/api/v1/orgs/{org}/members"), json!({"principal_id": u["id"]})).await;
        let p = call_su(Method::POST, "/api/v1/projects".into(), json!({"org_id": org, "slug": "p", "name": "P"})).await;
        let apps = format!("/api/v1/projects/{}/apps", p["id"].as_str().unwrap());
        World { app, su, apps, org }
    }

    /// A web app with `bcl` as its back-channel logout URI; (client id, secret).
    async fn web_app(&self, name: &str, bcl: Option<&str>) -> (String, String) {
        let body = json!({"name": name, "app_type": "web", "redirect_uris": ["https://app.example/cb"], "backchannel_logout_uri": bcl});
        let (s, a) = call(&self.app, Method::POST, BASE, &self.apps, Some(&self.su), Some(body)).await;
        assert_eq!(s, StatusCode::CREATED, "{a}");
        (a["client_id"].as_str().unwrap().to_owned(), a["client_secret"].as_str().unwrap().to_owned())
    }

    /// Signs `session` in to the app (authorization code and token).
    async fn sign_in_to(&self, session: &str, (cid, secret): &(String, String)) {
        let path = format!(
            "/oauth/authorize?response_type=code&client_id={cid}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid&state=s\
             &code_challenge={CHALLENGE}&code_challenge_method=S256&org_id={}",
            self.org
        );
        let r = raw(&self.app, Method::GET, &path, &[("cookie", session.to_owned())], None).await;
        let code = query(&r.location(), "code").unwrap_or_else(|| panic!("{}", r.location()));
        let form = enc(&[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)]);
        let r = raw(&self.app, Method::POST, "/oauth/token", &[("content-type", FORM.into()), basic(cid, secret)], Some(form)).await;
        assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    }
}

#[tokio::test]
async fn apps_get_a_logout_token() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World::new(app.clone(), super_token).await;
    let (good, tokens) = bcl_endpoint(200).await;
    let (bad, failed) = bcl_endpoint(500).await;
    let web = w.web_app("Web", Some("https://app.example/bcl")).await;
    let flaky = w.web_app("Flaky", Some("https://flaky.example/bcl")).await;
    // Registration needs https; the test endpoints are local http.
    for (cid, uri) in [(&web.0, &good), (&flaky.0, &bad)] {
        sqlx::query("UPDATE apps SET backchannel_logout_uri = $2 WHERE id = $1").bind(cid).bind(uri).execute(&state.db).await.unwrap();
    }
    let session = browser_sign_in(&app, BASE, "alice", "alice's long password").await;
    w.sign_in_to(&session, &web).await;
    w.sign_in_to(&session, &flaky).await;
    let r = raw(&app, Method::GET, "/oauth/logout", &[("cookie", session)], None).await;
    assert_eq!(r.status, StatusCode::OK);

    // Delivery is fire and forget; wait for it.
    for _ in 0..50 {
        if !tokens.lock().unwrap().is_empty() && !failed.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let token = tokens.lock().unwrap().first().cloned().expect("a logout token");
    assert_eq!(part(&token, 0)["typ"], "logout+jwt");
    let claims = part(&token, 1);
    assert_eq!(claims["aud"], web.0.as_str(), "{claims}");
    assert!(claims["sid"].is_string() && claims["sub"].is_string() && claims["jti"].is_string(), "{claims}");
    assert!(claims["events"].get("http://schemas.openid.net/event/backchannel-logout").is_some(), "{claims}");
    assert!(claims.get("nonce").is_none(), "{claims}");
    assert_eq!(claims["iss"], format!("https://{BASE}"));
    assert_eq!(failed.lock().unwrap().len(), 1, "an endpoint that fails gets one attempt");
}

#[tokio::test]
async fn a_password_change_logs_out_the_other_sessions() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World::new(app.clone(), super_token).await;
    let (uri, tokens) = bcl_endpoint(200).await;
    let web = w.web_app("Web", None).await;
    sqlx::query("UPDATE apps SET backchannel_logout_uri = $1").bind(&uri).execute(&state.db).await.unwrap();
    let here = browser_sign_in(&app, BASE, "alice", "alice's long password").await;
    let elsewhere = browser_sign_in(&app, BASE, "alice", "alice's long password").await;
    w.sign_in_to(&here, &web).await;
    w.sign_in_to(&elsewhere, &web).await;
    let body = json!({"current_password": "alice's long password", "new_password": "alice's newer long password"}).to_string();
    let h = [("cookie", here.clone()), ("x-oauthz-csrf", "1".into()), ("content-type", "application/json".into())];
    let r = raw(&app, Method::PUT, "/api/v1/me/password", &h, Some(body)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", String::from_utf8_lossy(&r.body));
    for _ in 0..50 {
        if !tokens.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    // Only the session that ended: the one that changed the password stays.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let sent = tokens.lock().unwrap().clone();
    assert_eq!(sent.len(), 1, "{sent:?}");
    let live: Vec<(String,)> = sqlx::query_as("SELECT id FROM sessions WHERE revoked_at IS NULL").fetch_all(&state.db).await.unwrap();
    assert_eq!(live.len(), 1);
    assert_ne!(part(&sent[0], 1)["sid"].as_str(), Some(live[0].0.as_str()), "the remaining session was not logged out");
}

/// Signing out without a session still clears the cookie.
#[tokio::test]
async fn signing_out_without_a_session() {
    let Ctx { app, _guard: _g, .. } = skip_without_db!();
    let r = raw(&app, Method::POST, "/login/logout", &[("x-oauthz-csrf", "1".into())], None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.cookies().iter().any(|c| c == "__Host-oauthz_session="), "{:?}", r.cookies());
    // `cookies()` drops the attributes: the cleared cookie must also expire now.
    let set: Vec<&str> = r.headers.get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()).collect();
    let cleared = set.iter().find(|c| c.starts_with("__Host-oauthz_session=;")).unwrap_or_else(|| panic!("{set:?}"));
    assert!(cleared.contains("Max-Age=0") && cleared.contains("Path=/"), "{cleared}");
}

#[tokio::test]
async fn refused_endpoints_get_nothing() {
    let Some(Ctx { app, state, super_token, _guard: _g, .. }) = setup_with(|c| c.allow_private_outbound = false).await else { return };
    let w = World::new(app.clone(), super_token).await;
    let web = w.web_app("Web", None).await;
    let (local, tokens) = bcl_endpoint(200).await;
    // Registered before the policy changed, say.
    sqlx::query("UPDATE apps SET backchannel_logout_uri = $1").bind(&local).execute(&state.db).await.unwrap();
    let session = browser_sign_in(&app, BASE, "alice", "alice's long password").await;
    w.sign_in_to(&session, &web).await;
    let r = raw(&app, Method::GET, "/oauth/logout", &[("cookie", session)], None).await;
    assert_eq!(r.status, StatusCode::OK);
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(tokens.lock().unwrap().is_empty(), "the outbound policy refused the private address");
}

#[tokio::test]
async fn plain_http_cookies_have_no_prefix() {
    let Some(Ctx { app, _guard: _g, .. }) = setup_with(|c| c.public_url = format!("http://{BASE}").parse().unwrap()).await else { return };
    let r = raw(&app, Method::GET, "/login/start?return_to=%2Fui%2F", &[], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let cookies = r.cookies();
    assert!(cookies.iter().any(|c| c.starts_with("oauthz_flow_")), "{cookies:?}");
    assert!(!cookies.iter().any(|c| c.starts_with("__")), "{cookies:?}");
}
