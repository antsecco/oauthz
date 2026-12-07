//! UserInfo and RP-initiated logout edge cases (`oauth/userinfo.rs`):
//! tokens without `openid`, claims changed by a
//! `pre_userinfo` function, and logout requests that name their client
//! by ID token, by a bad client ID or not at all.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// A local endpoint that answers every request with `status` and `body`.
async fn endpoint(status: u16, body: &'static str) -> String {
    let app = axum::Router::new().fallback(move || async move { (StatusCode::from_u16(status).unwrap(), body) });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{addr}/hook")
}

#[tokio::test]
async fn userinfo_and_logout_edges() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = |m: Method, path: String, body: Option<Value>| {
        let (app, tok) = (app.clone(), super_token.clone());
        async move { call(&app, m, BASE, &path, Some(&tok), body).await }
    };
    let (s, u) =
        su(Method::POST, "/api/v1/users".into(), Some(json!({"username": "alice", "email": "alice@example.com", "password": "alice's long password"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    let (_, org) = su(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "alpha", "name": "Alpha"}))).await;
    let alpha = org["id"].as_str().unwrap().to_owned();
    su(Method::POST, format!("/api/v1/orgs/{alpha}/members"), Some(json!({"principal_id": u["id"], "role": "member"}))).await;
    let (_, p) = su(Method::POST, "/api/v1/projects".into(), Some(json!({"org_id": alpha, "slug": "p", "name": "P"}))).await;
    let apps = format!("/api/v1/projects/{}/apps", p["id"].as_str().unwrap());
    let (s, web) = su(
        Method::POST,
        apps.clone(),
        Some(json!({"name": "Web", "app_type": "web", "redirect_uris": ["https://app.example/cb"], "post_logout_redirect_uris": ["https://app.example/bye"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{web}");
    let (cid, secret) = (web["client_id"].as_str().unwrap().to_owned(), web["client_secret"].as_str().unwrap().to_owned());
    let session = browser_sign_in(&app, BASE, "alice", "alice's long password").await;
    let tokens = |scope: &'static str| {
        let (app, cid, secret, session, alpha) = (app.clone(), cid.clone(), secret.clone(), session.clone(), alpha.clone());
        async move {
            let path = format!(
                "/oauth/authorize?response_type=code&client_id={cid}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope={scope}&state=s\
                 &code_challenge={CHALLENGE}&code_challenge_method=S256&org_id={alpha}"
            );
            let r = raw(&app, Method::GET, &path, &[("cookie", session)], None).await;
            let code = query(&r.location(), "code").unwrap_or_else(|| panic!("{}", r.location()));
            let form = enc(&[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)]);
            let r = raw(&app, Method::POST, "/oauth/token", &[("content-type", FORM.into()), basic(&cid, &secret)], Some(form)).await;
            assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
            r.json()
        }
    };
    let userinfo = |token: Option<String>| {
        let app = app.clone();
        async move {
            let h: Vec<(&str, String)> = token.map(|t| vec![("authorization", format!("Bearer {t}"))]).unwrap_or_default();
            raw(&app, Method::GET, "/oauth/userinfo", &h, None).await
        }
    };
    let at = |t: &Value| Some(t["access_token"].as_str().unwrap().to_owned());

    // No token, no openid scope, no user.
    assert_eq!(userinfo(None).await.json()["error"], "invalid_request");
    let r = userinfo(at(&tokens("profile").await)).await;
    assert_eq!((r.status, r.json()["error"].as_str()), (StatusCode::FORBIDDEN, Some("insufficient_scope")));
    // Clients get no `openid` scope, so their tokens never reach UserInfo.
    let (_, svc) = su(Method::POST, apps.clone(), Some(json!({"name": "svc", "app_type": "service", "allowed_scopes": ["openid"]}))).await;
    let form = enc(&[("grant_type", "client_credentials"), ("scope", "openid")]);
    let r = raw(
        &app,
        Method::POST,
        "/oauth/token",
        &[("content-type", FORM.into()), basic(svc["client_id"].as_str().unwrap(), svc["client_secret"].as_str().unwrap())],
        Some(form),
    )
    .await;
    assert_eq!(userinfo(at(&r.json())).await.status, StatusCode::FORBIDDEN);

    // A pre_userinfo function changes claims, but not the protected ones;
    // a failing one that interrupts fails the request.
    let full = tokens("openid%20profile%20email").await;
    let changed = endpoint(200, r#"{"claims": {"sub": "someone-else", "nickname": "Al"}}"#).await;
    let target = |name: &'static str, url: String| async move {
        let (s, t) =
            su(Method::POST, "/api/v1/actions/targets".into(), Some(json!({"name": name, "target_type": "call", "endpoint": url, "interrupt_on_error": true})))
                .await;
        assert_eq!(s, StatusCode::CREATED, "{t}");
        t["id"].clone()
    };
    let rename = target("rename", changed).await;
    su(Method::PUT, "/api/v1/actions/executions".into(), Some(json!({"condition": "function:pre_userinfo", "target_ids": [rename]}))).await;
    let info = userinfo(at(&full)).await.json();
    assert_eq!(info["nickname"], "Al", "{info}");
    assert_eq!(info["sub"], u["id"], "{info}");
    assert!(info.get("email").is_none(), "claims the function left out are gone: {info}");
    let broken = target("broken", endpoint(500, "").await).await;
    su(Method::PUT, "/api/v1/actions/executions".into(), Some(json!({"condition": "function:pre_userinfo", "target_ids": [broken]}))).await;
    assert_eq!(userinfo(at(&full)).await.status, StatusCode::INTERNAL_SERVER_ERROR);

    // Logout: the client named by an ID token, a bad hint, a bad client
    // ID, no client at all, and no session or redirect.
    let logout = |q: String, cookie: Option<String>| {
        let app = app.clone();
        async move {
            let h: Vec<(&str, String)> = cookie.map(|c| vec![("cookie", c)]).unwrap_or_default();
            raw(&app, Method::GET, &format!("/oauth/logout?{q}"), &h, None).await
        }
    };
    let bye = "post_logout_redirect_uri=https%3A%2F%2Fapp.example%2Fbye";
    assert_eq!(logout(format!("id_token_hint=garbage&{bye}"), None).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(logout(format!("client_id=nonsense&{bye}"), None).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(logout(bye.into(), None).await.status, StatusCode::BAD_REQUEST);
    let r = logout(format!("id_token_hint={}&{bye}", full["id_token"].as_str().unwrap()), Some(session.clone())).await;
    assert_eq!(r.location().as_str(), "https://app.example/bye", "the hint names the client");
    let r = logout(String::new(), None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&r.body).contains("You have been signed out"));
}
