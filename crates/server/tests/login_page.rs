//! The built-in, JavaScript-free login page (`/login`): when it defers to
//! the hosted UI, and what it gathers for each kind of flow. Its rendering
//! of every stage is unit-tested in `login::page`.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::json;

async fn page(app: &axum::Router, flow: &str, cookie: &str, extra: &str) -> Raw {
    raw(app, Method::GET, &format!("/login?flow={flow}{extra}"), &[("cookie", cookie.to_owned())], None).await
}

fn html(r: &Raw) -> String {
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    String::from_utf8_lossy(&r.body).into_owned()
}

#[tokio::test]
async fn fallback_page() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());

    // Without a flow it starts one.
    let r = raw(&app, Method::GET, "/login", &[], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location().path(), "/login/start");

    // A local flow: the password form, without a hint.
    let (flow, fc) = local_flow(&app, &[]).await;
    let body = html(&page(&app, &flow, &fc, "").await);
    assert!(body.contains("Username or email") && body.contains("value=\"\""), "{body}");
    // An unknown flow says so.
    assert!(html(&page(&app, "nope", &fc, "").await).contains("class=err"));

    // An authorization request: the client's login_hint, then its consent screen.
    let (_, o) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "pg", "name": "Page"}))).await;
    let org = o["id"].as_str().unwrap().to_owned();
    let (_, p) = call(&app, Method::POST, BASE, "/api/v1/projects", su, Some(json!({"org_id": org, "slug": "pg", "name": "Page"}))).await;
    let (s, a) = call(
        &app,
        Method::POST,
        BASE,
        &format!("/api/v1/projects/{}/apps", p["id"].as_str().unwrap()),
        su,
        Some(json!({"name": "Third <party>", "app_type": "web", "redirect_uris": ["https://app.example/cb"], "require_consent": true})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{a}");
    let client = a["client_id"].as_str().unwrap();
    let (_, u) = call(&app, Method::POST, BASE, "/api/v1/users", su, Some(json!({"username": "pat", "password": "pat's long password"}))).await;
    call(&app, Method::POST, BASE, &format!("/api/v1/orgs/{org}/members"), su, Some(json!({"principal_id": u["id"]}))).await;
    let url = format!(
        "/oauth/authorize?response_type=code&client_id={client}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid%20email\
         &state=s&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&org_id={org}&login_hint=pat"
    );
    let r = raw(&app, Method::GET, &url, &[], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    let flow = query(&r.location(), "flow").unwrap();
    let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
    assert!(html(&page(&app, &flow, &fc, "").await).contains("value=\"pat\""));
    let r = step(&app, &flow, &fc, "password", json!({"username": "pat", "password": "pat's long password"})).await;
    assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
    let body = html(&page(&app, &flow, &fc, "").await);
    assert!(body.contains("<b>Third &lt;party&gt;</b> would like to access") && body.contains("<li>email</li>"), "{body}");
}

#[tokio::test]
async fn hosted_ui_takes_over() {
    let dir = std::env::temp_dir().join(format!("oauthz-page-ui-{}", rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("index.html"), "<!doctype html>").unwrap();
    let ui = dir.clone();
    let Some(Ctx { app, _guard: _g, .. }) = setup_with(move |c| c.ui_dir = Some(ui)).await else { return };
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = page(&app, &flow, &fc, "").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location().path(), "/ui/login");
    // Errors stay on the built-in page.
    assert!(html(&page(&app, &flow, &fc, "&error=oops").await).contains("oops"));
    std::fs::remove_dir_all(dir).unwrap();
}
