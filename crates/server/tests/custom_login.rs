//! A tenant's own sign-in page (`custom_login_url`): only the tenant may set
//! one; the browser is sent there with a flow handle; the page drives the
//! flow API cross-origin with the handle; and the flow finishes on oauthz,
//! where only the binding cookie counts.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const PAGE: &str = "https://login.example.net";
const ISSUER: &str = "https://auth.example.com";

struct World {
    app: axum::Router,
    su: String,
    org: String,
    client: String,
}

impl World {
    async fn new(app: &axum::Router, su: &str) -> Self {
        let w = World { app: app.clone(), su: su.to_owned(), org: String::new(), client: String::new() };
        let org = w.api(Method::POST, "/api/v1/orgs", json!({"slug": "corp", "name": "Corp"})).await["id"].as_str().unwrap().to_owned();
        let pid = w.api(Method::POST, "/api/v1/projects", json!({"org_id": org, "slug": "p", "name": "P"})).await["id"].as_str().unwrap().to_owned();
        let web = w
            .api(Method::POST, &format!("/api/v1/projects/{pid}/apps"), json!({"name": "Web", "app_type": "web", "redirect_uris": ["https://app.example/cb"]}))
            .await;
        w.api(Method::POST, "/api/v1/users", json!({"username": "ada", "email": "ada@example.com", "email_verified": true, "password": "ada's long password"}))
            .await;
        World { org, client: web["client_id"].as_str().unwrap().to_owned(), ..w }
    }

    async fn call(&self, m: Method, path: &str, body: Value) -> (StatusCode, Value) {
        call(&self.app, m, BASE, path, Some(&self.su), Some(body)).await
    }

    async fn api(&self, m: Method, path: &str, body: Value) -> Value {
        let (s, b) = self.call(m, path, body).await;
        assert!(s.is_success(), "{path}: {b}");
        b
    }

    async fn custom_page(&self, url: &str) {
        self.api(Method::PATCH, "/api/v1/tenant", json!({"branding": {"custom_login_url": url}})).await;
    }

    /// Starts an authorization request: the redirect and the flow cookie.
    async fn authorize(&self) -> (Raw, String) {
        let url = format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid%20email&state=xyz\
             &code_challenge={CHALLENGE}&code_challenge_method=S256",
            self.client
        );
        let r = raw(&self.app, Method::GET, &url, &[], None).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
        let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).expect("flow cookie");
        (r, fc)
    }
}

/// The flow id and handle a custom page was sent.
fn flow_and_handle(location: &url::Url) -> (String, String) {
    let flow = query(location, "flow").expect("flow");
    let handle = location.fragment().and_then(|f| f.strip_prefix("handle=")).expect("handle in the fragment").to_owned();
    (flow, handle)
}

/// A call from the custom page's origin with the handle (no cookies).
async fn from_page(app: &axum::Router, method: Method, path: &str, handle: &str, body: Option<Value>) -> Raw {
    let mut h = vec![("origin", PAGE.to_owned()), ("x-oauthz-flow-handle", handle.to_owned())];
    if body.is_some() {
        h.push(("content-type", "application/json".into()));
    }
    raw(app, method, path, &h, body.map(|b| b.to_string())).await
}

fn preflight_headers(origin: &str) -> Vec<(&'static str, String)> {
    vec![("origin", origin.to_owned()), ("access-control-request-method", "POST".into()), ("access-control-request-headers", "x-oauthz-flow-handle".into())]
}

#[tokio::test]
async fn only_the_tenant_sets_a_safe_custom_login_page() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World::new(&app, &super_token).await;

    // Orgs cannot send their members' tenant-wide passwords to a page of their own.
    let org_page = json!({"custom_login_url": format!("{PAGE}/signin")});
    let (s, b) = w.call(Method::PATCH, &format!("/api/v1/orgs/{}", w.org), json!({"branding": org_page})).await;
    assert_eq!((s, b["detail"].as_str()), (StatusCode::BAD_REQUEST, Some("custom_login_url can only be set on the tenant")));
    let (s, b) = w.call(Method::POST, "/api/v1/orgs", json!({"slug": "other", "name": "Other", "branding": org_page})).await;
    assert_eq!((s, b["detail"].as_str()), (StatusCode::BAD_REQUEST, Some("custom_login_url can only be set on the tenant")));
    // Org branding is otherwise still validated.
    let (s, _) = w.call(Method::PATCH, &format!("/api/v1/orgs/{}", w.org), json!({"branding": {"logo_url": "javascript:x"}})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    w.api(Method::PATCH, &format!("/api/v1/orgs/{}", w.org), json!({"branding": {"display_name": "Corp"}})).await;

    // The tenant's page must be https (or a path on this host).
    for bad in ["http://login.example.net/", "https://login.example.net/#x", "data:image/png;base64,AA"] {
        let (s, b) = w.call(Method::PATCH, "/api/v1/tenant", json!({"branding": {"custom_login_url": bad}})).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {b}");
    }
    w.custom_page(&format!("{PAGE}/signin")).await;
    let (s, b) = get(&app, BASE, "/api/v1/branding").await;
    assert_eq!((s, b["custom_login_url"].as_str()), (StatusCode::OK, Some("https://login.example.net/signin")));

    // Values stored before these rules, when the field was unused: an org's
    // comes back harmlessly with the rest of its branding and is dropped; a
    // tenant's that fails the rules is not used.
    sqlx::query("UPDATE orgs SET branding = jsonb_set(branding, '{custom_login_url}', '\"https://old.example/\"') WHERE id = $1")
        .bind(&w.org)
        .execute(&state.db)
        .await
        .unwrap();
    let org = w.api(Method::GET, &format!("/api/v1/orgs/{}", w.org), json!({})).await;
    let mut branding = org["branding"].clone();
    assert_eq!(branding["custom_login_url"], "https://old.example/");
    branding["display_name"] = json!("Corp Inc");
    let saved = w.api(Method::PATCH, &format!("/api/v1/orgs/{}", w.org), json!({"branding": branding})).await;
    assert!(saved["branding"]["custom_login_url"].is_null(), "{saved}");
    let (s, _) = w.call(Method::PATCH, &format!("/api/v1/orgs/{}", w.org), json!({"branding": org_page})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    sqlx::query("UPDATE tenants SET branding = jsonb_set(branding, '{custom_login_url}', '\"http://login.example.net/\"') WHERE is_default")
        .execute(&state.db)
        .await
        .unwrap();
    state.caches.tenancy.clear();
    let (_, b) = get(&app, BASE, "/api/v1/branding").await;
    assert!(b["custom_login_url"].is_null(), "{b}");
    let (r, _) = w.authorize().await;
    assert!(!r.location().as_str().starts_with("http://login.example.net"), "{}", r.location());
}

#[tokio::test]
async fn a_custom_page_drives_the_flow_and_oauthz_finishes_it() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World::new(&app, &super_token).await;
    w.custom_page(&format!("{PAGE}/signin?brand=acme")).await;

    // The browser goes to the custom page, with the flow and issuer in the
    // query and the handle in the fragment; the binding cookie is still set.
    let (r, fc) = w.authorize().await;
    let loc = r.location();
    assert_eq!((loc.scheme(), loc.host_str(), loc.path()), ("https", Some("login.example.net"), "/signin"));
    assert_eq!(query(&loc, "brand").as_deref(), Some("acme"));
    assert_eq!(query(&loc, "issuer").as_deref(), Some(ISSUER));
    let (flow, handle) = flow_and_handle(&loc);

    // CORS answers the page's origin, and only it, with the handle header allowed.
    let flow_path = format!("/login/flows/{flow}/password");
    let r = raw(&app, Method::OPTIONS, &flow_path, &preflight_headers(PAGE), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(r.headers["access-control-allow-origin"], PAGE);
    assert_eq!(r.headers["access-control-allow-headers"], "content-type, x-oauthz-flow-handle");
    assert!(r.headers.get("access-control-allow-credentials").is_none(), "cookies are never allowed cross-origin");
    let r = raw(&app, Method::OPTIONS, &flow_path, &preflight_headers("https://evil.example"), None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Where the tenant cannot be resolved, nothing is allowed.
    let tenant: String = sqlx::query_scalar("SELECT id FROM tenants WHERE is_default").fetch_one(&state.db).await.unwrap();
    sqlx::query("ALTER TABLE domains DROP CONSTRAINT domains_org_id_fkey").execute(&state.db).await.unwrap();
    sqlx::query("INSERT INTO domains (id, tenant_id, org_id, hostname, status, verification_token) VALUES ('dom_x', $1, 'not-an-org', 'corrupt.example', 'verified', 't')")
        .bind(tenant)
        .execute(&state.db)
        .await
        .unwrap();
    let r = hraw(&app, Method::OPTIONS, "corrupt.example", &flow_path, &preflight_headers(PAGE), None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // The page reads the flow with the handle; a wrong handle is refused.
    let r = from_page(&app, Method::GET, &format!("/login/flows/{flow}"), &handle, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.headers["access-control-allow-origin"], PAGE);
    let r = from_page(&app, Method::GET, &format!("/login/flows/{flow}"), "not-the-handle", None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // Signing in through the page does not create a session: it sends the
    // browser back to oauthz to finish.
    let r = from_page(&app, Method::POST, &flow_path, &handle, Some(json!({"username": "ada", "password": "ada's long password"}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let resume = format!("{ISSUER}/login/flows/{}/resume", url::form_urlencoded::byte_serialize(flow.as_bytes()).collect::<String>());
    assert_eq!(r.json()["status"], "complete");
    assert_eq!(r.json()["redirect_to"].as_str(), Some(resume.as_str()));
    assert!(r.cookies().iter().all(|c| !c.starts_with("__Host-oauthz_session=")), "no session cookie cross-origin");
    let resume_path = resume.strip_prefix(ISSUER).unwrap();

    // Without the binding cookie (a stolen handle, another browser), the
    // flow cannot be finished; the handle alone does not count there.
    let r = raw(&app, Method::GET, resume_path, &[("x-oauthz-flow-handle", handle.clone())], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(query(&r.location(), "error").is_some_and(|e| e.contains("another browser")), "{}", r.location());
    assert!(r.cookies().iter().all(|c| !c.starts_with("__Host-oauthz_session=")));

    // The browser that started the flow is asked to confirm the account
    // first: whoever held the handle chose it, and luring a browser here must
    // not sign it in to someone else's account.
    let r = raw(&app, Method::GET, resume_path, &[("cookie", fc.clone())], None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let page = String::from_utf8_lossy(&r.body).into_owned();
    assert!(page.contains("Continue as <strong>a***@example.com</strong>"), "{page}");
    assert!(page.contains(&format!("action=\"{resume}\"")) && page.contains("/cancel\""), "{page}");
    assert!(r.cookies().iter().all(|c| !c.starts_with("__Host-oauthz_session=")));
    // The confirmation must be a same-origin form post.
    let form = |origin: &str| vec![("cookie", fc.clone()), ("content-type", FORM.to_owned()), ("origin", origin.to_owned())];
    let r = raw(&app, Method::POST, resume_path, &form(PAGE), Some(String::new())).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = raw(&app, Method::POST, resume_path, &[("cookie", fc.clone())], Some(String::new())).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // No other path skips the confirmation. `SameSite=Lax` lets a same-site
    // page on another origin post a form with the binding cookie, and the
    // hosted page's fetches carry it too: both are sent to the resume page.
    let continue_path = format!("/login/flows/{flow}/continue");
    let sibling = vec![("cookie", fc.clone()), ("content-type", FORM.to_owned()), ("origin", "https://other.example.com".to_owned())];
    let r = raw(&app, Method::POST, &continue_path, &sibling, Some(String::new())).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.location().as_str(), resume);
    assert!(r.cookies().iter().all(|c| !c.starts_with("__Host-oauthz_session=")));
    let r = raw(&app, Method::POST, &continue_path, &[("cookie", fc.clone()), ("content-type", "application/json".to_owned())], Some("{}".into())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["redirect_to"].as_str(), Some(resume.as_str()));
    assert!(r.cookies().iter().all(|c| !c.starts_with("__Host-oauthz_session=")));

    // Confirmed: a session, and the code.
    let r = raw(&app, Method::POST, resume_path, &form(ISSUER), Some(String::new())).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    let back = r.location();
    assert_eq!((back.host_str(), back.path()), (Some("app.example"), "/cb"));
    assert!(query(&back, "code").is_some(), "{back}");
    assert_eq!(query(&back, "state").as_deref(), Some("xyz"));
    session_cookie(&r);
    // The flow is spent.
    let r = raw(&app, Method::GET, resume_path, &[("cookie", fc)], None).await;
    assert!(query(&r.location(), "error").is_some(), "{}", r.location());
}

#[tokio::test]
async fn unfinished_flows_go_back_to_the_custom_page() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World::new(&app, &super_token).await;
    w.custom_page(&format!("{PAGE}/signin")).await;
    let (r, fc) = w.authorize().await;
    let (flow, handle) = flow_and_handle(&r.location());

    // The login page (where form errors, federation and resumes land) sends
    // the browser holding the flow to the custom page, with the same handle.
    let page = format!("/login?flow={flow}");
    let r = raw(&app, Method::GET, &page, &[("cookie", fc.clone())], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(flow_and_handle(&r.location()), (flow.clone(), handle));
    // Resuming before every step is done does the same.
    let r = raw(&app, Method::GET, &format!("/login/flows/{flow}/resume"), &[("cookie", fc.clone())], None).await;
    assert_eq!(r.location().path(), "/login");
    // Another browser, or an error to show, stays on oauthz's own page.
    let r = raw(&app, Method::GET, &page, &[], None).await;
    assert_ne!(r.headers.get("location").and_then(|l| l.to_str().ok()).map(|l| l.starts_with(PAGE)), Some(true));
    let r = raw(&app, Method::GET, &format!("{page}&error=bad"), &[("cookie", fc)], None).await;
    assert_ne!(r.headers.get("location").and_then(|l| l.to_str().ok()).map(|l| l.starts_with(PAGE)), Some(true));

    // First-party sign-in to the hosted UI uses the custom page too.
    let r = raw(&app, Method::GET, "/login/start?return_to=%2Fui%2Faccount", &[], None).await;
    assert!(r.location().as_str().starts_with(&format!("{PAGE}/signin?flow=")), "{}", r.location());

    // A page on oauthz's own host: same origin, so no CORS is opened for it.
    w.custom_page("/my-login").await;
    let (r, _) = w.authorize().await;
    let loc = r.location();
    assert_eq!((loc.host_str(), loc.path()), (Some(BASE), "/my-login"));
    let (flow, _) = flow_and_handle(&loc);
    let r = raw(&app, Method::OPTIONS, &format!("/login/flows/{flow}/password"), &preflight_headers(PAGE), None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // Without a custom page, flows use the hosted UI as before.
    w.api(Method::PATCH, "/api/v1/tenant", json!({"branding": {}})).await;
    let (r, _) = w.authorize().await;
    assert!(!r.location().as_str().starts_with(PAGE));
    assert!(r.location().fragment().is_none());
}
