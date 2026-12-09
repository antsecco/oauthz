//! Authorization endpoint refusals and session checks
//! (`oauth/authorize.rs`): requests answered on an error page, requests
//! answered by an error redirect, org context from the host, org-restricted
//! apps, inactive accounts, `max_age`, org policies that `prompt=none`
//! cannot satisfy, and storage failures.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

#[tokio::test]
async fn authorization_requests() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = |m: Method, path: String, body: Option<Value>| {
        let (app, tok) = (app.clone(), super_token.clone());
        async move { call(&app, m, BASE, &path, Some(&tok), body).await }
    };
    let (_, u) =
        su(Method::POST, "/api/v1/users".into(), Some(json!({"username": "alice", "email": "alice@example.com", "password": "alice's long password"}))).await;
    let alice = u["id"].as_str().unwrap().to_owned();
    let (_, o) = su(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "alpha", "name": "Alpha"}))).await;
    let alpha = o["id"].as_str().unwrap().to_owned();
    let (_, c) = su(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "child", "name": "Child", "parent_id": alpha}))).await;
    let child = c["id"].as_str().unwrap().to_owned();
    for org in [&alpha, &child] {
        su(Method::POST, format!("/api/v1/orgs/{org}/members"), Some(json!({"principal_id": alice}))).await;
    }
    let (_, p) = su(Method::POST, "/api/v1/projects".into(), Some(json!({"org_id": alpha, "slug": "p", "name": "P"}))).await;
    let apps = format!("/api/v1/projects/{}/apps", p["id"].as_str().unwrap());
    let new_app = |body: Value| {
        let apps = apps.clone();
        async move {
            let (s, a) = su(Method::POST, apps, Some(body)).await;
            assert_eq!(s, StatusCode::CREATED, "{a}");
            a["client_id"].as_str().unwrap().to_owned()
        }
    };
    let web = new_app(json!({"name": "Web", "app_type": "web", "redirect_uris": ["https://app.example/cb"]})).await;
    let restricted = new_app(json!({"name": "Alpha only", "app_type": "web", "redirect_uris": ["https://app.example/cb"], "allowed_orgs": [alpha]})).await;
    let no_code =
        new_app(json!({"name": "No code", "app_type": "web", "redirect_uris": ["https://app.example/cb"], "grant_types": ["client_credentials"]})).await;

    let session = browser_sign_in(&app, BASE, "alice", "alice's long password").await;
    let authorize = |host: String, client: String, extra: String, cookie: Option<String>| {
        let app = app.clone();
        async move {
            let path = format!(
                "/oauth/authorize?response_type=code&client_id={client}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&state=s\
                 &code_challenge={CHALLENGE}&code_challenge_method=S256{extra}"
            );
            let h: Vec<(&str, String)> = cookie.map(|c| vec![("cookie", c)]).unwrap_or_default();
            hraw(&app, Method::GET, &host, &path, &h, None).await
        }
    };
    let at = |client: &str, extra: String| authorize(BASE.into(), client.to_owned(), extra, Some(session.clone()));
    let error = |r: Raw| query(&r.location(), "error").unwrap_or_else(|| panic!("{} {}", r.status, String::from_utf8_lossy(&r.body)));

    // Shown on an error page: no client to send the error to.
    let r = hraw(&app, Method::GET, BASE, "/oauth/authorize?request_uri=urn%3Ax", &[], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = at("not-a-client", String::new()).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // An unsigned request object (RFC 9101): its redirect URI is not trusted.
    let r = at(&web, "&request=eyJhbGciOiJub25lIn0.e30.".into()).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(String::from_utf8_lossy(&r.body).contains("invalid_request_object"));

    // Sent back to the client.
    let r =
        hraw(&app, Method::GET, BASE, &format!("/oauth/authorize?response_type=token&client_id={web}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb"), &[], None)
            .await;
    assert_eq!(error(r), "unsupported_response_type");
    assert_eq!(error(at(&no_code, String::new()).await), "unauthorized_client");
    assert_eq!(error(at(&web, "&scope=openid%20%22quoted%22".into()).await), "invalid_scope");
    assert_eq!(error(at(&web, "&max_age=-1".into()).await), "invalid_request");
    assert_eq!(error(at(&web, "&prompt=none%20login".into()).await), "invalid_request");
    assert_eq!(error(at(&web, "&org_id=nonsense".into()).await), "invalid_request");
    // prompt=login ignores the signed-in session: a fresh login flow.
    let r = at(&web, "&prompt=login".into()).await;
    assert!(query(&r.location(), "flow").is_some(), "{} {}", r.status, r.location());

    // An org-restricted app needs an org context: its org or a descendant,
    // as a parameter or from the host.
    assert_eq!(error(at(&restricted, String::new()).await), "invalid_request");
    let nowhere = oauthz_zid::OrgId::generate();
    let r = at(&restricted, format!("&org_id={}", url::form_urlencoded::byte_serialize(nowhere.to_string().as_bytes()).collect::<String>())).await;
    assert_eq!(query(&r.location(), "error_description").as_deref(), Some("unknown org_id"), "an org that does not exist");
    assert!(query(&at(&restricted, format!("&org_id={child}")).await.location(), "code").is_some(), "a descendant of the allowed org");
    let (_, ctx) = get(&app, BASE, "/api/v1/context").await;
    let org_host = format!("alpha.{}.auth.example.com", ctx["tenant_slug"].as_str().unwrap());
    let org_session = browser_sign_in(&app, &org_host, "alice", "alice's long password").await;
    let r = authorize(org_host, restricted.clone(), String::new(), Some(org_session)).await;
    assert!(query(&r.location(), "code").is_some(), "the org of the host: {}", r.location());

    // max_age shorter than the session's age (in whole seconds): sign in again.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let r = at(&web, "&max_age=0".into()).await;
    assert!(r.location().path().ends_with("/login"), "{}", r.location());

    // The org's policy: what the login flow can collect stops prompt=none;
    // what it cannot (the network) is refused.
    su(Method::PATCH, format!("/api/v1/orgs/{alpha}"), Some(json!({"policy": {"mfa_required": true}}))).await;
    assert_eq!(error(at(&web, format!("&org_id={alpha}&prompt=none")).await), "interaction_required");
    su(Method::PATCH, format!("/api/v1/orgs/{alpha}"), Some(json!({"policy": {"ip_allowlist": ["10.0.0.0/8"]}}))).await;
    let r = at(&web, format!("&org_id={alpha}")).await;
    assert_eq!(query(&r.location(), "error").as_deref(), Some("access_denied"));
    assert!(query(&r.location(), "error_description").unwrap().contains("policy"), "{}", r.location());
    su(Method::PATCH, format!("/api/v1/orgs/{alpha}"), Some(json!({"policy": {}}))).await;

    // A storage failure while completing the request is a server error.
    sqlx::query("ALTER TABLE authorization_codes ADD CONSTRAINT no_codes CHECK (false) NOT VALID").execute(&state.db).await.unwrap();
    assert_eq!(at(&web, String::new()).await.status, StatusCode::INTERNAL_SERVER_ERROR);
    sqlx::query("ALTER TABLE authorization_codes DROP CONSTRAINT no_codes").execute(&state.db).await.unwrap();

    // An account that is no longer active.
    sqlx::query("UPDATE users SET state = 'locked' WHERE id = $1").bind(&alice).execute(&state.db).await.unwrap();
    assert_eq!(error(at(&web, String::new()).await), "access_denied");
}

#[tokio::test]
async fn pushed_request_refusals() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let (_, o) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "alpha", "name": "Alpha"}))).await;
    let (_, p) = call(&app, Method::POST, BASE, "/api/v1/projects", su, Some(json!({"org_id": o["id"], "slug": "p", "name": "P"}))).await;
    let (_, web) = call(
        &app,
        Method::POST,
        BASE,
        &format!("/api/v1/projects/{}/apps", p["id"].as_str().unwrap()),
        su,
        Some(json!({"name": "Web", "app_type": "web", "redirect_uris": ["https://app.example/cb"]})),
    )
    .await;
    let (cid, secret) = (web["client_id"].as_str().unwrap().to_owned(), web["client_secret"].as_str().unwrap().to_owned());
    let push = |extra: &[(&str, &str)]| {
        let mut pairs = vec![
            ("response_type", "code"),
            ("redirect_uri", "https://app.example/cb"),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
            ("state", "s"),
        ];
        pairs.extend_from_slice(extra);
        let (app, body, auth) = (app.clone(), enc(&pairs), basic(&cid, &secret));
        async move { raw(&app, Method::POST, "/oauth/par", &[("content-type", FORM.into()), auth], Some(body)).await }
    };
    let err =
        |r: &Raw| (r.status, r.json()["error"].as_str().unwrap_or_default().to_owned(), r.json()["error_description"].as_str().unwrap_or_default().to_owned());

    // A parameter given twice, a request_uri or a malformed request object
    // inside the pushed request, and a response type other than code.
    let r = push(&[("state", "again")]).await;
    assert_eq!(err(&r), (StatusCode::BAD_REQUEST, "invalid_request".into(), "parameter state is repeated".into()));
    let r = push(&[("request_uri", "urn:x")]).await;
    assert_eq!(err(&r).2, "request_uri cannot be pushed");
    let r = push(&[("request", "eyJ.e30.")]).await;
    assert_eq!(err(&r), (StatusCode::BAD_REQUEST, "invalid_request_object".into(), "request object refused: malformed token".into()));
    let mut pairs = vec![("response_type", "token"), ("redirect_uri", "https://app.example/cb")];
    pairs.push(("scope", "openid"));
    let r = raw(&app, Method::POST, "/oauth/par", &[("content-type", FORM.into()), basic(&cid, &secret)], Some(enc(&pairs))).await;
    assert_eq!(err(&r).1, "unsupported_response_type");

    // A pushed request that can't be stored is a server error.
    sqlx::query("ALTER TABLE par_requests RENAME TO par_requests_gone").execute(&state.db).await.unwrap();
    assert_eq!(err(&push(&[]).await).1, "server_error");
    sqlx::query("ALTER TABLE par_requests_gone RENAME TO par_requests").execute(&state.db).await.unwrap();

    // Only request URIs this server issued are taken.
    let r = raw(&app, Method::GET, &format!("/oauth/authorize?client_id={cid}&request_uri=https%3A%2F%2Felsewhere.example%2Fr"), &[], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(String::from_utf8_lossy(&r.body).contains("request_uri is invalid"));
    let ok = push(&[]).await;
    assert_eq!(ok.status, StatusCode::CREATED, "{}", ok.json());
}
