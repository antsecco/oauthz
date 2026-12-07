//! Login-flow orchestration (`login/mod.rs`): what an organization's policy
//! and the client's `max_age` ask of a flow, consent decisions, cancelling,
//! continuing and reusing a flow, and the attempt budget.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

struct World {
    app: axum::Router,
    db: sqlx::PgPool,
    su: String,
    org: String,
    client: String,
}

impl World {
    async fn new(app: &axum::Router, state: &oauthz_server::AppState, su: &str) -> Self {
        let call_su = |m: Method, path: String, body: Value| {
            let (app, su) = (app.clone(), su.to_owned());
            async move {
                let (s, b) = call(&app, m, BASE, &path, Some(&su), Some(body)).await;
                assert!(s.is_success(), "{path}: {b}");
                b
            }
        };
        let org = call_su(Method::POST, "/api/v1/orgs".into(), json!({"slug": "corp", "name": "Corp"})).await["id"].as_str().unwrap().to_owned();
        let pid = call_su(Method::POST, "/api/v1/projects".into(), json!({"org_id": org, "slug": "p", "name": "P"})).await["id"].as_str().unwrap().to_owned();
        let web = call_su(
            Method::POST,
            format!("/api/v1/projects/{pid}/apps"),
            json!({"name": "Web", "app_type": "web", "redirect_uris": ["https://app.example/cb"]}),
        )
        .await;
        World { app: app.clone(), db: state.db.clone(), su: su.to_owned(), org, client: web["client_id"].as_str().unwrap().to_owned() }
    }

    async fn api(&self, m: Method, path: &str, body: Value) -> Value {
        let (s, b) = call(&self.app, m, BASE, path, Some(&self.su), Some(body)).await;
        assert!(s.is_success(), "{path}: {b}");
        b
    }

    /// A member of the org with a password.
    async fn user(&self, name: &str, extra: Value) -> String {
        let mut body = json!({"username": name, "email": format!("{name}@example.com"), "email_verified": true, "password": format!("{name}'s long password")});
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        let id = self.api(Method::POST, "/api/v1/users", body).await["id"].as_str().unwrap().to_owned();
        let (s, _) =
            call(&self.app, Method::POST, BASE, &format!("/api/v1/orgs/{}/members", self.org), Some(&self.su), Some(json!({"principal_id": id}))).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        id
    }

    async fn login_settings(&self, login: Value) {
        let (_, mut s) = call(&self.app, Method::GET, BASE, "/api/v1/tenant/settings", Some(&self.su), None).await;
        for (k, v) in login.as_object().unwrap() {
            s["login"][k] = v.clone();
        }
        self.api(Method::PUT, "/api/v1/tenant/settings", s).await;
    }

    async fn policy(&self, policy: Value) {
        self.api(Method::PATCH, &format!("/api/v1/orgs/{}", self.org), json!({"policy": policy})).await;
    }

    /// Starts an authorization request; `org` false leaves out `org_id`.
    async fn authorize(&self, org: bool, extra: &str, cookie: Option<&str>) -> (String, String) {
        let org = if org { format!("&org_id={}", self.org) } else { String::new() };
        let url = format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid%20email&state=xyz\
             &code_challenge={CHALLENGE}&code_challenge_method=S256{org}{extra}",
            self.client
        );
        let headers: Vec<(&str, String)> = cookie.map(|c| vec![("cookie", c.to_owned())]).unwrap_or_default();
        let r = raw(&self.app, Method::GET, &url, &headers, None).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
        let flow = query(&r.location(), "flow").unwrap_or_else(|| panic!("no flow: {}", r.location()));
        let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
        (flow, fc)
    }

    /// Rewrites every session's authentication events.
    async fn session_events(&self, events: Value) {
        sqlx::query("UPDATE sessions SET auth_events = $1").bind(events).execute(&self.db).await.unwrap();
    }

    async fn describe(&self, flow: &str, fc: &str) -> Value {
        let r = raw(&self.app, Method::GET, &format!("/login/flows/{flow}"), &[("cookie", fc.to_owned())], None).await;
        assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
        r.json()
    }

    async fn password(&self, flow: &str, fc: &str, name: &str) -> Raw {
        step(&self.app, flow, fc, "password", json!({"username": name, "password": format!("{name}'s long password")})).await
    }
}

/// The error a completed JSON step redirects the client with.
fn redirect_error(r: &Raw) -> Option<String> {
    let to = url::Url::parse(r.json()["redirect_to"].as_str()?).ok()?;
    query(&to, "error_description").or_else(|| query(&to, "error"))
}

fn form_post(app: &axum::Router, flow: &str, fc: &str, path: &str, body: &[(&str, &str)]) -> impl std::future::Future<Output = Raw> {
    let (app, uri, fc, body) = (app.clone(), format!("/login/flows/{flow}/{path}"), fc.to_owned(), enc(body));
    async move { raw(&app, Method::POST, &uri, &[("content-type", FORM.into()), ("cookie", fc)], Some(body)).await }
}

#[tokio::test]
async fn org_policy_stages() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World::new(&app, &state, &super_token).await;
    w.login_settings(json!({"mfa": "off"})).await;
    w.user("ada", json!({})).await;

    // A requirement the flow cannot meet ends it.
    w.policy(json!({"email_domains": ["corp.example"]})).await;
    let (flow, fc) = w.authorize(true, "", None).await;
    let r = w.password(&flow, &fc, "ada").await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let e = redirect_error(&r).unwrap_or_default();
    assert!(e.contains("organization policy not satisfied"), "{e}");

    // Only a method the user does not have: nothing to offer.
    w.policy(json!({"allowed_methods": ["passkey"]})).await;
    let (flow, fc) = w.authorize(true, "", None).await;
    let r = w.password(&flow, &fc, "ada").await;
    let e = redirect_error(&r).unwrap_or_default();
    assert!(e.contains("no suitable method"), "{e}");
    // A method the user has is offered as the step-up.
    w.policy(json!({"allowed_methods": ["email_otp"]})).await;
    let (flow, fc) = w.authorize(true, "", None).await;
    let f = w.password(&flow, &fc, "ada").await.json();
    assert_eq!(f["flow"]["stage"], "step_up", "{f}");
    assert_eq!(f["flow"]["methods"], json!(["email_otp"]), "{f}");

    // SSO: the organization's provider is offered.
    let (_, idp) =
        call(&app, Method::POST, BASE, "/api/v1/idps", Some(&super_token), Some(json!({"kind": "github", "name": "GitHub", "config": {"client_id": "c"}})))
            .await;
    let idp = idp["id"].as_str().unwrap().to_owned();
    w.policy(json!({"sso_required": true, "sso_idps": [idp]})).await;
    let (flow, fc) = w.authorize(true, "", None).await;
    let f = w.password(&flow, &fc, "ada").await.json();
    assert_eq!(f["flow"]["stage"], "step_up", "{f}");
    assert_eq!(f["flow"]["idps"][0]["id"], idp, "{f}");

    // An SSO sign-in that is too old must be repeated.
    w.policy(json!({})).await;
    let cookie = browser_sign_in(&app, BASE, "ada", "ada's long password").await;
    let old = (time::OffsetDateTime::now_utc() - time::Duration::hours(2)).format(&time::format_description::well_known::Rfc3339).unwrap();
    w.session_events(json!([{"method": "federated", "idp_id": idp, "at": old}])).await;
    w.policy(json!({"sso_required": true, "max_auth_age_secs": 60})).await;
    let (flow, fc) = w.authorize(true, "", Some(&cookie)).await;
    let f = w.describe(&flow, &fc).await;
    assert_eq!(f["stage"], "step_up", "{f}");
    assert_eq!(f["idps"][0]["id"], idp, "{f}");
    assert_eq!(f["reasons"][0]["requirement"], "reauthenticate", "{f}");

    // The client's max_age: a sign-in older than that asks for a fresh step.
    w.policy(json!({})).await;
    w.session_events(json!([{"method": "password", "idp_id": null, "at": old}])).await;
    let (flow, fc) = w.authorize(true, "&max_age=60", Some(&cookie)).await;
    let f = w.describe(&flow, &fc).await;
    assert_eq!(f["stage"], "step_up", "{f}");
    assert!(f["methods"].as_array().unwrap().iter().any(|m| m == "password"), "{f}");

    // Without an org the flow names no org.
    let (flow, fc) = w.authorize(false, "", None).await;
    assert!(w.describe(&flow, &fc).await["org"].is_null());
}

#[tokio::test]
async fn flow_lifecycle() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World::new(&app, &state, &super_token).await;
    let bea = w.user("bea", json!({})).await;

    // Every enabled first factor is offered, text messages included.
    w.login_settings(json!({"mfa": "off", "sms_otp": true})).await;
    let (flow, fc) = local_flow(&app, &[]).await;
    let f = w.describe(&flow, &fc).await;
    assert!(f["methods"].as_array().unwrap().iter().any(|m| m == "sms_otp"), "{f}");
    // Continuing without a step describes the flow again, or sends the
    // plain page back to it.
    let r = step(&app, &flow, &fc, "continue", json!({})).await;
    assert_eq!(r.json()["flow"]["stage"], "identify", "{}", r.json());
    let r = form_post(&app, &flow, &fc, "continue", &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(query(&r.location(), "flow").as_deref(), Some(flow.as_str()));
    // A finished flow cannot be used again.
    assert!(w.password(&flow, &fc, "bea").await.status.is_success());
    let r = w.password(&flow, &fc, "bea").await;
    assert_eq!(r.status, StatusCode::GONE, "{}", String::from_utf8_lossy(&r.body));

    // Cancelling: an unknown flow, the account page's flow (403, or an
    // error page for the plain form), an app's flow (back to the app).
    let r = step(&app, "flw_unknown", &fc, "cancel", json!({})).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let (flow, fc) = local_flow(&app, &[]).await;
    assert_eq!(step(&app, &flow, &fc, "cancel", json!({})).await.status, StatusCode::FORBIDDEN);
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = form_post(&app, &flow, &fc, "cancel", &[]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&r.body).contains("cancelled"));
    let (flow, fc) = w.authorize(true, "", None).await;
    let r = step(&app, &flow, &fc, "cancel", json!({})).await;
    assert_eq!(redirect_error(&r).as_deref(), Some("the user cancelled the sign-in"));

    // MFA required with no method the user could use or enroll.
    w.login_settings(json!({"mfa": "required", "totp": false, "email_otp": false, "sms_otp": false})).await;
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = w.password(&flow, &fc, "bea").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&r.body));
    // An account disabled during the flow is turned away.
    w.login_settings(json!({"email_otp": true})).await;
    let (flow, fc) = local_flow(&app, &[]).await;
    assert_eq!(w.password(&flow, &fc, "bea").await.json()["flow"]["stage"], "step_up");
    w.api(Method::PUT, &format!("/api/v1/users/{bea}/state"), json!({"state": "disabled"})).await;
    let f = w.describe(&flow, &fc).await;
    assert_eq!((f["stage"].as_str(), f["message"].as_str()), (Some("denied"), Some("this account is not active")), "{f}");

    // A CAPTCHA, while the user is not yet identified.
    w.api(Method::PUT, "/api/v1/tenant/providers/captcha", json!({"provider": "turnstile", "site_key": "site", "secret": "s3cret"})).await;
    w.login_settings(json!({"captcha": true})).await;
    let (flow, fc) = local_flow(&app, &[]).await;
    let f = w.describe(&flow, &fc).await;
    assert_eq!(f["captcha"], json!({"provider": "turnstile", "site_key": "site"}), "{f}");
}

#[tokio::test]
async fn consent_decisions() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World::new(&app, &state, &super_token).await;
    w.login_settings(json!({"mfa": "off"})).await;
    w.user("cal", json!({})).await;

    // Nothing to consent to: before sign-in, on the account page's flow.
    let (flow, fc) = w.authorize(true, "&prompt=consent", None).await;
    assert!(step(&app, &flow, &fc, "consent", json!({"approve": true})).await.json()["detail"].as_str().unwrap().contains("no consent is pending"));
    let (lflow, lfc) = local_flow(&app, &[]).await;
    assert!(w.password(&lflow, &lfc, "cal").await.status.is_success());
    let (lflow, lfc) = local_flow(&app, &[]).await;
    assert_eq!(step(&app, &lflow, &lfc, "consent", json!({"approve": true})).await.status, StatusCode::BAD_REQUEST);

    // Refused (anything but yes is a no) …
    assert_eq!(w.password(&flow, &fc, "cal").await.json()["flow"]["stage"], "consent");
    let r = step(&app, &flow, &fc, "consent", json!({"approve": 1})).await;
    assert_eq!(redirect_error(&r).as_deref(), Some("the user denied access"));
    // … or given from the plain form.
    let (flow, fc) = w.authorize(true, "&prompt=consent", None).await;
    w.password(&flow, &fc, "cal").await;
    let r = form_post(&app, &flow, &fc, "consent", &[("approve", "on")]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(query(&r.location(), "code").is_some(), "{}", r.location());

    // Not while another factor is outstanding.
    w.login_settings(json!({"mfa": "required"})).await;
    let (flow, fc) = w.authorize(true, "&prompt=consent", None).await;
    assert_eq!(w.password(&flow, &fc, "cal").await.json()["flow"]["stage"], "step_up");
    assert!(step(&app, &flow, &fc, "consent", json!({"approve": "true"})).await.json()["detail"].as_str().unwrap().contains("no consent is pending"));
}

#[tokio::test]
async fn attempt_budget_and_lock() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World::new(&app, &state, &super_token).await;
    w.login_settings(json!({"mfa": "off", "email_otp": true})).await;
    w.user("dov", json!({})).await;
    let wrong = |flow: String, fc: String| {
        let app = app.clone();
        async move { step(&app, &flow, &fc, "password", json!({"username": "dov", "password": "not it at all"})).await.status }
    };
    // Five attempts per flow, then the flow is spent.
    let (flow, fc) = local_flow(&app, &[]).await;
    for _ in 0..5 {
        assert_eq!(wrong(flow.clone(), fc.clone()).await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(wrong(flow.clone(), fc.clone()).await, StatusCode::TOO_MANY_REQUESTS);
    // Repeated failures lock the account; a code then fails the same way.
    for _ in 0..5 {
        let (flow, fc) = local_flow(&app, &[]).await;
        wrong(flow, fc).await;
    }
    let locked: bool = sqlx::query_scalar("SELECT locked_until > now() FROM users WHERE username = 'dov'").fetch_one(&state.db).await.unwrap();
    assert!(locked);
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "otp/send", json!({"channel": "email", "login": "dov"})).await;
    assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
    let code = {
        let outbox = state.outbox.lock().unwrap();
        let m = outbox.iter().rev().find(|m| m.to == "dov@example.com").unwrap();
        m.text.split(|c: char| !c.is_ascii_digit()).find(|w| w.len() == 6).unwrap().to_owned()
    };
    assert_eq!(step(&app, &flow, &fc, "otp/verify", json!({"code": code})).await.status, StatusCode::UNAUTHORIZED);
}
