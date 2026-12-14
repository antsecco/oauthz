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

#[tokio::test]
async fn continue_returns_a_flow_description_error() {
    let Ctx { app, state, _guard: _g, .. } = skip_without_db!();
    let (flow, cookie) = local_flow(&app, &[]).await;
    let tenant: String = sqlx::query_scalar("SELECT id FROM tenants WHERE is_default").fetch_one(&state.db).await.unwrap();
    sqlx::query("UPDATE tenants SET settings = settings || jsonb_build_object('login', coalesce(settings->'login', '{}'::jsonb) || '{\"captcha\":true}'::jsonb) WHERE id = $1")
        .bind(&tenant)
        .execute(&state.db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tenant_providers (tenant_id, kind, config_sealed) VALUES ($1, 'captcha', $2)")
        .bind(tenant)
        .bind(vec![0_u8; 32])
        .execute(&state.db)
        .await
        .unwrap();

    // Assessment can still select the identify stage, but describing its
    // configured CAPTCHA provider fails to decrypt and returns a problem.
    let r = step(&app, &flow, &cookie, "continue", json!({})).await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", String::from_utf8_lossy(&r.body));
}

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

    // The org's own max_auth_age, without SSO: re-authenticate.
    w.policy(json!({"max_auth_age_secs": 60})).await;
    let (flow, fc) = w.authorize(true, "", Some(&cookie)).await;
    let f = w.describe(&flow, &fc).await;
    assert_eq!(f["reasons"][0]["requirement"], "reauthenticate", "{f}");
    assert!(f["methods"].as_array().unwrap().iter().any(|m| m == "password"), "{f}");
    let r = w.password(&flow, &fc, "ada").await;
    assert!(r.json()["redirect_to"].as_str().is_some_and(|u| u.contains("code=")), "a fresh sign-in completes it: {}", r.json());
    w.policy(json!({})).await;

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

    // Once signed in, a flow waiting for consent asks for no more codes and
    // registers no one.
    let (_, before) = call(&app, Method::GET, BASE, "/api/v1/tenant/settings", Some(&super_token), None).await;
    let before = json!({"email_otp": before["login"]["email_otp"], "registration": before["login"]["registration"]});
    w.login_settings(json!({"email_otp": true, "registration": true})).await;
    let (cflow, cfc) = w.authorize(true, "&prompt=consent", None).await;
    assert_eq!(w.password(&cflow, &cfc, "cal").await.json()["flow"]["stage"], "consent");
    let r = step(&app, &cflow, &cfc, "otp/send", json!({"channel": "email"})).await;
    assert!(r.json()["type"].as_str().unwrap().ends_with("method_not_offered"), "{}", r.json());
    // The app stops asking for consent while a flow waits for it: nothing is
    // left to verify.
    sqlx::query("UPDATE apps SET require_consent = true").execute(&state.db).await.unwrap();
    let (nflow, nfc) = w.authorize(true, "", None).await;
    assert_eq!(w.password(&nflow, &nfc, "cal").await.json()["flow"]["stage"], "consent");
    sqlx::query("UPDATE apps SET require_consent = false").execute(&state.db).await.unwrap();
    let r = step(&app, &nflow, &nfc, "otp/send", json!({"channel": "email"})).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json()["type"].as_str().unwrap().ends_with("nothing_to_do"));
    let r = step(&app, &cflow, &cfc, "register", json!({"email": "new@example.com", "password": "a new long password"})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json()["detail"].as_str().unwrap().contains("already signed in"));
    w.login_settings(before).await;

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

#[tokio::test]
async fn flow_failures_and_races() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World::new(&app, &state, &super_token).await;
    w.login_settings(json!({"mfa": "off"})).await;
    w.user("eli", json!({})).await;
    w.user("fay", json!({})).await;
    let db = state.db.clone();
    let sql = |q: &'static str| {
        let db = db.clone();
        async move {
            sqlx::query(q).execute(&db).await.unwrap_or_else(|e| panic!("{q}: {e}"));
        }
    };
    let tamper = |flow: String, key: &'static str| {
        let db = db.clone();
        async move {
            sqlx::query("UPDATE login_flows SET request = jsonb_set(request, $2, '\"garbage\"') WHERE id = $1")
                .bind(flow)
                .bind(vec![key])
                .execute(&db)
                .await
                .unwrap();
        }
    };
    let status = |r: &Raw| (r.status, String::from_utf8_lossy(&r.body).into_owned());

    // A flow that can't be stored is a server error.
    sql("ALTER TABLE login_flows RENAME TO login_flows_gone").await;
    let url = format!(
        "/oauth/authorize?response_type=code&client_id={}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid&state=xyz\
         &code_challenge={CHALLENGE}&code_challenge_method=S256",
        w.client
    );
    assert_eq!(raw(&app, Method::GET, &url, &[], None).await.status, StatusCode::INTERNAL_SERVER_ERROR);
    sql("ALTER TABLE login_flows_gone RENAME TO login_flows").await;

    // Continuing a flow that does not exist.
    let (_, fc) = w.authorize(true, "", None).await;
    assert_eq!(step(&app, "flw_unknown", &fc, "continue", json!({})).await.status, StatusCode::NOT_FOUND);

    // A client ID that names no app: the flow describes no client.
    let (flow, fc) = w.authorize(true, "", None).await;
    tamper(flow.clone(), "client_id").await;
    assert!(w.describe(&flow, &fc).await["client"].is_null());

    // Finishing re-checks the request: an org that doesn't parse is refused.
    let (flow, fc) = w.authorize(false, "", None).await;
    tamper(flow.clone(), "org_id").await;
    let r = w.password(&flow, &fc, "eli").await;
    assert_eq!(redirect_error(&r).as_deref(), Some("bad org"), "{:?}", status(&r));
    // A code that can't be stored is a server error.
    let (flow, fc) = w.authorize(true, "", None).await;
    sql("ALTER TABLE authorization_codes RENAME TO authorization_codes_gone").await;
    assert_eq!(w.password(&flow, &fc, "eli").await.status, StatusCode::INTERNAL_SERVER_ERROR);
    sql("ALTER TABLE authorization_codes_gone RENAME TO authorization_codes").await;

    // A flow completed by a concurrent request is spent.
    sql("CREATE FUNCTION keep_open() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$").await;
    sql("CREATE TRIGGER keep_open BEFORE UPDATE ON login_flows FOR EACH ROW WHEN (NEW.completed_at IS NOT NULL) EXECUTE FUNCTION keep_open()").await;
    let (flow, fc) = w.authorize(true, "", None).await;
    let r = w.password(&flow, &fc, "eli").await;
    assert_eq!(r.status, StatusCode::GONE, "{:?}", status(&r));
    sql("DROP TRIGGER keep_open ON login_flows").await;
    // So is one that a concurrent request identified as another account.
    sql("CREATE TRIGGER taken BEFORE UPDATE ON login_flows FOR EACH ROW WHEN (OLD.user_id IS NULL AND NEW.user_id IS NOT NULL) EXECUTE FUNCTION keep_open()")
        .await;
    let (flow, fc) = w.authorize(true, "", None).await;
    let r = w.password(&flow, &fc, "eli").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", status(&r));
    assert!(r.json()["detail"].as_str().unwrap_or_default().contains("belongs to another account"), "{:?}", status(&r));
    sql("DROP TRIGGER taken ON login_flows").await;

    // A failed attempt that can't be audited is a server error.
    let (flow, fc) = w.authorize(true, "", None).await;
    sql("ALTER TABLE audit_events RENAME TO audit_events_gone").await;
    let r = step(&app, &flow, &fc, "password", json!({"username": "eli", "password": "not it at all"})).await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{:?}", status(&r));
    sql("ALTER TABLE audit_events_gone RENAME TO audit_events").await;

    // Policy that can't be assessed is a server error.
    let (_, idp) =
        call(&app, Method::POST, BASE, "/api/v1/idps", Some(&super_token), Some(json!({"kind": "github", "name": "GitHub", "config": {"client_id": "c"}})))
            .await;
    w.policy(json!({"sso_required": true, "sso_idps": [idp["id"]]})).await;
    let (flow, fc) = w.authorize(true, "", None).await;
    sql("ALTER TABLE identity_providers RENAME TO identity_providers_gone").await;
    let r = w.password(&flow, &fc, "eli").await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{:?}", status(&r));
    sql("ALTER TABLE identity_providers_gone RENAME TO identity_providers").await;
    w.policy(json!({})).await;

    // Re-verifying a session (max_age): only its own user can sign in, and
    // only while the session lasts.
    let cookie = browser_sign_in(&app, BASE, "eli", "eli's long password").await;
    let old = (time::OffsetDateTime::now_utc() - time::Duration::hours(2)).format(&time::format_description::well_known::Rfc3339).unwrap();
    w.session_events(json!([{"method": "password", "idp_id": null, "at": old}])).await;
    let (flow, fc) = w.authorize(true, "&max_age=60", Some(&cookie)).await;
    let r = w.password(&flow, &fc, "fay").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "another user's password does not re-verify this session: {:?}", status(&r));
    let marked: Option<bool> = sqlx::query_scalar(
        "SELECT (data->>'step_up')::bool FROM audit_events WHERE event_type = 'session.login_failed' ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .fetch_one(&state.db)
    .await
    .unwrap();
    assert_eq!(marked, Some(true), "a failed re-verification is audited as a step-up");
    // A re-verified session that comes back without sign-in events must
    // authenticate again.
    sql("CREATE FUNCTION no_events() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.auth_events := '[]'; RETURN NEW; END $$").await;
    sql("CREATE TRIGGER no_events BEFORE UPDATE ON sessions FOR EACH ROW EXECUTE FUNCTION no_events()").await;
    let (again, afc) = w.authorize(true, "&max_age=60", Some(&cookie)).await;
    let r = w.password(&again, &afc, "eli").await;
    assert_eq!(redirect_error(&r).as_deref(), Some("authentication does not satisfy requirements"), "{:?}", status(&r));
    sql("DROP TRIGGER no_events ON sessions").await;
    w.session_events(json!([{"method": "password", "idp_id": null, "at": old}])).await;
    // A session that ends while the flow runs.
    sql("CREATE FUNCTION frozen() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$").await;
    sql("CREATE TRIGGER frozen BEFORE UPDATE ON sessions FOR EACH ROW EXECUTE FUNCTION frozen()").await;
    let r = w.password(&flow, &fc, "eli").await;
    assert_eq!(r.status, StatusCode::GONE, "the session ended while the flow ran: {:?}", status(&r));
    sql("DROP TRIGGER frozen ON sessions").await;
    let (flow, fc) = w.authorize(true, "&max_age=60", Some(&cookie)).await;
    sql("UPDATE sessions SET revoked_at = now()").await;
    let r = raw(&app, Method::GET, &format!("/login/flows/{flow}"), &[("cookie", fc)], None).await;
    assert_eq!(r.status, StatusCode::GONE, "{:?}", status(&r));

    // A flow that can't be described (here: its CAPTCHA) is a server error.
    w.api(Method::PUT, "/api/v1/tenant/providers/captcha", json!({"provider": "turnstile", "site_key": "site", "secret": "s3cret"})).await;
    w.login_settings(json!({"captcha": true})).await;
    let (flow, fc) = local_flow(&app, &[]).await;
    sql("ALTER TABLE tenant_providers RENAME TO tenant_providers_gone").await;
    let r = step(&app, &flow, &fc, "continue", json!({})).await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{:?}", status(&r));
    sql("ALTER TABLE tenant_providers_gone RENAME TO tenant_providers").await;
    w.login_settings(json!({"captcha": false})).await;

    // Signing out when the session can't be ended is a server error.
    let cookie = browser_sign_in(&app, BASE, "eli", "eli's long password").await;
    sql("ALTER TABLE session_clients RENAME TO session_clients_gone").await;
    let r = raw(&app, Method::POST, "/login/logout", &[("cookie", cookie), ("x-oauthz-csrf", "1".into())], None).await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{:?}", status(&r));
    sql("ALTER TABLE session_clients_gone RENAME TO session_clients").await;
}

/// A Turnstile-style siteverify endpoint: the token `good` passes (for this
/// host), anything else is rejected.
async fn siteverify() -> String {
    let app = axum::Router::new().fallback(|body: String| async move {
        let token = url::form_urlencoded::parse(body.as_bytes()).find(|(k, _)| k == "response").map(|(_, v)| v.into_owned());
        axum::Json(if token.as_deref() == Some("good") {
            json!({"success": true, "hostname": "auth.example.com"})
        } else {
            json!({"success": false, "error-codes": ["invalid-input-response"]})
        })
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{addr}/siteverify")
}

#[tokio::test]
async fn captcha_guards_the_first_step() {
    let endpoint = siteverify().await;
    let Some(Ctx { app, state, super_token, _guard: _g, .. }) = setup_with(move |c| c.captcha_endpoint = Some(endpoint)).await else { return };
    let w = World::new(&app, &state, &super_token).await;
    w.user("ivy", json!({})).await;
    w.api(Method::PUT, "/api/v1/tenant/providers/captcha", json!({"provider": "turnstile", "site_key": "site", "secret": "s3cret"})).await;
    w.login_settings(json!({"mfa": "off", "captcha": true, "registration": true})).await;
    let detail = |r: &Raw| r.json()["type"].as_str().unwrap_or_default().rsplit('/').next().unwrap_or_default().to_owned();
    let pw = |token: Option<&str>| {
        let mut b = json!({"username": "ivy", "password": "ivy's long password"});
        if let Some(t) = token {
            b["captcha_token"] = json!(t);
        }
        b
    };

    // Without a token, or with one the provider rejects: refused.
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "password", pw(None)).await;
    assert_eq!((r.status, detail(&r)), (StatusCode::BAD_REQUEST, "captcha_required".into()), "{}", r.json());
    let r = step(&app, &flow, &fc, "password", pw(Some("bad"))).await;
    assert_eq!((r.status, detail(&r)), (StatusCode::BAD_REQUEST, "captcha_failed".into()), "{}", r.json());
    let r = step(&app, &flow, &fc, "password", pw(Some("good"))).await;
    assert!(r.status.is_success(), "{}", r.json());

    // Self-registration is guarded the same way.
    let reg = |token: &str| json!({"email": "joe@example.com", "username": "joe", "password": "joe's long password", "captcha_token": token});
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "register", reg("bad")).await;
    assert_eq!((r.status, detail(&r)), (StatusCode::BAD_REQUEST, "captcha_failed".into()), "{}", r.json());
    let r = step(&app, &flow, &fc, "register", reg("good")).await;
    assert!(r.status.is_success(), "{}", r.json());
    let username: Option<String> = sqlx::query_scalar("SELECT username FROM users WHERE email = 'joe@example.com'").fetch_one(&state.db).await.unwrap();
    assert_eq!(username.as_deref(), Some("joe"));
}

/// What a flow shows of the account it identified, and the requests a step
/// refuses before it looks at the flow: a flow ID that does not parse, a
/// body that does not.
#[tokio::test]
async fn masked_accounts_and_malformed_steps() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World::new(&app, &state, &super_token).await;
    w.login_settings(json!({"mfa": "off"})).await;
    let uid = w.user("una", json!({})).await;

    // The flow names the account it identified as little as it can: the
    // email's first letter and domain, else the username, else nothing.
    let (flow, fc) = w.authorize(true, "&prompt=consent", None).await;
    assert_eq!(w.password(&flow, &fc, "una").await.json()["flow"]["stage"], "consent");
    let display = async |w: &World| w.describe(&flow, &fc).await["user"]["display"].as_str().unwrap().to_owned();
    assert_eq!(display(&w).await, "u***@example.com");
    sqlx::query("UPDATE users SET email = NULL WHERE id = $1").bind(&uid).execute(&w.db).await.unwrap();
    assert_eq!(display(&w).await, "una");
    sqlx::query("UPDATE users SET username = NULL WHERE id = $1").bind(&uid).execute(&w.db).await.unwrap();
    assert_eq!(display(&w).await, "your account");
    // The consent page names the client, or nobody when the request's
    // client ID no longer parses.
    let page = |flow: String, fc: String| {
        let app = app.clone();
        async move {
            let r = raw(&app, Method::GET, &format!("/login?flow={flow}"), &[("cookie", fc)], None).await;
            assert_eq!(r.status, StatusCode::OK);
            String::from_utf8_lossy(&r.body).into_owned()
        }
    };
    assert!(page(flow.clone(), fc.clone()).await.contains("<b>Web</b>"));
    sqlx::query("UPDATE login_flows SET request = jsonb_set(request, '{client_id}', '\"garbage\"') WHERE id = $1").bind(&flow).execute(&w.db).await.unwrap();
    let html = page(flow.clone(), fc.clone()).await;
    assert!(html.contains("<b></b> would like to access"), "{html}");

    // A flow ID that is not one.
    let (_, fc) = local_flow(&app, &[]).await;
    let r = step(&app, "not-a-flow-id", &fc, "password", json!({"username": "una", "password": "x"})).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // A well-formed flow ID that names no flow.
    let ghost = oauthz_zid::FlowId::generate().to_string();
    let r = step(&app, &ghost, &fc, "password", json!({"username": "una", "password": "x"})).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // Bodies that do not parse, as JSON or as a form.
    w.user("vic", json!({})).await;
    let (flow, fc) = local_flow(&app, &[]).await;
    let uri = format!("/login/flows/{flow}/password");
    let r = raw(&app, Method::POST, &uri, &[("content-type", "application/json".into()), ("cookie", fc.clone())], Some("{".into())).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&r.body));
    let r = raw(&app, Method::POST, &uri, &[("content-type", "application/json".into()), ("cookie", fc.clone())], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "an empty body has no username: {}", String::from_utf8_lossy(&r.body));
    let r = form_post(&app, &flow, &fc, "password", &[("username", "vic")]).await;
    assert!(login_error(&r).is_some_and(|e| e.contains("password")), "{:?}", r.headers);

    // A local flow whose return address is no longer safe goes to the
    // account page instead.
    sqlx::query("UPDATE login_flows SET request = jsonb_set(request, '{return_to}', '\"https://evil.example/\"') WHERE id = $1")
        .bind(&flow)
        .execute(&w.db)
        .await
        .unwrap();
    let r = w.password(&flow, &fc, "vic").await;
    assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json()["redirect_to"].as_str().unwrap().ends_with("/ui/account"), "{}", r.json());
}
