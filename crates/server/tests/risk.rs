//! Sign-in risk signals (`login/risk.rs`): known devices, the "new sign-in"
//! email, and the tenant's policy for risky sign-ins (step-up or block).

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

const PASSWORD: &str = "a long enough password";
const DEVICE: &str = "__Host-oauthz_device=";

struct World {
    app: axum::Router,
    state: oauthz_server::AppState,
    su: String,
}

impl World {
    async fn api(&self, m: Method, path: &str, body: Value) -> Value {
        let (s, b) = call(&self.app, m, BASE, path, Some(&self.su), Some(body)).await;
        assert!(s.is_success(), "{path}: {b}");
        b
    }

    async fn user(&self, name: &str, verified: bool) {
        let email = format!("{name}@example.com");
        self.api(Method::POST, "/api/v1/users", json!({"username": name, "email": email, "email_verified": verified, "password": PASSWORD})).await;
    }

    async fn risk(&self, risk: Value) {
        let mut settings = self.api(Method::GET, "/api/v1/tenant/settings", json!({})).await;
        settings["risk"] = risk;
        self.api(Method::PUT, "/api/v1/tenant/settings", settings).await;
    }

    /// A password sign-in from `ip`, with the device cookie if given.
    async fn sign_in(&self, user: &str, password: &str, ip: &str, device: Option<&str>) -> Raw {
        let mut start = vec![("x-forwarded-for", ip.to_owned())];
        if let Some(d) = device {
            start.push(("cookie", d.to_owned()));
        }
        let (flow, fc) = local_flow(&self.app, &start).await;
        let cookie = match device {
            Some(d) => format!("{fc}; {d}"),
            None => fc,
        };
        raw(
            &self.app,
            Method::POST,
            &format!("/login/flows/{flow}/password"),
            &[("content-type", "application/json".into()), ("cookie", cookie), ("x-forwarded-for", ip.to_owned()), ("user-agent", "TestBrowser/1.0".into())],
            Some(json!({"username": user, "password": password}).to_string()),
        )
        .await
    }

    fn sent_to(&self, to: &str, subject: &str) -> usize {
        self.state.outbox.lock().unwrap().iter().filter(|m| m.to == to && m.subject.as_deref().is_some_and(|s| s.contains(subject))).count()
    }

    async fn audit(&self, action: &str, reason: Option<&str>) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE event_type = $1 AND ($2::text IS NULL OR data->>'reason' = $2)")
            .bind(action)
            .bind(reason)
            .fetch_one(&self.state.db)
            .await
            .unwrap()
    }
}

fn device_cookie(r: &Raw) -> Option<String> {
    r.cookies().into_iter().find(|c| c.starts_with(DEVICE))
}

fn complete(r: &Raw) {
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["status"], "complete", "{}", r.json());
}

#[tokio::test]
async fn known_devices_and_new_sign_in_emails() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World { app: app.clone(), state, su: super_token };
    w.user("ada", true).await;
    w.risk(json!({"notify_new_device": true})).await;
    let subject = "New sign-in to your oauthz account";

    // The first sign-in makes this browser a known device; it is the
    // account's first device, so no email.
    let r = w.sign_in("ada", PASSWORD, "203.0.113.7", None).await;
    complete(&r);
    let device = device_cookie(&r).expect("device cookie");
    assert!(r.headers.get_all("set-cookie").iter().any(|c| c.to_str().unwrap().contains("Max-Age=34560000; HttpOnly")));
    let session = session_cookie(&r);
    assert_eq!(w.sent_to("ada@example.com", subject), 0);

    // The same browser again: still one device, no email, no new cookie.
    let r = w.sign_in("ada", PASSWORD, "203.0.113.7", Some(&device)).await;
    complete(&r);
    assert!(device_cookie(&r).is_none());
    assert_eq!(w.sent_to("ada@example.com", subject), 0);

    // Another browser: a new device, and an email about it.
    let r = w.sign_in("ada", PASSWORD, "198.51.100.4", None).await;
    complete(&r);
    let other = device_cookie(&r).expect("device cookie");
    assert_ne!(other, device);
    assert_eq!(w.sent_to("ada@example.com", subject), 1);
    {
        let outbox = w.state.outbox.lock().unwrap();
        let m = outbox.iter().rev().find(|m| m.to == "ada@example.com").unwrap();
        assert!(m.text.contains("Device: TestBrowser/1.0") && m.text.contains("Network: 198.51.100.0/24"), "{}", m.text);
        assert!(m.text.contains("https://auth.example.com/ui/account"), "{}", m.text);
    }
    assert_eq!(w.audit("user.device_added", None).await, 2);

    // The user sees both devices, most recent first, without the cookie hash.
    let r = ui_call(&app, BASE, Method::GET, "/api/v1/me/devices", &session, None).await;
    assert_eq!(r.status, StatusCode::OK);
    let list = r.json()["devices"].as_array().unwrap().clone();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0]["network"], "198.51.100.0/24");
    assert_eq!(list[1]["network"], "203.0.113.0/24");
    assert_eq!(list[0]["user_agent"], "TestBrowser/1.0");
    assert!(list[0].get("cookie_hash").is_none());

    // Removing a device makes it new again; it can be removed only once.
    let id = list[0]["id"].as_str().unwrap();
    let r = ui_call(&app, BASE, Method::DELETE, &format!("/api/v1/me/devices/{id}"), &session, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(w.audit("user.device_removed", None).await, 1);
    let r = ui_call(&app, BASE, Method::DELETE, &format!("/api/v1/me/devices/{id}"), &session, None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = w.sign_in("ada", PASSWORD, "198.51.100.4", Some(&other)).await;
    complete(&r);
    assert_eq!(w.sent_to("ada@example.com", subject), 2);

    // Another user cannot remove ada's devices.
    w.user("bob", false).await;
    let r = w.sign_in("bob", PASSWORD, "203.0.113.7", None).await;
    complete(&r);
    let bob = session_cookie(&r);
    let ada_device = ui_call(&app, BASE, Method::GET, "/api/v1/me/devices", &session, None).await.json()["devices"][0]["id"].as_str().unwrap().to_owned();
    let r = ui_call(&app, BASE, Method::DELETE, &format!("/api/v1/me/devices/{ada_device}"), &bob, None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // Without a verified address, no email is sent.
    let r = w.sign_in("bob", PASSWORD, "198.51.100.4", None).await;
    complete(&r);
    assert_eq!(w.sent_to("bob@example.com", subject), 0);

    // A failing mail provider does not fail the sign-in.
    w.api(Method::PUT, "/api/v1/tenant/providers/email", json!({"provider": "http", "endpoint": "http://127.0.0.1:1/x", "signing_key": "k".repeat(32)})).await;
    let r = w.sign_in("ada", PASSWORD, "192.0.2.1", None).await;
    complete(&r);

    // Without notifications, a new device sends nothing.
    w.api(Method::DELETE, "/api/v1/tenant/providers/email", json!({})).await;
    w.risk(json!({"notify_new_device": false})).await;
    let before = w.state.outbox.lock().unwrap().len();
    complete(&w.sign_in("ada", PASSWORD, "192.0.2.2", None).await);
    assert_eq!(w.state.outbox.lock().unwrap().len(), before);
}

#[tokio::test]
async fn risky_sign_ins_step_up_or_are_blocked() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World { app: app.clone(), state, su: super_token };
    w.user("ada", true).await;
    w.user("bob", false).await;
    w.risk(json!({"action": "mfa", "threshold": 60})).await;

    // First sign-ins score nothing: no known device yet.
    let r = w.sign_in("ada", PASSWORD, "203.0.113.7", None).await;
    complete(&r);
    let device = device_cookie(&r).unwrap();
    complete(&w.sign_in("bob", PASSWORD, "203.0.113.7", None).await);

    // A new device on a known network scores 40: below the threshold.
    complete(&w.sign_in("ada", PASSWORD, "203.0.113.99", None).await);

    // A new device on a new network scores 70: a second factor is asked
    // for, here an email code.
    let r = w.sign_in("ada", PASSWORD, "198.51.100.4", None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["status"], "continue", "{}", r.json());
    assert_eq!(r.json()["flow"]["stage"], "step_up");
    assert!(r.json()["flow"]["methods"].as_array().unwrap().iter().any(|m| m == "email_otp"), "{}", r.json());
    // The known device on a new network scores 30: no step-up.
    complete(&w.sign_in("ada", PASSWORD, "198.51.100.4", Some(&device)).await);

    // Without any second factor, a risky sign-in is refused rather than
    // letting whoever signs in enroll an authenticator.
    let r = w.sign_in("bob", PASSWORD, "198.51.100.4", None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&r.body));
    // Not even where the tenant requires MFA.
    let mut settings = w.api(Method::GET, "/api/v1/tenant/settings", json!({})).await;
    settings["login"]["mfa"] = json!("required");
    w.api(Method::PUT, "/api/v1/tenant/settings", settings).await;
    let r = w.sign_in("bob", PASSWORD, "198.51.100.5", None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&r.body));
    let mut settings = w.api(Method::GET, "/api/v1/tenant/settings", json!({})).await;
    settings["login"]["mfa"] = json!("enrolled");
    w.api(Method::PUT, "/api/v1/tenant/settings", settings).await;

    // Blocking: from 40 points a new device is refused, and audited.
    w.risk(json!({"action": "block", "threshold": 40})).await;
    let r = w.sign_in("ada", PASSWORD, "203.0.113.7", None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.json()["detail"].as_str().unwrap().contains("looks unusual"), "{}", r.json());
    assert_eq!(w.audit("session.login_failed", Some("risk_blocked")).await, 1);
    // The known device signs in.
    complete(&w.sign_in("ada", PASSWORD, "203.0.113.7", Some(&device)).await);

    // Failed attempts count too, 10 points each up to 30: at a threshold of
    // 30, three wrong passwords block even the known device on its own
    // network.
    w.risk(json!({"action": "block", "threshold": 30})).await;
    for _ in 0..2 {
        let r = w.sign_in("ada", "wrong password!", "203.0.113.7", Some(&device)).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    complete(&w.sign_in("ada", PASSWORD, "203.0.113.7", Some(&device)).await);
    for _ in 0..4 {
        let r = w.sign_in("ada", "wrong password!", "203.0.113.7", Some(&device)).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    let r = w.sign_in("ada", PASSWORD, "203.0.113.7", Some(&device)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(w.audit("session.login_failed", Some("risk_blocked")).await, 2);

    // The policy can be turned off again.
    w.risk(json!({"action": "allow"})).await;
    complete(&w.sign_in("ada", PASSWORD, "198.51.100.200", None).await);

    // Thresholds are 1..=100.
    let mut settings = w.api(Method::GET, "/api/v1/tenant/settings", json!({})).await;
    settings["risk"]["threshold"] = json!(0);
    let (s, _) = call(&app, Method::PUT, BASE, "/api/v1/tenant/settings", Some(&w.su), Some(settings)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}
