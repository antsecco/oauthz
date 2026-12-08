//! Login-flow factors beyond the happy paths in `http.rs`: passkey sign-in
//! (usernameless and as a second factor) through a software authenticator,
//! and the refusals of the password, code, TOTP and recovery steps.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
#[path = "support/softpasskey.rs"]
mod softpasskey;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};
use softpasskey::SoftPasskey;

const ORIGIN: &str = "https://auth.example.com";

async fn user(app: &axum::Router, su: Option<&str>, name: &str, extra: Value) -> String {
    let mut body = json!({"username": name, "email": format!("{name}@example.com"), "email_verified": true, "password": format!("{name}'s long password")});
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    let (s, u) = call(app, Method::POST, BASE, "/api/v1/users", su, Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    u["id"].as_str().unwrap().to_owned()
}

async fn settings(app: &axum::Router, su: Option<&str>, login: Value) {
    let (_, mut s) = call(app, Method::GET, BASE, "/api/v1/tenant/settings", su, None).await;
    for (k, v) in login.as_object().unwrap() {
        s["login"][k] = v.clone();
    }
    let (st, b) = call(app, Method::PUT, BASE, "/api/v1/tenant/settings", su, Some(s)).await;
    assert!(st.is_success(), "{b}");
}

/// Registers a passkey for `name` through the self-service API.
async fn register(app: &axum::Router, name: &str) -> SoftPasskey {
    register_n(app, name, 1).await.remove(0)
}

/// Registers `n` passkeys in one session (once one exists, a password alone
/// no longer signs in).
async fn register_n(app: &axum::Router, name: &str, n: usize) -> Vec<SoftPasskey> {
    let cookie = browser_sign_in(app, BASE, name, &format!("{name}'s long password")).await;
    let mut out = Vec::new();
    for _ in 0..n {
        let start = ui_call(app, BASE, Method::POST, "/api/v1/me/passkeys", &cookie, Some(json!({}))).await.json();
        let mut pk = SoftPasskey::new();
        let cred = pk.register(&start["options"], ORIGIN);
        let path = format!("/api/v1/me/passkeys/{}", start["id"].as_str().unwrap());
        let r = ui_call(app, BASE, Method::POST, &path, &cookie, Some(json!({"credential": cred}))).await;
        assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
        out.push(pk);
    }
    out
}

fn err(r: &Raw) -> String {
    r.json()["detail"].as_str().unwrap_or_default().to_owned()
}

async fn options(app: &axum::Router, flow: &str, fc: &str) -> Value {
    let r = step(app, flow, fc, "passkey/options", json!({})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    r.json()
}

#[tokio::test]
async fn usernameless_passkey_sign_in() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    settings(&app, su, json!({"passkey": true})).await;
    let ann = user(&app, su, "ann", json!({})).await;
    let bo = user(&app, su, "bo", json!({})).await;
    let mut pk = register(&app, "ann").await;
    let mut bo_pk = register(&app, "bo").await;

    // Options come first.
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "passkey", json!({"credential": pk.authenticate(&json!({"rpId": "auth.example.com", "challenge": "AAAA"}), ORIGIN)})).await;
    assert!(err(&r).contains("options first"), "{}", err(&r));

    // Refused: no user handle, a passkey nobody registered, a handle that is
    // not the passkey's owner, the wrong origin. Each counts as an attempt.
    for handle in [None, Some("AAAAAAAAAAAAAAAAAAAAAA")] {
        let mut stranger = SoftPasskey::new();
        stranger.user_handle = handle.map(str::to_owned);
        let (flow, fc) = local_flow(&app, &[]).await;
        let o = options(&app, &flow, &fc).await;
        let r = step(&app, &flow, &fc, "passkey", json!({"credential": stranger.authenticate(&o, ORIGIN)})).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", String::from_utf8_lossy(&r.body));
    }
    let (flow, fc) = local_flow(&app, &[]).await;
    let o = options(&app, &flow, &fc).await;
    let handle = bo_pk.user_handle.clone();
    bo_pk.user_handle = pk.user_handle.clone();
    let r = step(&app, &flow, &fc, "passkey", json!({"credential": bo_pk.authenticate(&o, ORIGIN)})).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "handle mismatch");
    bo_pk.user_handle = handle;
    let (flow, fc) = local_flow(&app, &[]).await;
    let o = options(&app, &flow, &fc).await;
    let r = step(&app, &flow, &fc, "passkey", json!({"credential": pk.authenticate(&o, "https://evil.example")})).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "wrong origin");

    // Signed in; the raised counter is stored.
    let (flow, fc) = local_flow(&app, &[]).await;
    let o = options(&app, &flow, &fc).await;
    assert!(o["publicKey"]["allowCredentials"].as_array().is_none_or(Vec::is_empty), "discoverable: {o}");
    let r = step(&app, &flow, &fc, "passkey", json!({"credential": pk.authenticate(&o, ORIGIN)})).await;
    assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
    session_cookie(&r);
    // An authenticator without a counter signs in too (nothing to update).
    bo_pk.counterless = true;
    bo_pk.counter = 0;
    let (flow, fc) = local_flow(&app, &[]).await;
    let o = options(&app, &flow, &fc).await;
    let r = step(&app, &flow, &fc, "passkey", json!({"credential": bo_pk.authenticate(&o, ORIGIN)})).await;
    assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
    let me = ui_call(&app, BASE, Method::GET, "/api/v1/me", &session_cookie(&r), None).await.json();
    assert_eq!(me["user"]["id"], bo.as_str(), "the session is bo's: {me}");

    // A disabled account cannot sign in with its passkey.
    call(&app, Method::PUT, BASE, &format!("/api/v1/users/{ann}/state"), su, Some(json!({"state": "disabled"}))).await;
    let (flow, fc) = local_flow(&app, &[]).await;
    let o = options(&app, &flow, &fc).await;
    let r = step(&app, &flow, &fc, "passkey", json!({"credential": pk.authenticate(&o, ORIGIN)})).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    // Passkeys switched off.
    settings(&app, su, json!({"passkey": false})).await;
    let (flow, fc) = local_flow(&app, &[]).await;
    assert_eq!(step(&app, &flow, &fc, "passkey/options", json!({})).await.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn passkey_as_second_factor() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    settings(&app, su, json!({"passkey": true})).await;
    user(&app, su, "cy", json!({})).await;
    user(&app, su, "di", json!({})).await;
    let mut keys = register_n(&app, "cy", 2).await;
    let (mut pk, mut spare) = (keys.remove(0), keys.remove(0));
    let mut other = register(&app, "di").await;
    settings(&app, su, json!({"mfa": "required"})).await;
    let password = |flow: String, fc: String| {
        let app = app.clone();
        async move {
            let r = step(&app, &flow, &fc, "password", json!({"username": "cy", "password": "cy's long password"})).await;
            assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
            assert_eq!(r.json()["flow"]["stage"], "step_up", "{}", r.json());
        }
    };

    let (flow, fc) = local_flow(&app, &[]).await;
    password(flow.clone(), fc.clone()).await;
    let r = step(&app, &flow, &fc, "passkey", json!({"credential": pk.authenticate(&json!({"rpId": "auth.example.com", "challenge": "AAAA"}), ORIGIN)})).await;
    assert!(err(&r).contains("options first"), "{}", err(&r));
    let o = options(&app, &flow, &fc).await;
    assert_eq!(o["publicKey"]["allowCredentials"].as_array().map(Vec::len), Some(2), "only cy's passkeys: {o}");
    // Another user's passkey, or the wrong origin, is refused.
    let r = step(&app, &flow, &fc, "passkey", json!({"credential": other.authenticate(&o, ORIGIN)})).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let o = options(&app, &flow, &fc).await;
    let r = step(&app, &flow, &fc, "passkey", json!({"credential": pk.authenticate(&o, "https://evil.example")})).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // A passkey removed after the options were issued is no longer accepted.
    let o = options(&app, &flow, &fc).await;
    let lookup = data_encoding::BASE64URL_NOPAD.encode(&spare.cred_id);
    sqlx::query("DELETE FROM credentials WHERE kind = 'passkey' AND lookup_key = $1").bind(&lookup).execute(&state.db).await.unwrap();
    let r = step(&app, &flow, &fc, "passkey", json!({"credential": spare.authenticate(&o, ORIGIN)})).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", String::from_utf8_lossy(&r.body));
    let o = options(&app, &flow, &fc).await;
    let r = step(&app, &flow, &fc, "passkey", json!({"credential": pk.authenticate(&o, ORIGIN)})).await;
    assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
    session_cookie(&r);

    // No recovery code is offered to an account without recovery codes left.
    let (flow, fc) = local_flow(&app, &[]).await;
    password(flow.clone(), fc.clone()).await;
    let r = step(&app, &flow, &fc, "recovery", json!({"code": "nope"})).await;
    assert!(r.status == StatusCode::UNAUTHORIZED || r.status == StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&r.body));
}

#[tokio::test]
async fn password_and_code_refusals() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    settings(&app, su, json!({"email_otp": true, "sms_otp": true})).await;
    let eve = user(&app, su, "eve", json!({"phone": "+15555550188"})).await;
    call(&app, Method::PATCH, BASE, &format!("/api/v1/users/{eve}"), su, Some(json!({"phone_verified": true}))).await;

    // A directory that cannot be reached is skipped.
    let (s, b) = call(
        &app,
        Method::POST,
        BASE,
        "/api/v1/idps",
        su,
        Some(json!({"kind": "ldap", "name": "Gone", "config": {"ldap_url": "ldap://127.0.0.1:1", "ldap_base_dn": "dc=example,dc=com"}})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "password", json!({"username": "nobody", "password": "whatever it is"})).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    // A code sent from the plain HTML page answers with a redirect.
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = raw(
        &app,
        Method::POST,
        &format!("/login/flows/{flow}/otp/send"),
        &[("content-type", FORM.into()), ("cookie", fc.clone())],
        Some(enc(&[("channel", "email"), ("login", "eve@example.com")])),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(query(&r.location(), "otp").as_deref(), Some("sent"));
    // The account is disabled before the code is entered.
    let code = {
        let outbox = state.outbox.lock().unwrap();
        let m = outbox.iter().rev().find(|m| m.to == "eve@example.com").unwrap();
        m.text.split(|c: char| !c.is_ascii_digit()).find(|w| w.len() == 6).unwrap().to_owned()
    };
    call(&app, Method::PUT, BASE, &format!("/api/v1/users/{eve}/state"), su, Some(json!({"state": "disabled"}))).await;
    let r = step(&app, &flow, &fc, "otp/verify", json!({"code": code})).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // Nor does its password work.
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "password", json!({"username": "eve", "password": "eve's long password"})).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    call(&app, Method::PUT, BASE, &format!("/api/v1/users/{eve}/state"), su, Some(json!({"state": "active"}))).await;

    // Second factors after the password: a text message, or a code by email
    // after an emailed first step; the password then comes second.
    settings(&app, su, json!({"mfa": "required"})).await;
    let (flow, fc) = local_flow(&app, &[]).await;
    step(&app, &flow, &fc, "password", json!({"username": "eve", "password": "eve's long password"})).await;
    let r = step(&app, &flow, &fc, "otp/send", json!({"channel": "sms"})).await;
    assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
    let code = {
        let outbox = state.outbox.lock().unwrap();
        let m = outbox.iter().rev().find(|m| m.to == "+15555550188").unwrap();
        m.text.split(|c: char| !c.is_ascii_digit()).find(|w| w.len() == 6).unwrap().to_owned()
    };
    let r = step(&app, &flow, &fc, "otp/verify", json!({"code": code})).await;
    assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["status"], "complete", "the text message is the second factor: {}", r.json());
    user(&app, su, "gil", json!({})).await;
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "otp/send", json!({"channel": "email", "login": "gil@example.com"})).await;
    assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
    let code = {
        let outbox = state.outbox.lock().unwrap();
        let m = outbox.iter().rev().find(|m| m.to == "gil@example.com").unwrap();
        m.text.split(|c: char| !c.is_ascii_digit()).find(|w| w.len() == 6).unwrap().to_owned()
    };
    let r = step(&app, &flow, &fc, "otp/verify", json!({"code": code})).await;
    assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
    let r = step(&app, &flow, &fc, "password", json!({"password": "wrong"})).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = step(&app, &flow, &fc, "password", json!({"password": "gil's long password"})).await;
    assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));

    // Methods the flow cannot use: switched off, or not offered to this
    // user at this step; codes go only to verified addresses.
    let ida = user(&app, su, "ida", json!({"email_verified": false})).await;
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "otp/send", json!({"channel": "email", "login": "ida"})).await;
    assert_eq!(r.status, StatusCode::OK, "answered as if sent: {}", String::from_utf8_lossy(&r.body));
    assert!(!state.outbox.lock().unwrap().iter().any(|m| m.to == "ida@example.com"), "nothing goes to an unverified address");
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "password", json!({"username": "ida", "password": "ida's long password"})).await;
    assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
    let r = step(&app, &flow, &fc, "otp/send", json!({"channel": "email"})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json()["type"].as_str().unwrap().ends_with("method_not_offered"), "{}", r.json());
    call(&app, Method::DELETE, BASE, &format!("/api/v1/users/{ida}"), su, None).await;
    settings(&app, su, json!({"sms_otp": false})).await;
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "otp/send", json!({"channel": "sms", "login": "eve"})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.json()["type"].as_str().unwrap().ends_with("method_disabled"), "{}", r.json());

    // A reset code does not help an account disabled after it was sent.
    let (flow, fc) = local_flow(&app, &[]).await;
    let hal = user(&app, su, "hal", json!({})).await;
    let r = step(&app, &flow, &fc, "password/forgot", json!({"login": "hal"})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let code = {
        let outbox = state.outbox.lock().unwrap();
        let m = outbox.iter().rev().find(|m| m.to == "hal@example.com").unwrap();
        m.text.split(|c: char| !c.is_ascii_digit()).find(|w| w.len() == 6).unwrap().to_owned()
    };
    call(&app, Method::PUT, BASE, &format!("/api/v1/users/{hal}/state"), su, Some(json!({"state": "disabled"}))).await;
    let r = step(&app, &flow, &fc, "password/reset", json!({"code": code, "password": "hal's brand new password"})).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", String::from_utf8_lossy(&r.body));
}

#[tokio::test]
async fn totp_steps() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    // No verified email, so the authenticator is the only second factor.
    user(&app, su, "fay", json!({"email_verified": false})).await;
    let cookie = browser_sign_in(&app, BASE, "fay", "fay's long password").await;
    settings(&app, su, json!({"mfa": "required"})).await;
    let password = || {
        let app = app.clone();
        async move {
            let (flow, fc) = local_flow(&app, &[]).await;
            let r = step(&app, &flow, &fc, "password", json!({"username": "fay", "password": "fay's long password"})).await;
            assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
            (flow, fc, r.json()["flow"].clone())
        }
    };

    // Enrollment is offered only at the enrollment stage.
    let (flow, fc) = local_flow(&app, &[]).await;
    assert_eq!(step(&app, &flow, &fc, "totp/enroll", json!({})).await.status, StatusCode::BAD_REQUEST);
    let (flow, fc, f) = password().await;
    assert_eq!(f["stage"], "enroll_totp", "{f}");
    let enroll = step(&app, &flow, &fc, "totp/enroll", json!({})).await.json();
    let secret = enroll["secret"].as_str().unwrap().to_owned();
    // Confirmed elsewhere meanwhile (the account page): the flow's pending
    // enrollment is gone.
    let cid = {
        let r = ui_call(&app, BASE, Method::GET, "/api/v1/me/credentials", &cookie, None).await.json();
        r["credentials"].as_array().unwrap().iter().find(|c| c["kind"] == "totp").unwrap()["id"].as_str().unwrap().to_owned()
    };
    // The previous window's code (within skew), so the current one is still
    // unspent for the step-up below; not right before a window turns, or it
    // would fall out of the skew before the server sees it.
    // If the window turns anyway before the server checks it, try again;
    // a refusal within the window is a failure.
    let window = || time::OffsetDateTime::now_utc().unix_timestamp() / 30;
    let code = loop {
        away_from_window_edge().await;
        let began = window();
        let code = totp_code_at(&secret, -30);
        let r = ui_call(&app, BASE, Method::POST, &format!("/api/v1/me/totp/{cid}/confirm"), &cookie, Some(json!({"code": code}))).await;
        if r.status.is_success() {
            break code;
        }
        assert_ne!(window(), began, "refused within its window: {}", String::from_utf8_lossy(&r.body));
    };
    assert!(err(&step(&app, &flow, &fc, "totp", json!({"code": code})).await).contains("no pending enrollment"));

    // The enrolled authenticator as second factor: a wrong code, then the right one.
    let (flow, fc, f) = password().await;
    assert_eq!(f["stage"], "step_up", "{f}");
    assert_eq!(step(&app, &flow, &fc, "totp", json!({"code": wrong_code(&secret)})).await.status, StatusCode::UNAUTHORIZED);
    let r = step(&app, &flow, &fc, "totp", json!({"code": totp_code(&secret)})).await;
    assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
}

/// Waits out the last seconds of a 30-second TOTP window.
async fn away_from_window_edge() {
    let into = time::OffsetDateTime::now_utc().unix_timestamp() % 30;
    if into >= 25 {
        tokio::time::sleep(std::time::Duration::from_secs((31 - into) as u64)).await;
    }
}

/// A six-digit code that no window within reach of the server's skew accepts.
fn wrong_code(secret_b32: &str) -> String {
    // One reading of the clock, so the windows are exactly those around it.
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let near: Vec<String> = (-3..=3).map(|w| totp_code_unix(secret_b32, now + w * 30)).collect();
    (0..1_000_000).map(|n| format!("{n:06}")).find(|c| !near.contains(c)).unwrap()
}

fn totp_code(secret_b32: &str) -> String {
    totp_code_at(secret_b32, 0)
}

fn totp_code_at(secret_b32: &str, offset: i64) -> String {
    totp_code_unix(secret_b32, time::OffsetDateTime::now_utc().unix_timestamp() + offset)
}

/// The code for the window holding the Unix time `at`.
fn totp_code_unix(secret_b32: &str, at: i64) -> String {
    let t = oauthz_authn::totp::Totp {
        secret: data_encoding::BASE32_NOPAD.decode(secret_b32.as_bytes()).unwrap(),
        algorithm: oauthz_authn::totp::Algorithm::Sha1,
        digits: 6,
        period: 30,
        skew: 1,
    };
    t.code_at(at as u64)
}

/// Enrolling an authenticator during an app's sign-in hands out the
/// recovery codes with the step that follows (here: consent).
#[tokio::test]
async fn enrollment_recovery_codes_before_consent() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    user(&app, su, "gus", json!({"email_verified": false})).await;
    settings(&app, su, json!({"mfa": "required"})).await;
    let (_, org) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "o", "name": "O"}))).await;
    let (_, p) = call(&app, Method::POST, BASE, "/api/v1/projects", su, Some(json!({"org_id": org["id"], "slug": "p", "name": "P"}))).await;
    let (s, web) = call(
        &app,
        Method::POST,
        BASE,
        &format!("/api/v1/projects/{}/apps", p["id"].as_str().unwrap()),
        su,
        Some(json!({"name": "Web", "app_type": "web", "redirect_uris": ["https://app.example/cb"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{web}");
    let url = format!(
        "/oauth/authorize?response_type=code&client_id={}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid&state=s&prompt=consent\
         &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
        web["client_id"].as_str().unwrap()
    );
    let r = raw(&app, Method::GET, &url, &[], None).await;
    let flow = query(&r.location(), "flow").unwrap_or_else(|| panic!("{}", r.location()));
    let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
    let r = step(&app, &flow, &fc, "password", json!({"username": "gus", "password": "gus's long password"})).await;
    assert_eq!(r.json()["flow"]["stage"], "enroll_totp", "{}", r.json());
    let secret = step(&app, &flow, &fc, "totp/enroll", json!({})).await.json()["secret"].as_str().unwrap().to_owned();
    away_from_window_edge().await;
    let r = step(&app, &flow, &fc, "totp", json!({"code": totp_code(&secret)})).await;
    let f = r.json();
    assert_eq!((f["status"].as_str(), f["flow"]["stage"].as_str()), (Some("continue"), Some("consent")), "{f}");
    assert!(f["flow"]["extra"]["recovery_codes"].as_array().is_some_and(|c| !c.is_empty()), "{f}");

    // With recovery codes switched off, enrolling hands out none.
    settings(&app, su, json!({"recovery_codes": false})).await;
    user(&app, su, "hap", json!({"email_verified": false})).await;
    let r = raw(&app, Method::GET, &url, &[], None).await;
    let flow = query(&r.location(), "flow").unwrap_or_else(|| panic!("{}", r.location()));
    let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
    let r = step(&app, &flow, &fc, "password", json!({"username": "hap", "password": "hap's long password"})).await;
    assert_eq!(r.json()["flow"]["stage"], "enroll_totp", "{}", r.json());
    let secret = step(&app, &flow, &fc, "totp/enroll", json!({})).await.json()["secret"].as_str().unwrap().to_owned();
    away_from_window_edge().await;
    let f = step(&app, &flow, &fc, "totp", json!({"code": totp_code(&secret)})).await.json();
    assert_eq!(f["flow"]["stage"], "consent", "{f}");
    assert!(f["flow"]["extra"].get("recovery_codes").is_none_or(Value::is_null), "{f}");
    let held: i64 = sqlx::query_scalar("SELECT count(*) FROM credentials WHERE kind = 'recovery_codes'").fetch_one(&state.db).await.unwrap();
    assert_eq!(held, 1, "only gus's");
}
