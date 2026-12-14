//! Self-service (`/api/v1/me`) as a signed-in user: recent-sign-in rules,
//! the password, credentials (TOTP, passkeys through a software
//! authenticator, recovery codes), contact verification, sessions,
//! consents and linked identities.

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

/// A signed-in browser session of one user.
#[derive(Clone)]
struct Me {
    app: axum::Router,
    cookie: String,
}

impl Me {
    async fn sign_in(app: &axum::Router, user: &str, password: &str) -> Me {
        Me { app: app.clone(), cookie: browser_sign_in(app, BASE, user, password).await }
    }
    async fn req(&self, m: Method, path: &str, body: Option<Value>) -> Raw {
        ui_call(&self.app, BASE, m, &format!("/api/v1/me{path}"), &self.cookie, body).await
    }
    async fn ok(&self, m: Method, path: &str, body: Option<Value>) -> Value {
        let r = self.req(m, path, body).await;
        assert!(r.status.is_success(), "{path}: {} {}", r.status, String::from_utf8_lossy(&r.body));
        if r.body.is_empty() { Value::Null } else { r.json() }
    }
    async fn status(&self, m: Method, path: &str, body: Option<Value>) -> StatusCode {
        self.req(m, path, body).await.status
    }
    /// (id, kind) of each credential.
    async fn credentials(&self) -> Vec<(String, String)> {
        let c = self.ok(Method::GET, "/credentials", None).await;
        c["credentials"].as_array().unwrap().iter().map(|c| (c["id"].as_str().unwrap().to_owned(), c["kind"].as_str().unwrap().to_owned())).collect()
    }
    async fn credential(&self, kind: &str) -> String {
        self.credentials().await.into_iter().find(|(_, k)| k == kind).unwrap_or_else(|| panic!("no {kind} credential")).0
    }
    async fn register_passkey(&self, pk: &mut SoftPasskey) -> Value {
        let start = self.ok(Method::POST, "/passkeys", Some(json!({"name": "Laptop"}))).await;
        let cred = pk.register(&start["options"], ORIGIN);
        self.ok(Method::POST, &format!("/passkeys/{}", start["id"].as_str().unwrap()), Some(json!({"credential": cred}))).await
    }
}

async fn user(app: &axum::Router, su: Option<&str>, name: &str, extra: Value) -> String {
    let mut body = json!({"username": name, "email": format!("{name}@example.com"), "password": format!("{name}'s long password")});
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    let (s, u) = call(app, Method::POST, BASE, "/api/v1/users", su, Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    u["id"].as_str().unwrap().to_owned()
}

fn totp_code(secret_b32: &str) -> String {
    let t = oauthz_authn::totp::Totp {
        secret: data_encoding::BASE32_NOPAD.decode(secret_b32.as_bytes()).unwrap(),
        algorithm: oauthz_authn::totp::Algorithm::Sha1,
        digits: 6,
        period: 30,
        skew: 1,
    };
    t.code_at(time::OffsetDateTime::now_utc().unix_timestamp() as u64)
}

/// The newest 6-digit code sent to `to` through the log provider.
fn last_code(state: &oauthz_server::AppState, to: &str) -> String {
    let outbox = state.outbox.lock().unwrap();
    let msg = outbox.iter().rev().find(|m| m.to == to).expect("message sent");
    msg.text.split(|c: char| !c.is_ascii_digit()).find(|w| w.len() == 6).expect("6-digit code in message").to_owned()
}

#[tokio::test]
async fn password_and_recent_sign_in() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    user(&app, su, "ann", json!({})).await;
    let me = Me::sign_in(&app, "ann", "ann's long password").await;
    let other = Me::sign_in(&app, "ann", "ann's long password").await;
    let change = |current: &str| json!({"current_password": current, "new_password": "ann's newer long password"});

    // A personal access token cannot make credential changes.
    let pat = me.ok(Method::POST, "/tokens", Some(json!({"name": "cli"}))).await["token"].as_str().unwrap().to_owned();
    let (s, b) = call(&app, Method::PUT, BASE, "/api/v1/me/password", Some(&pat), Some(change("ann's long password"))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");

    // A session whose sign-in is not recent must sign in again.
    let stale = Me::sign_in(&app, "ann", "ann's long password").await;
    let sid = stale.ok(Method::GET, "", None).await["session_id"].as_str().unwrap().to_owned();
    sqlx::query("UPDATE sessions SET auth_events = '[]' WHERE id = $1").bind(&sid).execute(&state.db).await.unwrap();
    let r = stale.req(Method::PUT, "/password", Some(change("ann's long password"))).await;
    assert_eq!((r.status, r.json()["type"].as_str().map(|t| t.ends_with("reauthentication_required"))), (StatusCode::UNAUTHORIZED, Some(true)));

    // The current password must match; changing it ends the other sessions.
    let r = me.req(Method::PUT, "/password", Some(change("wrong"))).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(me.status(Method::PUT, "/password", Some(change("ann's long password"))).await, StatusCode::NO_CONTENT);
    assert_eq!(other.status(Method::GET, "", None).await, StatusCode::UNAUTHORIZED, "other sessions end");
    assert!(me.status(Method::GET, "", None).await.is_success(), "this one stays");
    Me::sign_in(&app, "ann", "ann's newer long password").await;

    // A user without a password sets one without the current one.
    let (_, u) = call(&app, Method::POST, BASE, "/api/v1/users", su, Some(json!({"username": "nopw", "email": "nopw@example.com"}))).await;
    let uid = u["id"].as_str().unwrap();
    call(&app, Method::PUT, BASE, &format!("/api/v1/users/{uid}/password"), su, Some(json!({"password": "nopw's long password"}))).await;
    let np = Me::sign_in(&app, "nopw", "nopw's long password").await;
    sqlx::query("DELETE FROM credentials WHERE user_id = $1 AND kind = 'password'").bind(uid).execute(&state.db).await.unwrap();
    assert_eq!(np.status(Method::PUT, "/password", Some(json!({"new_password": "nopw's newer long password"}))).await, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn credentials_and_passkeys() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    user(&app, su, "bo", json!({})).await;
    let me = Me::sign_in(&app, "bo", "bo's long password").await;

    // Recovery codes need a second factor first.
    assert_eq!(me.status(Method::POST, "/recovery-codes", None).await, StatusCode::BAD_REQUEST);

    // TOTP brings recovery codes; removing the last second factor removes them.
    let enroll = me.ok(Method::POST, "/totp", Some(json!({}))).await;
    let confirmed = me
        .ok(Method::POST, &format!("/totp/{}/confirm", enroll["id"].as_str().unwrap()), Some(json!({"code": totp_code(enroll["secret"].as_str().unwrap())})))
        .await;
    assert_eq!(confirmed["recovery_codes"].as_array().map(Vec::len), Some(10), "{confirmed}");
    let totp = me.credential("totp").await;
    assert_eq!(me.status(Method::DELETE, &format!("/credentials/{totp}"), None).await, StatusCode::NO_CONTENT);
    let kinds: Vec<String> = me.credentials().await.into_iter().map(|(_, k)| k).collect();
    assert_eq!(kinds, ["password"], "recovery codes go with the last second factor");
    assert_eq!(me.status(Method::DELETE, &format!("/credentials/{totp}"), None).await, StatusCode::NOT_FOUND);

    // A passkey: registered with a software authenticator.
    let mut pk = SoftPasskey::new();
    let done = me.register_passkey(&mut pk).await;
    assert_eq!(done["confirmed"], true);
    assert!(done["recovery_codes"].as_array().is_some_and(|c| !c.is_empty()), "the first second factor brings recovery codes: {done}");
    let passkey = me.credential("passkey").await;
    // Finishing it again, or answering another registration's challenge, fails.
    let again = pk.register(&json!({"publicKey": {"rp": {"id": "auth.example.com"}, "user": {"id": "x"}, "challenge": "AAAA"}}), ORIGIN);
    assert_eq!(me.status(Method::POST, &format!("/passkeys/{passkey}"), Some(json!({"credential": again}))).await, StatusCode::NOT_FOUND);
    let start = me.ok(Method::POST, "/passkeys", None).await;
    assert_eq!(
        me.status(Method::POST, &format!("/passkeys/{}", start["id"].as_str().unwrap()), Some(json!({"credential": again}))).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(me.ok(Method::POST, "/recovery-codes", None).await["recovery_codes"].as_array().map(Vec::len), Some(10));
    // An unfinished registration is not a credential to remove.
    assert_eq!(me.status(Method::DELETE, &format!("/credentials/{}", start["id"].as_str().unwrap()), None).await, StatusCode::NOT_FOUND);
    // Another factor while codes exist brings none; it confirms only once.
    let enroll = me.ok(Method::POST, "/totp", Some(json!({"name": "Phone"}))).await;
    let confirm = format!("/totp/{}/confirm", enroll["id"].as_str().unwrap());
    let code = totp_code(enroll["secret"].as_str().unwrap());
    assert_eq!(me.ok(Method::POST, &confirm, Some(json!({"code": code}))).await["recovery_codes"], Value::Null);
    assert_eq!(me.status(Method::POST, &confirm, Some(json!({"code": code}))).await, StatusCode::NOT_FOUND);
    // Removing it keeps the recovery codes: the passkey remains.
    assert_eq!(me.status(Method::DELETE, &format!("/credentials/{}", enroll["id"].as_str().unwrap()), None).await, StatusCode::NO_CONTENT);
    assert!(me.credentials().await.iter().any(|(_, k)| k == "recovery_codes"));
    // So does a second passkey.
    assert_eq!(me.register_passkey(&mut SoftPasskey::new()).await["recovery_codes"], Value::Null);

    // A password cannot be removed here. Without one (an account made
    // without a password), the last passkey is the only way in (no
    // verified email, no linked provider) and cannot be removed.
    let password = me.credential("password").await;
    assert_eq!(me.status(Method::DELETE, &format!("/credentials/{password}"), None).await, StatusCode::NOT_FOUND);
    sqlx::query("DELETE FROM credentials WHERE id = $1").bind(&password).execute(&state.db).await.unwrap();
    assert_eq!(me.status(Method::DELETE, &format!("/credentials/{passkey}"), None).await, StatusCode::NO_CONTENT, "another passkey remains");
    let last = me.credential("passkey").await;
    assert_eq!(me.status(Method::DELETE, &format!("/credentials/{last}"), None).await, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn contact_verification() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let uid = user(&app, su, "cy", json!({"phone": "+15555550123"})).await;
    let me = Me::sign_in(&app, "cy", "cy's long password").await;

    assert_eq!(me.status(Method::POST, "/verify/fax", None).await, StatusCode::NOT_FOUND);
    let otp = oauthz_zid::OtpId::generate().to_string();
    assert_eq!(me.status(Method::POST, "/verify/fax/confirm", Some(json!({"challenge_id": otp, "code": "1"}))).await, StatusCode::NOT_FOUND);
    for (channel, to) in [("email", "cy@example.com"), ("phone", "+15555550123")] {
        let sent = me.ok(Method::POST, &format!("/verify/{channel}"), None).await;
        let challenge = sent["challenge_id"].clone();
        let code = last_code(&state, to);
        let wrong = if code == "000000" { "111111" } else { "000000" };
        let r = me.req(Method::POST, &format!("/verify/{channel}/confirm"), Some(json!({"challenge_id": challenge, "code": wrong}))).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{channel}");
        assert_eq!(
            me.status(Method::POST, &format!("/verify/{channel}/confirm"), Some(json!({"challenge_id": challenge, "code": code}))).await,
            StatusCode::NO_CONTENT,
            "{channel}"
        );
        // Nothing left to verify.
        assert_eq!(me.status(Method::POST, &format!("/verify/{channel}"), None).await, StatusCode::BAD_REQUEST, "{channel}");
    }
    let (_, u) = call(&app, Method::GET, BASE, &format!("/api/v1/users/{uid}"), su, None).await;
    assert_eq!((&u["email_verified"], &u["phone_verified"]), (&json!(true), &json!(true)), "{u}");
}

#[tokio::test]
async fn sessions_consents_and_identities() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let did = user(&app, su, "di", json!({})).await;
    let me = Me::sign_in(&app, "di", "di's long password").await;
    let second = Me::sign_in(&app, "di", "di's long password").await;
    let third = Me::sign_in(&app, "di", "di's long password").await;

    // End one other session by id, then all the others.
    let second_id = second.ok(Method::GET, "", None).await["session_id"].as_str().unwrap().to_owned();
    assert_eq!(me.status(Method::DELETE, &format!("/sessions/{second_id}"), None).await, StatusCode::NO_CONTENT);
    assert_eq!(me.status(Method::DELETE, &format!("/sessions/{second_id}"), None).await, StatusCode::NOT_FOUND);
    assert_eq!(second.status(Method::GET, "", None).await, StatusCode::UNAUTHORIZED);
    // A session past its idle timeout is listed but has nothing to end.
    let third_id = third.ok(Method::GET, "", None).await["session_id"].as_str().unwrap().to_owned();
    sqlx::query("UPDATE sessions SET idle_timeout_secs = 60, last_seen_at = now() - interval '1 hour' WHERE id = $1")
        .bind(&third_id)
        .execute(&state.db)
        .await
        .unwrap();
    let fourth = Me::sign_in(&app, "di", "di's long password").await;
    let ended = me.ok(Method::DELETE, "/sessions", None).await;
    assert_eq!(ended["ended"], 1, "{ended}");
    assert_eq!(fourth.status(Method::GET, "", None).await, StatusCode::UNAUTHORIZED);

    // No consent to revoke.
    let some_app = oauthz_zid::AppId::generate().to_string();
    assert_eq!(me.status(Method::DELETE, &format!("/consents/{some_app}"), None).await, StatusCode::NOT_FOUND);

    // Linked identities: unlink one; nothing left to unlink.
    let (s, idp) = call(&app, Method::POST, BASE, "/api/v1/idps", su, Some(json!({"kind": "google", "name": "Google", "config": {"client_id": "c"}}))).await;
    assert_eq!(s, StatusCode::CREATED, "{idp}");
    let idp = idp["id"].as_str().unwrap().to_owned();
    let tenant = me.ok(Method::GET, "", None).await["tenant_id"].as_str().unwrap().to_owned();
    let link = |uid: String| {
        let (db, tenant, idp) = (state.db.clone(), tenant.clone(), idp.clone());
        async move {
            sqlx::query("INSERT INTO user_identities (tenant_id, idp_id, external_sub, user_id, claims) VALUES ($1, $2, $3, $4, '{}')")
                .bind(tenant)
                .bind(idp)
                .bind(format!("sub-{uid}"))
                .bind(uid)
                .execute(&db)
                .await
                .unwrap();
        }
    };
    link(did.clone()).await;
    assert_eq!(me.ok(Method::GET, "/identities", None).await["identities"].as_array().map(Vec::len), Some(1));
    assert_eq!(me.status(Method::DELETE, &format!("/identities/{idp}"), None).await, StatusCode::NO_CONTENT);
    assert_eq!(me.status(Method::DELETE, &format!("/identities/{idp}"), None).await, StatusCode::NOT_FOUND);

    // A provider that is the only way in (no password or passkey, no
    // verified email) cannot be unlinked.
    let eid = user(&app, su, "ed", json!({})).await;
    let ed = Me::sign_in(&app, "ed", "ed's long password").await;
    link(eid).await;
    sqlx::query("DELETE FROM credentials WHERE id = $1").bind(ed.credential("password").await).execute(&state.db).await.unwrap();
    assert_eq!(ed.status(Method::DELETE, &format!("/identities/{idp}"), None).await, StatusCode::BAD_REQUEST);
}

/// An access token with `oauthz:api` counts as a recent sign-in while its
/// `auth_time` is recent.
#[tokio::test]
async fn access_tokens_carry_their_sign_in_time() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let uid = user(&app, su, "fi", json!({})).await;
    let (_, o) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "fi", "name": "Fi"}))).await;
    let org = o["id"].as_str().unwrap().to_owned();
    call(&app, Method::POST, BASE, &format!("/api/v1/orgs/{org}/members"), su, Some(json!({"principal_id": uid}))).await;
    let (_, p) = call(&app, Method::POST, BASE, "/api/v1/projects", su, Some(json!({"org_id": org, "slug": "fi", "name": "Fi"}))).await;
    let (s, a) = call(
        &app,
        Method::POST,
        BASE,
        &format!("/api/v1/projects/{}/apps", p["id"].as_str().unwrap()),
        su,
        Some(json!({"name": "Admin tool", "app_type": "web", "redirect_uris": ["https://app.example/cb"], "allowed_scopes": ["openid", "oauthz:api"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{a}");
    let (client, secret) = (a["client_id"].as_str().unwrap(), a["client_secret"].as_str().unwrap());
    let me = Me::sign_in(&app, "fi", "fi's long password").await;
    // A token for the browser session `cookie`.
    let token_for = |cookie: String| {
        let (app, org) = (app.clone(), org.clone());
        async move {
            let url = format!(
                "/oauth/authorize?response_type=code&client_id={client}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid%20oauthz%3Aapi\
                 &state=s&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&org_id={org}"
            );
            let r = raw(&app, Method::GET, &url, &[("cookie", cookie)], None).await;
            // Consent is asked once; later requests go straight back with a code.
            let code = match query(&r.location(), "flow") {
                Some(flow) => {
                    let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
                    let r = step(&app, &flow, &fc, "consent", json!({"approve": true})).await;
                    let to = r.json()["redirect_to"].as_str().map(str::to_owned).unwrap_or_else(|| r.location().to_string());
                    query(&url::Url::parse(&to).unwrap(), "code")
                }
                None => query(&r.location(), "code"),
            }
            .expect("code");
            let r = raw(
                &app,
                Method::POST,
                "/oauth/token",
                &[("content-type", FORM.into()), basic(client, secret)],
                Some(enc(&[
                    ("grant_type", "authorization_code"),
                    ("code", &code),
                    ("redirect_uri", "https://app.example/cb"),
                    ("code_verifier", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
                ])),
            )
            .await;
            r.json()["access_token"].as_str().expect("access token").to_owned()
        }
    };
    let at = token_for(me.cookie.clone()).await;

    // Only Bearer and DPoP are understood.
    let r = hraw(&app, Method::GET, BASE, "/api/v1/me", &[("authorization", format!("Basic {at}"))], None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // The org's policy is judged by the token's session too.
    let org_path = format!("/api/v1/orgs/{org}");
    assert_eq!(call(&app, Method::GET, BASE, &org_path, Some(&at), None).await.0, StatusCode::OK);
    call(&app, Method::PATCH, BASE, &org_path, su, Some(json!({"policy": {"ip_allowlist": ["10.0.0.0/8"]}}))).await;
    let r = hraw(&app, Method::GET, BASE, &org_path, &[("authorization", format!("Bearer {at}")), ("x-forwarded-for", "203.0.113.7".into())], None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&r.body));
    call(&app, Method::PATCH, BASE, &org_path, su, Some(json!({"policy": {}}))).await;
    // A disabled account's tokens and sessions stop working, whatever
    // revoked (or did not revoke) them.
    let disable = |st: &'static str| {
        let (db, uid) = (state.db.clone(), uid.clone());
        async move { sqlx::query("UPDATE users SET state = $1 WHERE id = $2").bind(st).bind(uid).execute(&db).await.unwrap() }
    };
    disable("disabled").await;
    assert_eq!(call(&app, Method::GET, BASE, "/api/v1/me", Some(&at), None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(ui_call(&app, BASE, Method::GET, "/api/v1/me", &me.cookie, None).await.status, StatusCode::UNAUTHORIZED);
    disable("active").await;
    assert_eq!(call(&app, Method::GET, BASE, "/api/v1/me", Some(&at), None).await.0, StatusCode::OK);

    let (s, b) = call(
        &app,
        Method::PUT,
        BASE,
        "/api/v1/me/password",
        Some(&at),
        Some(json!({"current_password": "fi's long password", "new_password": "fi's newer long password"})),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{b}");
    // A revoked access token is refused, though its session is live (the
    // password change ended the earlier one).
    let me = Me::sign_in(&app, "fi", "fi's newer long password").await;
    let at = token_for(me.cookie.clone()).await;
    assert_eq!(call(&app, Method::GET, BASE, "/api/v1/me", Some(&at), None).await.0, StatusCode::OK);
    let r = raw(&app, Method::POST, "/oauth/revoke", &[("content-type", FORM.into()), basic(client, secret)], Some(enc(&[("token", &at)]))).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(call(&app, Method::GET, BASE, "/api/v1/me", Some(&at), None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(me.status(Method::GET, "", None).await, StatusCode::OK, "the session itself stays signed in");

    // A token issued for a session whose sign-in is old carries that sign-in
    // time, and is no recent sign-in.
    let old = (time::OffsetDateTime::now_utc() - time::Duration::hours(2)).format(&time::format_description::well_known::Rfc3339).unwrap();
    sqlx::query("UPDATE sessions SET auth_events = $1").bind(json!([{"method": "password", "idp_id": null, "at": old}])).execute(&state.db).await.unwrap();
    let at = token_for(me.cookie.clone()).await;
    let (s, b) = call(&app, Method::PUT, BASE, "/api/v1/me/password", Some(&at), Some(json!({"new_password": "fi's newest long password"}))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
    assert!(b["type"].as_str().unwrap_or_default().ends_with("reauthentication_required"), "{b}");
}

/// Credential enrolment refuses a wrong code, and registers a passkey for an
/// account with neither email nor username under its ID, but not for one
/// whose display name is empty.
#[tokio::test]
async fn credential_enrolment_refusals() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let uid = user(&app, Some(&super_token), "gil", json!({})).await;
    let me = Me::sign_in(&app, "gil", "gil's long password").await;

    let enroll = me.ok(Method::POST, "/totp", Some(json!({}))).await;
    let r = me.req(Method::POST, &format!("/totp/{}/confirm", enroll["id"].as_str().unwrap()), Some(json!({"code": "not a code"}))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.json()["type"].as_str().unwrap_or_default().ends_with("bad_code"), "{}", r.json());
    // A stored authenticator without its seed is a server error.
    sqlx::query("UPDATE credentials SET data = data - 'sealed' WHERE id = $1").bind(enroll["id"].as_str().unwrap()).execute(&state.db).await.unwrap();
    let r = me.req(Method::POST, &format!("/totp/{}/confirm", enroll["id"].as_str().unwrap()), Some(json!({"code": "123456"}))).await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);

    let set = |q: &'static str| {
        let (db, uid) = (state.db.clone(), uid.clone());
        async move { sqlx::query(q).bind(uid).execute(&db).await.unwrap() }
    };
    set("UPDATE users SET display_name = '' WHERE id = $1").await;
    assert_eq!(me.status(Method::POST, "/passkeys", None).await, StatusCode::BAD_REQUEST);
    set("UPDATE users SET display_name = NULL, email = NULL, username = NULL WHERE id = $1").await;
    let start = me.ok(Method::POST, "/passkeys", None).await;
    assert_eq!(start["options"]["publicKey"]["user"]["name"], uid.as_str(), "{start}");
    assert_eq!(start["options"]["publicKey"]["user"]["displayName"], uid.as_str(), "{start}");
}

#[tokio::test]
async fn active_workspace_is_carried_by_authorization_and_token_validation() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let uid = user(&app, su, "workspace", json!({})).await;
    let me = Me::sign_in(&app, "workspace", "workspace's long password").await;
    let other_session = Me::sign_in(&app, "workspace", "workspace's long password").await;
    let orgs = |name| call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": name, "name": name})));
    let (_, org) = orgs("workplace").await;
    let (_, other) = orgs("other").await;
    let (_, private) = orgs("private").await;
    let (org, other, private) = (org["id"].as_str().unwrap(), other["id"].as_str().unwrap(), private["id"].as_str().unwrap());
    for id in [org, other] {
        let (status, body) = call(&app, Method::POST, BASE, &format!("/api/v1/orgs/{id}/members"), su, Some(json!({"principal_id": uid}))).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    }
    let options = |cookie: &str| {
        let app = app.clone();
        let cookie = cookie.to_owned();
        async move { ui_call(&app, BASE, Method::GET, "/api/v1/orgs?member_only=true", &cookie, None).await.json() }
    };
    let list = options(&me.cookie).await;
    let ids = list["orgs"].as_array().unwrap().iter().map(|o| o["id"].as_str().unwrap()).collect::<Vec<_>>();
    assert!(ids.contains(&org) && ids.contains(&other) && !ids.contains(&private));
    let path = format!("/api/v1/orgs/{other}");
    let policy = |settings| call(&app, Method::PATCH, BASE, &path, su, Some(json!({"policy": settings})));
    assert_eq!(policy(json!({"ip_allowlist": ["10.0.0.0/8"]})).await.0, StatusCode::OK);
    let list = options(&me.cookie).await;
    assert_eq!(list["orgs"].as_array().unwrap().len(), 1);
    assert_eq!(list["orgs"][0]["id"], org);
    assert_eq!(policy(json!({})).await.0, StatusCode::OK);
    let (_, project) = call(&app, Method::POST, BASE, "/api/v1/projects", su, Some(json!({"org_id": org, "slug": "product", "name": "Product"}))).await;
    let project = project["id"].as_str().unwrap();
    let project_grant = format!("/api/v1/projects/{project}/members/{uid}");
    let context = json!({"org_id": org, "project_id": project});
    let no_workspace = json!({"org_id": null, "project_id": null});
    let select = |body| me.status(Method::PUT, "/workspace", Some(body));
    assert_eq!(select(json!({"project_id": project})).await, StatusCode::BAD_REQUEST);
    assert_eq!(select(json!({"org_id": private})).await, StatusCode::FORBIDDEN);
    assert_eq!(select(json!({"org_id": other, "project_id": project})).await, StatusCode::BAD_REQUEST);
    assert_eq!(select(context.clone()).await, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, Method::PUT, BASE, "/api/v1/me/workspace", su, Some(context.clone())).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, Method::PUT, BASE, &project_grant, su, Some(json!({"role": "viewer"}))).await.0, StatusCode::NO_CONTENT);
    assert_eq!(select(context.clone()).await, StatusCode::NO_CONTENT);
    assert_eq!(me.ok(Method::GET, "", None).await["workspace"], context);
    assert_eq!(other_session.ok(Method::GET, "", None).await["workspace"], no_workspace);

    let (status, client) = call(
        &app,
        Method::POST,
        BASE,
        "/api/v1/apps",
        su,
        Some(json!({"name": "Browser", "app_type": "web", "redirect_uris": ["https://app.example/cb"],
            "grant_types": ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:token-exchange"],
            "allowed_scopes": ["openid", "oauthz:api", "offline_access"]})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{client}");
    let (id, secret) = (client["client_id"].as_str().unwrap(), client["client_secret"].as_str().unwrap());
    let authorize = |org_override: Option<&str>, grant: &'static str| {
        let mut params = vec![
            ("response_type", "code"),
            ("client_id", id),
            ("redirect_uri", "https://app.example/cb"),
            ("scope", grant),
            ("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
            ("code_challenge_method", "S256"),
        ];
        params.extend(org_override.map(|id| ("org_id", id)));
        let path = format!("/oauth/authorize?{}", enc(&params));
        let cookie = me.cookie.clone();
        let app = app.clone();
        async move { raw(&app, Method::GET, &path, &[("cookie", cookie)], None).await }
    };
    let form = |path: &'static str, params: &[(&str, &str)]| {
        let body = enc(params);
        let app = app.clone();
        async move { raw(&app, Method::POST, path, &[("content-type", FORM.into()), basic(id, secret)], Some(body)).await }
    };
    let redeem = |code: &str| {
        form(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", "https://app.example/cb"),
                ("code_verifier", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            ],
        )
    };
    let r = authorize(None, "openid oauthz:api offline_access").await;
    let flow = query(&r.location(), "flow").expect("offline access needs consent");
    let binding = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
    let r = step(&app, &flow, &binding, "consent", json!({"approve": true})).await;
    let code = query(&url::Url::parse(r.json()["redirect_to"].as_str().unwrap()).unwrap(), "code").unwrap();
    let tokens = redeem(&code).await.json();
    let access = tokens["access_token"].as_str().unwrap();
    let refresh = tokens["refresh_token"].as_str().unwrap();
    for token in [access, tokens["id_token"].as_str().unwrap()] {
        let c = jwt_claims(token);
        assert_eq!(c["org_id"], org);
        assert_eq!(c["project_id"], project);
    }
    assert_eq!(call(&app, Method::GET, BASE, "/api/v1/me", Some(access), None).await.1["workspace"], context);
    let introspect = |token: &str| form("/oauth/introspect", &[("token", token)]);
    let userinfo = |token: &str| {
        let app = app.clone();
        let authorization = format!("Bearer {token}");
        async move { raw(&app, Method::GET, "/oauth/userinfo", &[("authorization", authorization)], None).await }
    };
    for body in [introspect(access).await.json(), introspect(refresh).await.json(), userinfo(access).await.json()] {
        assert_eq!(body["org_id"], org, "{body}");
        assert_eq!(body["project_id"], project);
    }

    let code = query(&authorize(Some(other), "openid").await.location(), "code").unwrap();
    let overridden = redeem(&code).await.json();
    let claims = jwt_claims(overridden["access_token"].as_str().unwrap());
    assert_eq!(claims["org_id"], other);
    assert!(claims.get("project_id").is_none());

    assert_eq!(select(json!({"org_id": other})).await, StatusCode::NO_CONTENT);
    assert_eq!(me.ok(Method::GET, "", None).await["workspace"], json!({"org_id": other, "project_id": null}));
    let rotate = |refresh: &str| form("/oauth/token", &[("grant_type", "refresh_token"), ("refresh_token", refresh)]);
    let rotated = rotate(refresh).await.json();
    let claims = jwt_claims(rotated["access_token"].as_str().unwrap());
    assert_eq!(claims["project_id"], project);
    let r = form(
        "/oauth/token",
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"),
            ("subject_token", access),
            ("subject_token_type", "urn:ietf:params:oauth:token-type:access_token"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    assert_eq!(jwt_claims(r.json()["access_token"].as_str().unwrap())["project_id"], project);

    assert_eq!(select(context.clone()).await, StatusCode::NO_CONTENT);
    let pending_code = query(&authorize(None, "openid").await.location(), "code").unwrap();
    assert_eq!(call(&app, Method::DELETE, BASE, &project_grant, su, None).await.0, StatusCode::NO_CONTENT);
    assert_eq!(me.ok(Method::GET, "", None).await["workspace"], no_workspace);
    assert_eq!(introspect(access).await.json()["active"], false);
    let rotated_refresh = rotated["refresh_token"].as_str().unwrap();
    assert_eq!(introspect(rotated_refresh).await.json()["active"], false);
    assert_eq!(rotate(rotated_refresh).await.json()["error"], "invalid_grant");
    assert_eq!(redeem(&pending_code).await.json()["error"], "invalid_grant");
    assert_eq!(query(&authorize(None, "openid").await.location(), "error").as_deref(), Some("access_denied"));
    assert_eq!(userinfo(access).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(select(no_workspace.clone()).await, StatusCode::NO_CONTENT);
    assert_eq!(me.ok(Method::GET, "", None).await["workspace"], no_workspace);
}
