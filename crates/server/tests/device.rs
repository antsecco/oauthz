//! Device authorization grant edge cases (`oauth/device.rs`): clients and
//! scopes that may not use it, organizations, codes that expired or no
//! longer name a session, who may approve, and storage failures. The happy
//! path is in `http::oauth_client_features`.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// A form POST to `host`.
async fn form_at(app: &axum::Router, host: &str, path: &str, pairs: &[(&str, &str)]) -> (StatusCode, Value) {
    let req = Request::builder().method(Method::POST).uri(path).header("host", host).header("content-type", FORM).body(Body::from(enc(pairs))).unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn pw(name: &str) -> String {
    format!("{name}'s long password")
}

#[tokio::test]
async fn device_grant_edges() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = |m: Method, path: String, body: Option<Value>| {
        let (app, tok) = (app.clone(), super_token.clone());
        async move { call(&app, m, BASE, &path, Some(&tok), body).await }
    };
    let mut ids = std::collections::HashMap::new();
    for name in ["alice", "bob", "carol", "dave", "support"] {
        let (s, u) =
            su(Method::POST, "/api/v1/users".into(), Some(json!({"username": name, "email": format!("{name}@example.com"), "password": pw(name)}))).await;
        assert_eq!(s, StatusCode::CREATED, "{u}");
        ids.insert(name, u["id"].as_str().unwrap().to_owned());
    }
    let (_, org) = su(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "alpha", "name": "Alpha"}))).await;
    let alpha = org["id"].as_str().unwrap().to_owned();
    let (s, _) = su(Method::POST, format!("/api/v1/orgs/{alpha}/members"), Some(json!({"principal_id": ids["alice"], "role": "member"}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, p) = su(Method::POST, "/api/v1/projects".into(), Some(json!({"org_id": alpha, "slug": "p", "name": "P"}))).await;
    let pid = p["id"].as_str().unwrap().to_owned();
    let new_app = |body: Value| {
        let pid = pid.clone();
        async move {
            let (s, a) = su(Method::POST, format!("/api/v1/projects/{pid}/apps"), Some(body)).await;
            assert_eq!(s, StatusCode::CREATED, "{a}");
            a["client_id"].as_str().unwrap().to_owned()
        }
    };
    let tv = new_app(json!({"name": "TV", "app_type": "native", "grant_types": [DEVICE_GRANT]})).await;
    let phone = new_app(json!({"name": "Phone", "app_type": "native", "redirect_uris": ["https://app.example/cb"]})).await;
    let console = new_app(json!({"name": "Console", "app_type": "native", "grant_types": [DEVICE_GRANT], "allowed_scopes": ["openid", "oauthz:api"]})).await;

    let start = |client: String, extra: Vec<(&'static str, String)>, host: &'static str| {
        let app = app.clone();
        async move {
            let mut pairs: Vec<(&str, &str)> = vec![("client_id", &client)];
            if !extra.iter().any(|(k, _)| *k == "scope") {
                pairs.push(("scope", "openid"));
            }
            pairs.extend(extra.iter().map(|(k, v)| (*k, v.as_str())));
            form_at(&app, host, "/oauth/device_authorization", &pairs).await
        }
    };
    let poll = |client: String, code: String| {
        let app = app.clone();
        async move { form_at(&app, BASE, "/oauth/token", &[("grant_type", DEVICE_GRANT), ("device_code", &code), ("client_id", &client)]).await }
    };
    let err = |r: (StatusCode, Value)| r.1["error"].as_str().unwrap_or_default().to_owned();

    // Who may start one, for what.
    assert_eq!(err(start(phone.clone(), vec![], BASE).await), "unauthorized_client");
    assert_eq!(err(start(console.clone(), vec![("scope", "openid oauthz:api".into())], BASE).await), "invalid_scope");
    assert_eq!(err(start(tv.clone(), vec![("org_id", "nonsense".into())], BASE).await), "invalid_request");
    let (s, dv) = start(tv.clone(), vec![("org_id", alpha.clone())], BASE).await;
    assert_eq!(s, StatusCode::OK, "{dv}");
    let (_, ctx) = get(&app, BASE, "/api/v1/context").await;
    let org_host: &'static str = Box::leak(format!("alpha.{}.auth.example.com", ctx["tenant_slug"].as_str().unwrap()).into_boxed_str());
    let (s, on_host) = start(tv.clone(), vec![], org_host).await;
    assert_eq!(s, StatusCode::OK, "{on_host}");

    // Unknown codes, codes of another client, expired codes.
    let code = |v: &Value, k: &str| v[k].as_str().unwrap().to_owned();
    assert_eq!(err(poll(tv.clone(), "nope".into()).await), "invalid_grant");
    assert_eq!(err(poll(console.clone(), code(&dv, "device_code")).await), "invalid_grant");
    let (_, old) = start(tv.clone(), vec![], BASE).await;
    sqlx::query("UPDATE device_codes SET expires_at = now() - interval '1 second' WHERE user_code = $1")
        .bind(code(&old, "user_code").replace('-', ""))
        .execute(&state.db)
        .await
        .unwrap();
    assert_eq!(err(poll(tv.clone(), code(&old, "device_code")).await), "expired_token");

    // Approving for an organization: members only, under its sign-in policy.
    let alice = browser_sign_in(&app, BASE, "alice", &pw("alice")).await;
    let bob = browser_sign_in(&app, BASE, "bob", &pw("bob")).await;
    let decide = |cookie: String, user_code: String, approve: bool| {
        let app = app.clone();
        async move { ui_call(&app, BASE, Method::POST, "/oauth/device/decide", &cookie, Some(json!({"user_code": user_code, "approve": approve}))).await }
    };
    let lookup = ui_call(&app, BASE, Method::POST, "/oauth/device/lookup", &alice, Some(json!({"user_code": code(&on_host, "user_code")}))).await;
    assert_eq!(lookup.json()["org_id"], alpha.as_str(), "the org of the host");
    let r = decide(bob.clone(), code(&dv, "user_code"), true).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.json()["detail"].as_str().unwrap().contains("not a member"), "{}", r.json());
    su(Method::PATCH, format!("/api/v1/orgs/{alpha}"), Some(json!({"policy": {"mfa_required": true}}))).await;
    let r = decide(alice.clone(), code(&dv, "user_code"), true).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.json()["type"].as_str().unwrap().ends_with("/policy_not_satisfied"), "{}", r.json());
    su(Method::PATCH, format!("/api/v1/orgs/{alpha}"), Some(json!({"policy": {}}))).await;
    assert_eq!(decide(alice.clone(), code(&dv, "user_code"), true).await.status, StatusCode::NO_CONTENT);

    // The approving session ended before the device collected its tokens.
    sqlx::query("UPDATE sessions SET expires_at = now() - interval '1 second' WHERE user_id = $1").bind(&ids["alice"]).execute(&state.db).await.unwrap();
    let r = poll(tv.clone(), code(&dv, "device_code")).await;
    assert_eq!(err(r.clone()), "invalid_grant");
    assert!(r.1["error_description"].as_str().unwrap().contains("session has ended"), "{}", r.1);
    // An approval without its user (not written by oauthz) is refused.
    let (_, odd) = start(tv.clone(), vec![], BASE).await;
    sqlx::query("UPDATE device_codes SET status = 'approved' WHERE user_code = $1")
        .bind(code(&odd, "user_code").replace('-', ""))
        .execute(&state.db)
        .await
        .unwrap();
    assert_eq!(err(poll(tv.clone(), code(&odd, "device_code")).await), "invalid_grant");

    // Inactive accounts and impersonators cannot approve.
    let (_, pending) = start(tv.clone(), vec![], BASE).await;
    let carol = browser_sign_in(&app, BASE, "carol", &pw("carol")).await;
    sqlx::query("UPDATE users SET state = 'locked' WHERE id = $1").bind(&ids["carol"]).execute(&state.db).await.unwrap();
    let r = decide(carol, code(&pending, "user_code"), true).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&r.body));
    let (_, role) = su(Method::POST, "/api/v1/roles".into(), Some(json!({"key": "support", "name": "Support", "permissions": ["impersonator"]}))).await;
    su(Method::POST, format!("/api/v1/roles/{}/assignees", role["id"].as_str().unwrap()), Some(json!({"assignee_id": ids["support"]}))).await;
    let sup = browser_sign_in(&app, BASE, "support", &pw("support")).await;
    let r = ui_call(&app, BASE, Method::POST, &format!("/api/v1/users/{}/impersonate", ids["bob"]), &sup, Some(json!({"reason": "ticket 1"}))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    let url = url::Url::parse(r.json()["url"].as_str().unwrap()).unwrap();
    let redeemed = hraw(&app, Method::GET, BASE, &format!("{}?{}", url.path(), url.query().unwrap()), &[], None).await;
    let imp = named_cookie(&redeemed, "__Host-oauthz_session").expect("impersonated session");
    let r = decide(imp, code(&pending, "user_code"), false).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.json()["detail"].as_str().unwrap().contains("impersonating"), "{}", r.json());

    let alice2 = browser_sign_in(&app, BASE, "alice", &pw("alice")).await;
    // A poll without its device code; a CSRF header without a session.
    let r = form_at(&app, BASE, "/oauth/token", &[("grant_type", DEVICE_GRANT), ("client_id", &tv)]).await;
    assert_eq!(err(r.clone()), "invalid_request", "{}", r.1);
    let no_session = raw(
        &app,
        Method::POST,
        "/oauth/device/lookup",
        &[("content-type", "application/json".into()), ("x-oauthz-csrf", "1".into())],
        Some(json!({"user_code": "ABCD-EFGH"}).to_string()),
    )
    .await;
    assert_eq!(no_session.status, StatusCode::UNAUTHORIZED);

    // A code whose app or organization does not read back is unknown, or
    // refused.
    let (_, odd) = start(tv.clone(), vec![("org_id", alpha.clone())], BASE).await;
    let odd_code = code(&odd, "user_code");
    let tamper = |q: &'static str| {
        let (db, uc) = (state.db.clone(), odd_code.replace('-', ""));
        async move { sqlx::query(q).bind(uc).execute(&db).await.unwrap() }
    };
    tamper("ALTER TABLE device_codes DROP CONSTRAINT device_codes_app_id_fkey, DROP CONSTRAINT device_codes_org_id_fkey").await;
    let ask = |user_code: String| {
        let (app, alice) = (app.clone(), alice2.clone());
        async move { ui_call(&app, BASE, Method::POST, "/oauth/device/lookup", &alice, Some(json!({"user_code": user_code}))).await.status }
    };
    tamper("UPDATE device_codes SET app_id = 'not-an-app' WHERE user_code = $1").await;
    assert_eq!(ask(odd_code.clone()).await, StatusCode::NOT_FOUND, "an app id that does not parse");
    tamper("UPDATE device_codes SET app_id = (SELECT id FROM apps WHERE name = 'TV') WHERE user_code = $1").await;
    sqlx::query("ALTER TABLE apps DROP CONSTRAINT apps_app_type_check").execute(&state.db).await.unwrap();
    sqlx::query("UPDATE apps SET app_type = 'unreadable' WHERE name = 'TV'").execute(&state.db).await.unwrap();
    assert_eq!(ask(odd_code.clone()).await, StatusCode::NOT_FOUND, "an app that does not read back");
    sqlx::query("UPDATE apps SET app_type = 'native' WHERE name = 'TV'").execute(&state.db).await.unwrap();
    assert_eq!(ask(odd_code.clone()).await, StatusCode::OK);
    tamper("UPDATE device_codes SET org_id = 'not-an-org' WHERE user_code = $1").await;
    let r = decide(alice2.clone(), odd_code.clone(), true).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "an org id that does not parse");

    // A decision a concurrent request already made.
    sqlx::query("CREATE FUNCTION skip_row() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$").execute(&state.db).await.unwrap();
    sqlx::query("CREATE TRIGGER skip_row BEFORE UPDATE ON device_codes FOR EACH ROW EXECUTE FUNCTION skip_row()").execute(&state.db).await.unwrap();
    let (_, raced) = start(tv.clone(), vec![], BASE).await;
    let r = decide(alice2.clone(), code(&raced, "user_code"), false).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", String::from_utf8_lossy(&r.body));
    sqlx::query("DROP TRIGGER skip_row ON device_codes").execute(&state.db).await.unwrap();

    // A session without a sign-in event cannot approve.
    sqlx::query("UPDATE sessions SET auth_events = '[]' WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()")
        .bind(&ids["alice"])
        .execute(&state.db)
        .await
        .unwrap();
    let r = decide(alice2.clone(), code(&raced, "user_code"), false).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", String::from_utf8_lossy(&r.body));

    // An approval whose user was disabled before the device collected it.
    let (_, later) = start(tv.clone(), vec![], BASE).await;
    let dave = browser_sign_in(&app, BASE, "dave", &pw("dave")).await;
    assert_eq!(decide(dave, code(&later, "user_code"), true).await.status, StatusCode::NO_CONTENT);
    sqlx::query("UPDATE users SET state = 'disabled' WHERE id = $1").bind(&ids["dave"]).execute(&state.db).await.unwrap();
    let r = poll(tv.clone(), code(&later, "device_code")).await;
    assert_eq!(err(r.clone()), "invalid_grant");
    assert!(r.1["error_description"].as_str().unwrap().contains("no longer active"), "{}", r.1);

    // An approval for an org its user has since left yields no tokens
    // (as for authorization codes, REQ-CMB-09-1).
    let (_, left) = start(tv.clone(), vec![("org_id", alpha.clone())], BASE).await;
    let alice2 = browser_sign_in(&app, BASE, "alice", &pw("alice")).await;
    assert_eq!(decide(alice2, code(&left, "user_code"), true).await.status, StatusCode::NO_CONTENT);
    let (s, _) = su(Method::DELETE, format!("/api/v1/orgs/{alpha}/members/{}", ids["alice"]), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let r = poll(tv.clone(), code(&left, "device_code")).await;
    assert!(r.1["error_description"].as_str().unwrap().contains("no longer a member"), "{}", r.1);
    let (s, _) = su(Method::POST, format!("/api/v1/orgs/{alpha}/members"), Some(json!({"principal_id": ids["alice"], "role": "member"}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    // A code that changes at every attempt to redeem it (REQ-OAUTH-CODE-001):
    // nothing is issued or consumed.
    let changes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX));
    changing_hook(&app, &super_token, state.db.clone(), "UPDATE device_codes SET expires_at = expires_at + interval '1 second'", changes.clone()).await;
    let (_, busy) = start(tv.clone(), vec![], BASE).await;
    let bob2 = browser_sign_in(&app, BASE, "bob", &pw("bob")).await;
    assert_eq!(decide(bob2, code(&busy, "user_code"), true).await.status, StatusCode::NO_CONTENT);
    let r = poll(tv.clone(), code(&busy, "device_code")).await;
    assert!(r.1["error_description"].as_str().unwrap().contains("changed while it was being redeemed"), "{}", r.1);
    changes.store(0, std::sync::atomic::Ordering::SeqCst);
    let r = poll(tv.clone(), code(&busy, "device_code")).await;
    assert!(r.1["access_token"].is_string(), "{}", r.1);
    su(Method::PUT, "/api/v1/actions/executions".into(), Some(json!({"condition": "function:pre_access_token", "target_ids": []}))).await;

    // Removed from the org while the tokens are minted: none are issued.
    let removals = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    acting_hook(&app, &super_token, {
        let (app, tok, path, left) = (app.clone(), super_token.clone(), format!("/api/v1/orgs/{alpha}/members/{}", ids["alice"]), removals.clone());
        move || {
            let (app, tok, path, left) = (app.clone(), tok.clone(), path.clone(), left.clone());
            async move {
                if left.swap(0, std::sync::atomic::Ordering::SeqCst) > 0 {
                    assert_eq!(call(&app, Method::DELETE, BASE, &path, Some(&tok), None).await.0, StatusCode::NO_CONTENT);
                }
            }
        }
    })
    .await;
    let (_, minting) = start(tv.clone(), vec![("org_id", alpha.clone())], BASE).await;
    let alice2 = browser_sign_in(&app, BASE, "alice", &pw("alice")).await;
    assert_eq!(decide(alice2, code(&minting, "user_code"), true).await.status, StatusCode::NO_CONTENT);
    removals.store(1, std::sync::atomic::Ordering::SeqCst);
    let r = poll(tv.clone(), code(&minting, "device_code")).await;
    assert!(r.1["error_description"].as_str().unwrap().contains("no longer a member"), "{}", r.1);
    let (s, _) = su(Method::POST, format!("/api/v1/orgs/{alpha}/members"), Some(json!({"principal_id": ids["alice"], "role": "member"}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    // Expired while waiting for the lock: nothing is issued or consumed.
    let (_, slow) = start(tv.clone(), vec![], BASE).await;
    let bob2 = browser_sign_in(&app, BASE, "bob", &pw("bob")).await;
    assert_eq!(decide(bob2, code(&slow, "user_code"), true).await.status, StatusCode::NO_CONTENT);
    let consumed = || async {
        let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM device_codes WHERE status = 'consumed'").fetch_one(&state.db).await.unwrap();
        n
    };
    let before = consumed().await;
    let r = expiring_while_locked(&state.db, "device_codes", poll(tv.clone(), code(&slow, "device_code"))).await;
    assert_eq!(err(r), "expired_token");
    assert_eq!(consumed().await, before);
    su(Method::PUT, "/api/v1/actions/executions".into(), Some(json!({"condition": "function:pre_access_token", "target_ids": []}))).await;

    // Storage failures: no insert succeeds, then every user code is taken.
    sqlx::query("ALTER TABLE device_codes ADD CONSTRAINT no_rows CHECK (false) NOT VALID").execute(&state.db).await.unwrap();
    let r = start(tv.clone(), vec![], BASE).await;
    assert_eq!((r.0, r.1["error_description"].as_str()), (StatusCode::INTERNAL_SERVER_ERROR, Some("internal error")), "{}", r.1);
    sqlx::query("ALTER TABLE device_codes DROP CONSTRAINT no_rows").execute(&state.db).await.unwrap();
    sqlx::query("DELETE FROM device_codes").execute(&state.db).await.unwrap();
    sqlx::query("CREATE UNIQUE INDEX one_code ON device_codes ((true))").execute(&state.db).await.unwrap();
    assert_eq!(start(tv.clone(), vec![], BASE).await.0, StatusCode::OK);
    let r = start(tv.clone(), vec![], BASE).await;
    assert_eq!(r.1["error_description"], "could not allocate a user code", "{}", r.1);
}
