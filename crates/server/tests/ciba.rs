//! Client-initiated backchannel authentication (`oauth/ciba.rs`): who may
//! ask, for whom and for what; how the user hears of it (email, SMS, the
//! audited event); who may decide; polling and ping delivery; the app
//! settings behind it; and storage failures.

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

const CIBA: &str = "urn:openid:params:grant-type:ciba";
const PASSWORD: &str = "a long enough password";

struct World {
    app: axum::Router,
    state: oauthz_server::AppState,
    su: String,
}

struct Client {
    id: String,
    secret: String,
}

impl World {
    async fn api(&self, m: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        call(&self.app, m, BASE, path, Some(&self.su), body).await
    }

    async fn user(&self, name: &str, verified: bool) -> String {
        let (s, u) = self
            .api(
                Method::POST,
                "/api/v1/users",
                Some(json!({"username": name, "email": format!("{name}@example.com"), "email_verified": verified, "password": PASSWORD})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{u}");
        u["id"].as_str().unwrap().to_owned()
    }

    async fn client(&self, body: Value) -> Client {
        let mut body = body;
        body["app_type"] = json!("web");
        if body.get("grant_types").is_none() {
            body["grant_types"] = json!([CIBA]);
        }
        let (s, a) = self.api(Method::POST, "/api/v1/apps", Some(body)).await;
        assert_eq!(s, StatusCode::CREATED, "{a}");
        Client { id: a["client_id"].as_str().unwrap().to_owned(), secret: a["client_secret"].as_str().unwrap().to_owned() }
    }

    async fn post(&self, host: &str, path: &str, c: &Client, pairs: &[(&str, &str)]) -> (StatusCode, Value) {
        let mut all: Vec<(&str, &str)> = vec![("client_id", &c.id), ("client_secret", &c.secret)];
        all.extend_from_slice(pairs);
        let req = Request::builder().method(Method::POST).uri(path).header("host", host).header("content-type", FORM).body(Body::from(enc(&all))).unwrap();
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    /// A backchannel authentication request with `openid` unless a scope is given.
    async fn ask(&self, c: &Client, pairs: &[(&str, &str)]) -> (StatusCode, Value) {
        let mut all = pairs.to_vec();
        if !pairs.iter().any(|(k, _)| *k == "scope") {
            all.push(("scope", "openid"));
        }
        self.post(BASE, "/oauth/bc-authorize", c, &all).await
    }

    async fn poll(&self, c: &Client, auth_req_id: &str) -> (StatusCode, Value) {
        sqlx::query("UPDATE backchannel_requests SET last_polled_at = NULL").execute(&self.state.db).await.unwrap();
        self.post(BASE, "/oauth/token", c, &[("grant_type", CIBA), ("auth_req_id", auth_req_id)]).await
    }

    /// The request id in the last message sent to `to`.
    fn link_to(&self, to: &str) -> String {
        let outbox = self.state.outbox.lock().unwrap();
        let m = outbox.iter().rev().find(|m| m.to == to).unwrap_or_else(|| panic!("nothing sent to {to}"));
        let at = m.text.find("/ui/ciba?request=").unwrap_or_else(|| panic!("no link in {}", m.text));
        m.text[at + "/ui/ciba?request=".len()..].split(|c: char| c.is_whitespace()).next().unwrap().to_owned()
    }

    fn sent_to(&self, to: &str) -> usize {
        self.state.outbox.lock().unwrap().iter().filter(|m| m.to == to).count()
    }

    async fn decide(&self, cookie: &str, request: &str, approve: bool) -> Raw {
        ui_call(&self.app, BASE, Method::POST, "/oauth/ciba/decide", cookie, Some(json!({"request": request, "approve": approve}))).await
    }

    async fn lookup(&self, cookie: &str, request: &str) -> Raw {
        ui_call(&self.app, BASE, Method::POST, "/oauth/ciba/lookup", cookie, Some(json!({"request": request}))).await
    }

    async fn sql(&self, q: &str) {
        sqlx::query(sqlx::AssertSqlSafe(q.to_owned())).execute(&self.state.db).await.unwrap();
    }

    async fn audit(&self, event: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE event_type = $1").bind(event).fetch_one(&self.state.db).await.unwrap()
    }
}

fn err(r: &(StatusCode, Value)) -> String {
    r.1["error"].as_str().unwrap_or_default().to_owned()
}

fn id(r: &(StatusCode, Value)) -> String {
    assert_eq!(r.0, StatusCode::OK, "{}", r.1);
    r.1["auth_req_id"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn ciba_poll_mode() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World { app: app.clone(), state, su: super_token };
    let alice = w.user("alice", true).await;
    let bob = w.user("bob", false).await;
    let carol = w.user("carol", true).await;
    let bank = w.client(json!({"name": "Bank", "grant_types": [CIBA, "refresh_token"], "allowed_scopes": ["openid", "profile", "offline_access"]})).await;
    let other = w.client(json!({"name": "Other", "allowed_scopes": ["openid"]})).await;
    let web = w.client(json!({"name": "Web", "grant_types": ["authorization_code"], "redirect_uris": ["https://web.example/cb"]})).await;
    let api = w.client(json!({"name": "Api", "allowed_scopes": ["openid", "oauthz:api"]})).await;

    // Discovery advertises the endpoint and the modes.
    let (_, d) = get(&app, BASE, "/.well-known/openid-configuration").await;
    assert_eq!(d["backchannel_authentication_endpoint"], "https://auth.example.com/oauth/bc-authorize");
    assert_eq!(d["backchannel_token_delivery_modes_supported"], json!(["poll", "ping"]));
    assert_eq!(d["backchannel_user_code_parameter_supported"], false);
    assert!(d["grant_types_supported"].as_array().unwrap().iter().any(|g| g == CIBA));

    // Who may ask, and how.
    let bad = Client { id: bank.id.clone(), secret: "wrong".into() };
    assert_eq!(err(&w.ask(&bad, &[("login_hint", "alice")]).await), "invalid_client");
    assert_eq!(err(&w.ask(&web, &[("login_hint", "alice")]).await), "unauthorized_client");
    assert_eq!(err(&w.ask(&bank, &[("login_hint", "alice"), ("authorization_details", "[]")]).await), "invalid_authorization_details");
    assert_eq!(err(&w.ask(&bank, &[("login_hint", "alice"), ("request", "eyJ.e30.")]).await), "invalid_request");
    assert_eq!(err(&w.ask(&bank, &[("login_hint", "alice"), ("scope", "profile")]).await), "invalid_scope");
    assert_eq!(err(&w.ask(&bank, &[("login_hint", "alice"), ("scope", "openid bad\u{1}")]).await), "invalid_scope");
    assert_eq!(err(&w.ask(&api, &[("login_hint", "alice"), ("scope", "openid oauthz:api")]).await), "invalid_scope");
    assert_eq!(err(&w.ask(&bank, &[]).await), "invalid_request", "no hint");
    assert_eq!(err(&w.ask(&bank, &[("login_hint", "alice"), ("id_token_hint", "x")]).await), "invalid_request", "two hints");
    assert_eq!(err(&w.ask(&bank, &[("login_hint_token", "x")]).await), "invalid_request");
    assert_eq!(err(&w.ask(&bank, &[("login_hint", "nobody")]).await), "unknown_user_id");
    assert_eq!(err(&w.ask(&bank, &[("login_hint", "zid:test1:user:nobody")]).await), "unknown_user_id");
    assert_eq!(err(&w.ask(&bank, &[("login_hint", "bob@example.com")]).await), "unknown_user_id", "an unverified email names no one");
    assert_eq!(err(&w.ask(&bank, &[("login_hint", "bob")]).await), "access_denied", "no verified email to notify");
    assert_eq!(err(&w.ask(&bank, &[("id_token_hint", "not.a.token")]).await), "invalid_request");
    for m in ["", "   ", "line\nbreak", &"x".repeat(101)] {
        assert_eq!(err(&w.ask(&bank, &[("login_hint", "alice"), ("binding_message", m)]).await), "invalid_binding_message", "{m:?}");
    }
    for e in ["0", "-5", "soon"] {
        assert_eq!(err(&w.ask(&bank, &[("login_hint", "alice"), ("requested_expiry", e)]).await), "invalid_request", "{e}");
    }
    assert_eq!(err(&w.ask(&bank, &[("login_hint", "alice"), ("org_id", "nonsense")]).await), "invalid_request");
    let r = w.ask(&bank, &[("login_hint", "alice"), ("requested_expiry", "86400")]).await;
    assert_eq!(r.1["expires_in"], 1800, "capped: {}", r.1);

    // A request: the user gets an email with the link and the message.
    let before = w.audit("user.backchannel_authentication_requested").await;
    let r = w.ask(&bank, &[("login_hint", &alice), ("binding_message", "Pay 42 EUR to Shop"), ("scope", "openid profile offline_access")]).await;
    let req_id = id(&r);
    assert_eq!((r.1["expires_in"].as_i64(), r.1["interval"].as_i64()), (Some(600), Some(5)), "{}", r.1);
    assert_eq!(w.audit("user.backchannel_authentication_requested").await, before + 1);
    let link = w.link_to("alice@example.com");
    {
        let outbox = w.state.outbox.lock().unwrap();
        let m = outbox.iter().rev().find(|m| m.to == "alice@example.com").unwrap();
        assert_eq!(m.subject.as_deref(), Some("Approve a sign-in to Bank"));
        assert!(m.text.contains("(\"Pay 42 EUR to Shop\")") && m.text.contains("https://auth.example.com/ui/ciba?request="), "{}", m.text);
        assert!(!m.text.contains(&req_id), "the client's handle is never sent to the user");
    }

    // Polling before a decision, and too fast.
    assert_eq!(err(&w.poll(&bank, &req_id).await), "authorization_pending");
    let fast = w.post(BASE, "/oauth/token", &bank, &[("grant_type", CIBA), ("auth_req_id", &req_id)]).await;
    assert_eq!(err(&fast), "slow_down");
    let interval: i32 = sqlx::query_scalar("SELECT interval_secs FROM backchannel_requests WHERE id = $1").bind(&link).fetch_one(&w.state.db).await.unwrap();
    assert_eq!(interval, 10);
    assert_eq!(err(&w.post(BASE, "/oauth/token", &bank, &[("grant_type", CIBA)]).await), "invalid_request");
    assert_eq!(err(&w.poll(&bank, "unknown").await), "invalid_grant");
    assert_eq!(err(&w.poll(&other, &req_id).await), "invalid_grant", "another client's request");
    let rar = w.post(BASE, "/oauth/token", &bank, &[("grant_type", CIBA), ("auth_req_id", &req_id), ("authorization_details", "[]")]).await;
    assert_eq!(err(&rar), "invalid_authorization_details");

    // Only alice sees and decides it.
    let alice_ui = browser_sign_in(&app, BASE, "alice", PASSWORD).await;
    let carol_ui = browser_sign_in(&app, BASE, "carol", PASSWORD).await;
    assert_eq!(w.lookup(&carol_ui, &link).await.status, StatusCode::NOT_FOUND);
    assert_eq!(w.decide(&carol_ui, &link, true).await.status, StatusCode::NOT_FOUND);
    let shown = w.lookup(&alice_ui, &link).await;
    assert_eq!(shown.status, StatusCode::OK);
    let v = shown.json();
    assert_eq!(
        (v["client_id"].as_str(), v["client_name"].as_str(), v["binding_message"].as_str()),
        (Some(bank.id.as_str()), Some("Bank"), Some("Pay 42 EUR to Shop"))
    );
    assert_eq!(v["scopes"], json!(["openid", "profile", "offline_access"]));
    let no_csrf = hraw(&app, Method::POST, BASE, "/oauth/ciba/lookup", &[("cookie", alice_ui.clone())], Some(json!({"request": link}))).await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);
    let no_session = hraw(&app, Method::POST, BASE, "/oauth/ciba/lookup", &[("x-oauthz-csrf", "1".into())], Some(json!({"request": link}))).await;
    assert_eq!(no_session.status, StatusCode::UNAUTHORIZED);
    assert_eq!(w.decide(&alice_ui, &link, true).await.status, StatusCode::NO_CONTENT);
    assert_eq!(w.decide(&alice_ui, &link, false).await.status, StatusCode::NOT_FOUND, "decided once");
    assert_eq!(w.audit("user.backchannel_authentication_decided").await, 1);

    // The tokens: for alice, from her approving session.
    let (s, tokens) = w.poll(&bank, &req_id).await;
    assert_eq!(s, StatusCode::OK, "{tokens}");
    let idt = jwt_claims(tokens["id_token"].as_str().unwrap());
    assert_eq!((idt["sub"].as_str(), idt["aud"].as_str()), (Some(alice.as_str()), Some(bank.id.as_str())));
    assert!(idt["auth_time"].is_i64() && idt["amr"].as_array().is_some_and(|a| a.iter().any(|m| m == "pwd")), "{idt}");
    assert!(tokens["refresh_token"].is_string(), "offline_access: {tokens}");
    let r = w.poll(&bank, &req_id).await;
    assert!(err(&r) == "invalid_grant" && r.1["error_description"].as_str().unwrap().contains("already used"), "{}", r.1);

    // An ID token the client was issued names the user too; another
    // client's, or a token of another kind, does not.
    let id_token = tokens["id_token"].as_str().unwrap().to_owned();
    let r = w.ask(&bank, &[("id_token_hint", &id_token)]).await;
    let hinted = id(&r);
    assert_eq!(err(&w.ask(&other, &[("id_token_hint", &id_token)]).await), "invalid_request");
    assert_eq!(err(&w.ask(&bank, &[("id_token_hint", tokens["access_token"].as_str().unwrap())]).await), "invalid_request");

    // Denied; expired.
    let hinted_link = w.link_to("alice@example.com");
    assert_eq!(w.decide(&alice_ui, &hinted_link, false).await.status, StatusCode::NO_CONTENT);
    assert_eq!(err(&w.poll(&bank, &hinted).await), "access_denied");
    let old = id(&w.ask(&bank, &[("login_hint", "alice@example.com")]).await);
    w.sql("UPDATE backchannel_requests SET expires_at = now() - interval '1 second' WHERE status = 'pending'").await;
    assert_eq!(err(&w.poll(&bank, &old).await), "expired_token");
    assert_eq!(w.lookup(&alice_ui, &w.link_to("alice@example.com")).await.status, StatusCode::NOT_FOUND);

    // The approving session ended, or the user was disabled, before the
    // client collected the tokens; an approval without a session (not
    // written by oauthz).
    let ended = id(&w.ask(&bank, &[("login_hint", "alice")]).await);
    let alice2 = browser_sign_in(&app, BASE, "alice", PASSWORD).await;
    assert_eq!(w.decide(&alice2, &w.link_to("alice@example.com"), true).await.status, StatusCode::NO_CONTENT);
    w.sql(&format!("UPDATE sessions SET expires_at = now() - interval '1 second' WHERE user_id = '{alice}'")).await;
    let r = w.poll(&bank, &ended).await;
    assert!(r.1["error_description"].as_str().unwrap().contains("session has ended"), "{}", r.1);
    let carols = id(&w.ask(&bank, &[("login_hint", "carol")]).await);
    assert_eq!(w.decide(&carol_ui, &w.link_to("carol@example.com"), true).await.status, StatusCode::NO_CONTENT);
    w.sql(&format!("UPDATE users SET state = 'disabled' WHERE id = '{carol}'")).await;
    let r = w.poll(&bank, &carols).await;
    assert!(r.1["error_description"].as_str().unwrap().contains("no longer active"), "{}", r.1);
    assert_eq!(err(&w.ask(&bank, &[("login_hint", "carol")]).await), "unknown_user_id", "an inactive user");
    w.sql(&format!("UPDATE users SET state = 'active' WHERE id = '{carol}'")).await;
    let odd = id(&w.ask(&bank, &[("login_hint", "carol")]).await);
    w.sql("UPDATE backchannel_requests SET status = 'approved' WHERE status = 'pending'").await;
    assert_eq!(err(&w.poll(&bank, &odd).await), "invalid_grant");
    // A stored session id that names no session is a session that ended.
    let corrupt = id(&w.ask(&bank, &[("login_hint", "carol")]).await);
    w.sql("ALTER TABLE backchannel_requests DROP CONSTRAINT backchannel_requests_session_id_fkey").await;
    w.sql("UPDATE backchannel_requests SET status = 'approved', session_id = 'not-a-session' WHERE status = 'pending'").await;
    let r = w.poll(&bank, &corrupt).await;
    assert_eq!((r.0, err(&r)), (StatusCode::BAD_REQUEST, "invalid_grant".into()), "{}", r.1);
    assert!(r.1["error_description"].as_str().unwrap().contains("session has ended"), "{}", r.1);

    // A locked account cannot decide; nor can a session without a sign-in.
    let carol_ui = browser_sign_in(&app, BASE, "carol", PASSWORD).await;
    w.ask(&bank, &[("login_hint", "carol")]).await;
    let pending = w.link_to("carol@example.com");
    w.sql(&format!("UPDATE users SET state = 'locked' WHERE id = '{carol}'")).await;
    assert_eq!(w.decide(&carol_ui, &pending, true).await.status, StatusCode::FORBIDDEN);
    w.sql(&format!("UPDATE users SET state = 'active' WHERE id = '{carol}'")).await;
    w.sql(&format!("UPDATE sessions SET auth_events = '[]' WHERE user_id = '{carol}'")).await;
    assert_eq!(w.decide(&carol_ui, &pending, false).await.status, StatusCode::UNAUTHORIZED);

    // An impersonator cannot decide for the user.
    let support = w.user("support", true).await;
    let (_, role) = w.api(Method::POST, "/api/v1/roles", Some(json!({"key": "support", "name": "Support", "permissions": ["impersonator"]}))).await;
    w.api(Method::POST, &format!("/api/v1/roles/{}/assignees", role["id"].as_str().unwrap()), Some(json!({"assignee_id": support}))).await;
    let sup = browser_sign_in(&app, BASE, "support", PASSWORD).await;
    let r = ui_call(&app, BASE, Method::POST, &format!("/api/v1/users/{alice}/impersonate"), &sup, Some(json!({"reason": "ticket 1"}))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    let url = url::Url::parse(r.json()["url"].as_str().unwrap()).unwrap();
    let redeemed = hraw(&app, Method::GET, BASE, &format!("{}?{}", url.path(), url.query().unwrap()), &[], None).await;
    let imp = named_cookie(&redeemed, "__Host-oauthz_session").expect("impersonated session");
    w.ask(&bank, &[("login_hint", "alice")]).await;
    let r = w.decide(&imp, &w.link_to("alice@example.com"), true).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.json()["detail"].as_str().unwrap().contains("impersonating"), "{}", r.json());

    // SMS: the user needs a verified number; the message carries the link.
    w.api(Method::PATCH, &format!("/api/v1/apps/{}", bank.id), Some(json!({"backchannel_user_notification": "sms"}))).await;
    assert_eq!(err(&w.ask(&bank, &[("login_hint", "carol")]).await), "access_denied");
    w.sql(&format!("UPDATE users SET phone = '+15550100', phone_verified = true WHERE id = '{carol}'")).await;
    id(&w.ask(&bank, &[("login_hint", "carol"), ("binding_message", "Code 7")]).await);
    let sms = w.link_to("+15550100");
    assert_eq!(w.lookup(&browser_sign_in(&app, BASE, "carol", PASSWORD).await, &sms).await.status, StatusCode::OK);
    // Actions: nothing is sent; the audited event carries the link.
    w.api(Method::PATCH, &format!("/api/v1/apps/{}", bank.id), Some(json!({"backchannel_user_notification": "actions"}))).await;
    let sent = (w.sent_to("bob@example.com"), w.sent_to("+15550100"));
    id(&w.ask(&bank, &[("login_hint", "bob")]).await);
    assert_eq!((w.sent_to("bob@example.com"), w.sent_to("+15550100")), sent);
    let data: Value = sqlx::query_scalar(
        "SELECT data FROM audit_events WHERE event_type = 'user.backchannel_authentication_requested' AND resource_id = $1 ORDER BY seq DESC LIMIT 1",
    )
    .bind(&bob)
    .fetch_one(&w.state.db)
    .await
    .unwrap();
    assert_eq!(data["channel"], "actions");
    assert!(data["approval_url"].as_str().unwrap().starts_with("https://auth.example.com/ui/ciba?request="), "{data}");
    assert!(data.get("auth_req_id").is_none());

    // A mail provider that fails: the request is refused, and not kept.
    w.api(Method::PATCH, &format!("/api/v1/apps/{}", bank.id), Some(json!({"backchannel_user_notification": "email"}))).await;
    w.api(Method::PUT, "/api/v1/tenant/providers/email", Some(json!({"provider": "http", "endpoint": "http://127.0.0.1:1/x", "signing_key": "k".repeat(32)})))
        .await;
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM backchannel_requests").fetch_one(&w.state.db).await.unwrap();
    let r = w.ask(&bank, &[("login_hint", "alice")]).await;
    assert_eq!((r.0, err(&r)), (StatusCode::INTERNAL_SERVER_ERROR, "server_error".into()), "{}", r.1);
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM backchannel_requests").fetch_one(&w.state.db).await.unwrap(), rows);
    w.api(Method::DELETE, "/api/v1/tenant/providers/email", None).await;

    // A request whose app no longer reads back is unknown; a decision a
    // concurrent request already made.
    let alice3 = browser_sign_in(&app, BASE, "alice", PASSWORD).await;
    w.ask(&bank, &[("login_hint", "alice")]).await;
    let gone = w.link_to("alice@example.com");
    w.sql("ALTER TABLE backchannel_requests DROP CONSTRAINT backchannel_requests_app_id_fkey").await;
    w.sql(&format!("UPDATE backchannel_requests SET app_id = 'not-an-app' WHERE id = '{gone}'")).await;
    assert_eq!(w.lookup(&alice3, &gone).await.status, StatusCode::NOT_FOUND);
    // A well-formed id of an app that does not exist.
    let missing = oauthz_zid::AppId::generate();
    w.sql(&format!("UPDATE backchannel_requests SET app_id = '{missing}' WHERE id = '{gone}'")).await;
    assert_eq!(w.lookup(&alice3, &gone).await.status, StatusCode::NOT_FOUND);
    w.sql("CREATE FUNCTION skip_row() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$").await;
    w.sql("CREATE TRIGGER skip_row BEFORE UPDATE ON backchannel_requests FOR EACH ROW EXECUTE FUNCTION skip_row()").await;
    w.ask(&bank, &[("login_hint", "alice")]).await;
    assert_eq!(w.decide(&alice3, &w.link_to("alice@example.com"), false).await.status, StatusCode::NOT_FOUND);
    w.sql("DROP TRIGGER skip_row ON backchannel_requests").await;

    // Storage failures.
    w.sql("ALTER TABLE backchannel_requests ADD CONSTRAINT no_rows CHECK (false) NOT VALID").await;
    let r = w.ask(&bank, &[("login_hint", "alice")]).await;
    assert_eq!((r.0, r.1["error_description"].as_str()), (StatusCode::INTERNAL_SERVER_ERROR, Some("internal error")), "{}", r.1);
    w.sql("ALTER TABLE backchannel_requests DROP CONSTRAINT no_rows").await;
    w.sql("ALTER TABLE backchannel_requests RENAME TO backchannel_requests_gone").await;
    let r = w.post(BASE, "/oauth/token", &bank, &[("grant_type", CIBA), ("auth_req_id", &req_id)]).await;
    assert_eq!(r.0, StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn ciba_organizations() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World { app: app.clone(), state, su: super_token };
    w.user("alice", true).await;
    let bob = w.user("bob", true).await;
    let (_, org) = w.api(Method::POST, "/api/v1/orgs", Some(json!({"slug": "alpha", "name": "Alpha"}))).await;
    let alpha = org["id"].as_str().unwrap().to_owned();
    let (s, _) = w.api(Method::POST, &format!("/api/v1/orgs/{alpha}/members"), Some(json!({"principal_id": bob, "role": "member"}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let bank = w.client(json!({"name": "Bank", "allowed_orgs": [alpha]})).await;

    // Restricted to alpha: the request needs its context.
    assert_eq!(err(&w.ask(&bank, &[("login_hint", "bob")]).await), "invalid_request");
    let (_, ctx) = get(&app, BASE, "/api/v1/context").await;
    let org_host = format!("alpha.{}.auth.example.com", ctx["tenant_slug"].as_str().unwrap());
    let r = w.post(&org_host, "/oauth/bc-authorize", &bank, &[("login_hint", "bob"), ("scope", "openid")]).await;
    let on_host = id(&r);
    let bob_ui = browser_sign_in(&app, BASE, "bob", PASSWORD).await;
    let link = w.link_to("bob@example.com");
    assert_eq!(w.lookup(&bob_ui, &link).await.json()["org_id"], alpha.as_str());

    // A non-member cannot approve; a member under the org's policy.
    id(&w.ask(&bank, &[("login_hint", "alice"), ("org_id", &alpha)]).await);
    let alice_ui = browser_sign_in(&app, BASE, "alice", PASSWORD).await;
    let r = w.decide(&alice_ui, &w.link_to("alice@example.com"), true).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.json()["detail"].as_str().unwrap().contains("not a member of the organization this request is for"), "{}", r.json());
    w.api(Method::PATCH, &format!("/api/v1/orgs/{alpha}"), Some(json!({"policy": {"mfa_required": true}}))).await;
    let r = w.decide(&bob_ui, &link, true).await;
    assert!(r.json()["type"].as_str().unwrap().ends_with("/policy_not_satisfied"), "{}", r.json());
    w.api(Method::PATCH, &format!("/api/v1/orgs/{alpha}"), Some(json!({"policy": {}}))).await;
    assert_eq!(w.decide(&bob_ui, &link, true).await.status, StatusCode::NO_CONTENT);
    let (s, tokens) = w.poll(&bank, &on_host).await;
    assert_eq!(s, StatusCode::OK, "{tokens}");
    assert_eq!(jwt_claims(tokens["access_token"].as_str().unwrap())["org_id"], alpha.as_str());
    // The decision is audited for the org.
    let orgs: Vec<Option<String>> = sqlx::query_scalar("SELECT org_id FROM audit_events WHERE event_type = 'user.backchannel_authentication_decided'")
        .fetch_all(&w.state.db)
        .await
        .unwrap();
    assert_eq!(orgs, [Some(alpha.clone())]);

    // Approved, then removed from the org: no org-bound tokens (as for
    // authorization codes, REQ-CMB-09-1).
    let left = id(&w.post(&org_host, "/oauth/bc-authorize", &bank, &[("login_hint", "bob"), ("scope", "openid")]).await);
    assert_eq!(w.decide(&bob_ui, &w.link_to("bob@example.com"), true).await.status, StatusCode::NO_CONTENT);
    let (s, _) = w.api(Method::DELETE, &format!("/api/v1/orgs/{alpha}/members/{bob}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let r = w.poll(&bank, &left).await;
    assert_eq!(err(&r), "invalid_grant");
    assert!(r.1["error_description"].as_str().unwrap().contains("no longer a member"), "{}", r.1);

    let rejoin = || async {
        let (s, _) = w.api(Method::POST, &format!("/api/v1/orgs/{alpha}/members"), Some(json!({"principal_id": bob, "role": "member"}))).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
    };
    rejoin().await;

    // Removed while the tokens are minted: none are issued.
    let removals = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    acting_hook(&app, &w.su, {
        let (app, tok, path, left) = (app.clone(), w.su.clone(), format!("/api/v1/orgs/{alpha}/members/{bob}"), removals.clone());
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
    let minting = id(&w.post(&org_host, "/oauth/bc-authorize", &bank, &[("login_hint", "bob"), ("scope", "openid")]).await);
    assert_eq!(w.decide(&bob_ui, &w.link_to("bob@example.com"), true).await.status, StatusCode::NO_CONTENT);
    removals.store(1, std::sync::atomic::Ordering::SeqCst);
    let r = w.poll(&bank, &minting).await;
    assert!(r.1["error_description"].as_str().unwrap().contains("no longer a member"), "{}", r.1);
    rejoin().await;

    // Expired while waiting for the lock: nothing is issued or consumed.
    let slow = id(&w.post(&org_host, "/oauth/bc-authorize", &bank, &[("login_hint", "bob"), ("scope", "openid")]).await);
    assert_eq!(w.decide(&bob_ui, &w.link_to("bob@example.com"), true).await.status, StatusCode::NO_CONTENT);
    let r = expiring_while_locked(&w.state.db, "backchannel_requests", {
        let (app, cid, secret) = (app.clone(), bank.id.clone(), bank.secret.clone());
        async move {
            let pairs = [("client_id", cid.as_str()), ("client_secret", secret.as_str()), ("grant_type", CIBA), ("auth_req_id", slow.as_str())];
            raw(&app, Method::POST, "/oauth/token", &[("content-type", FORM.into())], Some(enc(&pairs))).await
        }
    })
    .await;
    assert_eq!(r.json()["error"], "expired_token", "{}", r.json());
    let consumed: i64 = sqlx::query_scalar("SELECT count(*) FROM backchannel_requests WHERE status = 'consumed'").fetch_one(&w.state.db).await.unwrap();
    assert_eq!(consumed, 1, "only the first approval");
}

/// A request that changes while its tokens are minted is read again
/// (REQ-OAUTH-CODE-001); one that keeps changing yields nothing and stays
/// redeemable.
#[tokio::test]
async fn ciba_redemption_starts_over_when_the_request_changes() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World { app: app.clone(), state, su: super_token };
    w.user("alice", true).await;
    let bank = w.client(json!({"name": "Bank"})).await;
    let changes = Arc::new(AtomicUsize::new(usize::MAX));
    let bump = "UPDATE backchannel_requests SET expires_at = expires_at + interval '1 second'";
    changing_hook(&app, &w.su, w.state.db.clone(), bump, changes.clone()).await;
    let req = id(&w.ask(&bank, &[("login_hint", "alice")]).await);
    let alice_ui = browser_sign_in(&app, BASE, "alice", PASSWORD).await;
    assert_eq!(w.decide(&alice_ui, &w.link_to("alice@example.com"), true).await.status, StatusCode::NO_CONTENT);
    let r = w.poll(&bank, &req).await;
    assert!(r.1["error_description"].as_str().unwrap().contains("changed while it was being redeemed"), "{}", r.1);
    changes.store(1, Ordering::SeqCst);
    let (s, tokens) = w.poll(&bank, &req).await;
    assert_eq!(s, StatusCode::OK, "{tokens}");
    assert_eq!(changes.load(Ordering::SeqCst), 0, "read again once");
}

#[tokio::test]
async fn ciba_ping_mode() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World { app: app.clone(), state, su: super_token };
    w.user("alice", true).await;
    let (hook, seen) = receiver(json!({})).await;
    let bank = w
        .client(json!({"name": "Bank", "backchannel_token_delivery_mode": "ping", "backchannel_client_notification_endpoint": "https://rp.example/ping"}))
        .await;
    // The receiver is plain http on loopback, which only dev mode accepts.
    sqlx::query("UPDATE apps SET backchannel_client_notification_endpoint = $1").bind(&hook).execute(&w.state.db).await.unwrap();
    assert_eq!(err(&w.ask(&bank, &[("login_hint", "alice")]).await), "invalid_request", "no notification token");
    // A bearer token (RFC 6750 b64token) of at most 1024 characters.
    let long = "t".repeat(1025);
    for t in ["", long.as_str(), "has space", "has:colon", "pad=ding", "==", "line\nbreak"] {
        assert_eq!(err(&w.ask(&bank, &[("login_hint", "alice"), ("client_notification_token", t)]).await), "invalid_request", "{t:?}");
    }
    let alice_ui = browser_sign_in(&app, BASE, "alice", PASSWORD).await;
    let wait = |n: usize| {
        let seen = seen.clone();
        async move {
            for _ in 0..200 {
                if seen.lock().unwrap().len() >= n {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
            panic!("no ping");
        }
    };

    // Approved: the client is told, with its token, and collects the tokens.
    let approved = id(&w.ask(&bank, &[("login_hint", "alice"), ("client_notification_token", "Tok-1.2_3~4+5/6==")]).await);
    assert_eq!(w.decide(&alice_ui, &w.link_to("alice@example.com"), true).await.status, StatusCode::NO_CONTENT);
    wait(1).await;
    {
        let s = seen.lock().unwrap();
        assert_eq!(s[0].0.get("authorization").unwrap(), "Bearer Tok-1.2_3~4+5/6==");
        assert_eq!(s[0].1, json!({"auth_req_id": approved}));
    }
    assert_eq!(w.poll(&bank, &approved).await.0, StatusCode::OK);
    // Denied: told as well.
    let denied = id(&w.ask(&bank, &[("login_hint", "alice"), ("client_notification_token", "tok-2")]).await);
    assert_eq!(w.decide(&alice_ui, &w.link_to("alice@example.com"), false).await.status, StatusCode::NO_CONTENT);
    wait(2).await;
    assert_eq!(seen.lock().unwrap()[1].1, json!({"auth_req_id": denied}));
    assert_eq!(err(&w.poll(&bank, &denied).await), "access_denied");

    // The token was given for the endpoint registered then: once the client
    // registers another, it is not sent there.
    let (moved, moved_seen) = receiver(json!({})).await;
    id(&w.ask(&bank, &[("login_hint", "alice"), ("client_notification_token", "tok-moved")]).await);
    sqlx::query("UPDATE apps SET backchannel_client_notification_endpoint = $1").bind(&moved).execute(&w.state.db).await.unwrap();
    assert_eq!(w.decide(&alice_ui, &w.link_to("alice@example.com"), true).await.status, StatusCode::NO_CONTENT);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!((seen.lock().unwrap().len(), moved_seen.lock().unwrap().len()), (2, 0));
    // A request stored before the endpoint was kept names no endpoint, so
    // its token goes nowhere, not even to the current one.
    id(&w.ask(&bank, &[("login_hint", "alice"), ("client_notification_token", "tok-new")]).await);
    let link = w.link_to("alice@example.com");
    let legacy = serde_json::to_vec(&json!({"auth_req_id": "legacy", "client_notification_token": "tok-legacy"})).unwrap();
    sqlx::query("UPDATE backchannel_requests SET ping_sealed = $2 WHERE id = $1")
        .bind(&link)
        .bind(w.state.sealer.seal(&oauthz_store::ciba::seal_context(&link), &legacy))
        .execute(&w.state.db)
        .await
        .unwrap();
    assert_eq!(w.decide(&alice_ui, &link, true).await.status, StatusCode::NO_CONTENT);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(moved_seen.lock().unwrap().is_empty());
    // An endpoint that redirects has not been told (redirects are not
    // followed): logged, and the decision stands.
    let redirecting = {
        let app = axum::Router::new().fallback(|| async { axum::response::Redirect::temporary("https://elsewhere.example/") });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{addr}/ping")
    };
    sqlx::query("UPDATE apps SET backchannel_client_notification_endpoint = $1").bind(&redirecting).execute(&w.state.db).await.unwrap();
    id(&w.ask(&bank, &[("login_hint", "alice"), ("client_notification_token", "tok-redirected")]).await);
    assert_eq!(w.decide(&alice_ui, &w.link_to("alice@example.com"), true).await.status, StatusCode::NO_CONTENT);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    // An endpoint that does not answer: the decision stands.
    w.sql("UPDATE apps SET backchannel_client_notification_endpoint = 'http://127.0.0.1:1/x'").await;
    id(&w.ask(&bank, &[("login_hint", "alice"), ("client_notification_token", "tok-3")]).await);
    assert_eq!(w.decide(&alice_ui, &w.link_to("alice@example.com"), true).await.status, StatusCode::NO_CONTENT);
    // Callback details that do not open are a server error after the
    // decision is stored.
    id(&w.ask(&bank, &[("login_hint", "alice"), ("client_notification_token", "tok-4")]).await);
    let link = w.link_to("alice@example.com");
    sqlx::query("UPDATE backchannel_requests SET ping_sealed = $2 WHERE id = $1")
        .bind(&link)
        .bind(w.state.sealer.seal(&oauthz_store::ciba::seal_context(&link), b"not json"))
        .execute(&w.state.db)
        .await
        .unwrap();
    assert_eq!(w.decide(&alice_ui, &link, true).await.status, StatusCode::INTERNAL_SERVER_ERROR);
    // Poll-mode requests keep no callback details.
    w.api(
        Method::PATCH,
        &format!("/api/v1/apps/{}", bank.id),
        Some(json!({"backchannel_token_delivery_mode": "poll", "backchannel_client_notification_endpoint": null})),
    )
    .await;
    id(&w.ask(&bank, &[("login_hint", "alice"), ("client_notification_token", "ignored")]).await);
    let kept: Option<Vec<u8>> = sqlx::query_scalar("SELECT ping_sealed FROM backchannel_requests WHERE id = $1")
        .bind(w.link_to("alice@example.com"))
        .fetch_one(&w.state.db)
        .await
        .unwrap();
    assert!(kept.is_none());
}

#[tokio::test]
async fn ciba_ping_respects_the_outbound_policy() {
    let Some(Ctx { app, state, super_token, _guard: _g, .. }) = setup_with(|c| c.allow_private_outbound = false).await else { return };
    let w = World { app: app.clone(), state, su: super_token };
    w.user("alice", true).await;
    let bank =
        w.client(json!({"name": "Bank", "backchannel_token_delivery_mode": "ping", "backchannel_client_notification_endpoint": "https://127.0.0.1/cb"})).await;
    id(&w.ask(&bank, &[("login_hint", "alice"), ("client_notification_token", "tok")]).await);
    let alice_ui = browser_sign_in(&app, BASE, "alice", PASSWORD).await;
    assert_eq!(w.decide(&alice_ui, &w.link_to("alice@example.com"), true).await.status, StatusCode::NO_CONTENT);
    // The refusal is logged by the background task; give it time to run.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
}

#[tokio::test]
async fn ciba_app_settings() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World { app: app.clone(), state, su: super_token };
    let mk = |body: Value| {
        let w = &w;
        async move { w.api(Method::POST, "/api/v1/apps", Some(body)).await }
    };
    let refused = |r: (StatusCode, Value), needle: &str| {
        assert_eq!(r.0, StatusCode::BAD_REQUEST, "{}", r.1);
        assert!(r.1["detail"].as_str().unwrap().contains(needle), "{needle}: {}", r.1);
    };
    refused(mk(json!({"name": "S", "app_type": "spa", "grant_types": [CIBA]})).await, "requires a confidential client");
    refused(mk(json!({"name": "W", "app_type": "web", "grant_types": [CIBA], "backchannel_token_delivery_mode": "push"})).await, "poll or ping");
    refused(mk(json!({"name": "W", "app_type": "web", "grant_types": [CIBA], "backchannel_user_notification": "pigeon"})).await, "email, sms or actions");
    refused(
        mk(json!({"name": "W", "app_type": "web", "grant_types": [CIBA], "backchannel_token_delivery_mode": "ping"})).await,
        "requires backchannel_client_notification_endpoint",
    );
    refused(
        mk(json!({"name": "W", "app_type": "web", "grant_types": [CIBA], "backchannel_client_notification_endpoint": "https://cb.example/n"})).await,
        "only for ping mode",
    );
    refused(
        mk(json!({"name": "W", "app_type": "web", "grant_types": [CIBA], "backchannel_token_delivery_mode": "ping", "backchannel_client_notification_endpoint": "ftp://x"})).await,
        "must be an https URL",
    );
    let (s, a) = mk(json!({"name": "W", "app_type": "web", "grant_types": [CIBA], "backchannel_token_delivery_mode": "poll"})).await;
    assert_eq!(s, StatusCode::CREATED, "{a}");
    assert_eq!((a["backchannel_token_delivery_mode"].as_str(), a["backchannel_user_notification"].as_str()), (Some("poll"), Some("email")));
    let path = format!("/api/v1/apps/{}", a["client_id"].as_str().unwrap());
    let (s, b) = w.api(Method::PATCH, &path, Some(json!({"backchannel_client_notification_endpoint": "nope"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    let (s, b) = w
        .api(Method::PATCH, &path, Some(json!({"backchannel_token_delivery_mode": "ping", "backchannel_client_notification_endpoint": "https://cb.example/n"})))
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["backchannel_client_notification_endpoint"], "https://cb.example/n");

    // Dynamic client registration (CIBA §4).
    let (_, org) = w.api(Method::POST, "/api/v1/orgs", Some(json!({"slug": "corp", "name": "Corp"}))).await;
    let (_, p) = w.api(Method::POST, "/api/v1/projects", Some(json!({"org_id": org["id"], "slug": "p", "name": "P"}))).await;
    let (s, iat) =
        w.api(Method::POST, &format!("/api/v1/projects/{}/registration-tokens", p["id"].as_str().unwrap()), Some(json!({"name": "dcr", "max_uses": 5}))).await;
    assert_eq!(s, StatusCode::CREATED, "{iat}");
    let iat = iat["token"].as_str().unwrap().to_owned();
    let register = |body: Value| {
        let (app, iat) = (app.clone(), iat.clone());
        async move {
            let r = raw(
                &app,
                Method::POST,
                "/oauth/register",
                &[("content-type", "application/json".into()), ("authorization", format!("Bearer {iat}"))],
                Some(body.to_string()),
            )
            .await;
            (r.status, r.json())
        }
    };
    let (s, b) = register(json!({"grant_types": [CIBA], "backchannel_user_code_parameter": true})).await;
    assert_eq!((s, b["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_client_metadata")), "{b}");
    let (s, b) = register(json!({"grant_types": [CIBA], "backchannel_token_delivery_mode": "ping", "backchannel_client_notification_endpoint": "nope"})).await;
    assert_eq!((s, b["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_client_metadata")), "{b}");
    let (s, b) = register(
        json!({"grant_types": [CIBA], "backchannel_token_delivery_mode": "ping", "backchannel_client_notification_endpoint": "https://rp.example/ciba"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    assert_eq!(
        (b["backchannel_token_delivery_mode"].as_str(), b["backchannel_client_notification_endpoint"].as_str()),
        (Some("ping"), Some("https://rp.example/ciba"))
    );
}
