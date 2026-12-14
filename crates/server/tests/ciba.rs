//! Client-initiated backchannel authentication (`oauth/ciba.rs`): the poll
//! flow end to end with email, SMS and Actions notifications; what is
//! refused at each step; ping mode with its client notifications; the
//! app settings and dynamic client registration metadata.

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

fn pw(name: &str) -> String {
    format!("{name}'s long password")
}

fn err(r: &(StatusCode, Value)) -> String {
    r.1["error"].as_str().unwrap_or_default().to_owned()
}

/// A test tenant: the superuser's token and helpers for the flow.
struct W {
    app: axum::Router,
    state: oauthz_server::AppState,
    su: String,
    pid: String,
    org: String,
    users: std::collections::HashMap<String, String>,
}

impl W {
    async fn new(ctx: &Ctx) -> W {
        let su = ctx.super_token.clone();
        let (_, o) = call(&ctx.app, Method::POST, BASE, "/api/v1/orgs", Some(&su), Some(json!({"slug": "alpha", "name": "Alpha"}))).await;
        let org = o["id"].as_str().unwrap().to_owned();
        let (_, p) = call(&ctx.app, Method::POST, BASE, "/api/v1/projects", Some(&su), Some(json!({"org_id": org, "slug": "p", "name": "P"}))).await;
        W { app: ctx.app.clone(), state: ctx.state.clone(), su, pid: p["id"].as_str().unwrap().to_owned(), org, users: Default::default() }
    }

    async fn api(&self, m: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        call(&self.app, m, BASE, path, Some(&self.su), body).await
    }

    /// A user with a password and, unless `verified` is false, a verified email.
    async fn user(&mut self, name: &str, verified: bool) -> String {
        let (s, u) = self
            .api(
                Method::POST,
                "/api/v1/users",
                Some(json!({"username": name, "email": format!("{name}@example.com"), "email_verified": verified, "password": pw(name)})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{u}");
        let id = u["id"].as_str().unwrap().to_owned();
        self.users.insert(name.into(), id.clone());
        id
    }

    /// A CIBA client: its id and secret.
    async fn client(&self, extra: Value) -> (String, String) {
        let mut body =
            json!({"name": "Kiosk", "app_type": "web", "grant_types": [CIBA, "refresh_token"], "allowed_scopes": ["openid", "profile", "offline_access"]});
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        let (s, a) = self.api(Method::POST, &format!("/api/v1/projects/{}/apps", self.pid), Some(body)).await;
        assert_eq!(s, StatusCode::CREATED, "{a}");
        (a["client_id"].as_str().unwrap().to_owned(), a["client_secret"].as_str().unwrap_or_default().to_owned())
    }

    async fn form_at(&self, host: &str, path: &str, pairs: &[(&str, &str)]) -> (StatusCode, Value) {
        let req = Request::builder().method(Method::POST).uri(path).header("host", host).header("content-type", FORM).body(Body::from(enc(pairs))).unwrap();
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    /// `/oauth/bc-authorize` for a client, with `scope=openid` unless given.
    async fn start(&self, c: &(String, String), extra: &[(&str, &str)]) -> (StatusCode, Value) {
        self.start_at(BASE, c, extra).await
    }

    async fn start_at(&self, host: &str, c: &(String, String), extra: &[(&str, &str)]) -> (StatusCode, Value) {
        let mut pairs: Vec<(&str, &str)> = vec![("client_id", &c.0), ("client_secret", &c.1)];
        if !extra.iter().any(|(k, _)| *k == "scope") {
            pairs.push(("scope", "openid"));
        }
        pairs.extend_from_slice(extra);
        self.form_at(host, "/oauth/bc-authorize", &pairs).await
    }

    async fn poll(&self, c: &(String, String), auth_req_id: &str) -> (StatusCode, Value) {
        self.form_at(BASE, "/oauth/token", &[("grant_type", CIBA), ("auth_req_id", auth_req_id), ("client_id", &c.0), ("client_secret", &c.1)]).await
    }

    /// The approval handle in the last message sent to `to`.
    fn request_id(&self, to: &str) -> String {
        let outbox = self.state.outbox.lock().unwrap();
        let m = outbox.iter().rev().find(|m| m.to == to).unwrap_or_else(|| panic!("no message to {to}"));
        m.text.split("request=").nth(1).unwrap().split_whitespace().next().unwrap().to_owned()
    }

    fn sent_to(&self, to: &str) -> usize {
        self.state.outbox.lock().unwrap().iter().filter(|m| m.to == to).count()
    }

    /// The handle of the newest request for a user (Actions mode sends nothing).
    async fn newest_request(&self, user: &str) -> String {
        let (id,): (String,) = sqlx::query_as("SELECT id FROM ciba_requests WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1")
            .bind(&self.users[user])
            .fetch_one(&self.state.db)
            .await
            .unwrap();
        id
    }

    async fn lookup(&self, cookie: &str, request: &str) -> Raw {
        ui_call(&self.app, BASE, Method::POST, "/oauth/ciba/lookup", cookie, Some(json!({"request": request}))).await
    }

    async fn decide(&self, cookie: &str, request: &str, approve: bool) -> Raw {
        ui_call(&self.app, BASE, Method::POST, "/oauth/ciba/decide", cookie, Some(json!({"request": request, "approve": approve}))).await
    }

    /// A fixture statement: fixed SQL, values bound.
    async fn sql(&self, q: &'static str, binds: &[&str]) {
        let mut query = sqlx::query(q);
        for b in binds {
            query = query.bind(*b);
        }
        query.execute(&self.state.db).await.unwrap();
    }

    async fn set_notify(&self, notify: &str) {
        let (_, mut settings) = self.api(Method::GET, "/api/v1/tenant/settings", None).await;
        settings["ciba"] = json!({"notify": notify});
        let (s, v) = self.api(Method::PUT, "/api/v1/tenant/settings", Some(settings)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
}

async fn audit(state: &oauthz_server::AppState, like: &str) -> Vec<(String, String, Value)> {
    sqlx::query_as("SELECT event_type, actor_type, data FROM audit_events WHERE event_type LIKE $1 ORDER BY seq").bind(like).fetch_all(&state.db).await.unwrap()
}

#[tokio::test]
async fn poll_mode_end_to_end() {
    let ctx = skip_without_db!();
    let mut w = W::new(&ctx).await;
    let alice = w.user("alice", true).await;
    w.user("bob", false).await;
    w.user("carol", false).await;
    let kiosk = w.client(json!({})).await;

    // Discovery advertises the endpoint and the delivery modes.
    let (_, d) = get(&w.app, BASE, "/.well-known/openid-configuration").await;
    assert_eq!(d["backchannel_authentication_endpoint"], format!("https://{BASE}/oauth/bc-authorize"));
    assert_eq!(d["backchannel_token_delivery_modes_supported"], json!(["poll", "ping"]));
    assert_eq!(d["backchannel_user_code_parameter_supported"], false);
    assert!(d["grant_types_supported"].as_array().unwrap().iter().any(|g| g == CIBA), "{d}");

    // The client names the user; the user is emailed a link.
    let (s, r) = w.start(&kiosk, &[("scope", "openid offline_access"), ("login_hint", "alice"), ("binding_message", " Order 42 ")]).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    // The time left when the reply is built: the full five minutes, less any
    // second spent getting here (exact values: the unit test of `expiry`).
    assert!(matches!(r["expires_in"].as_i64(), Some(298..=300)), "{r}");
    assert_eq!(r["interval"].as_i64(), Some(5));
    let auth_req_id = r["auth_req_id"].as_str().unwrap().to_owned();
    {
        let outbox = w.state.outbox.lock().unwrap();
        let m = outbox.iter().rev().find(|m| m.to == "alice@example.com").unwrap();
        assert_eq!(m.subject.as_deref(), Some("Kiosk asks to sign you in to oauthz"));
        assert!(m.text.contains("Check that it shows: Order 42") && m.text.contains(&format!("https://{BASE}/ui/ciba?request=")), "{}", m.text);
    }
    let request = w.request_id("alice@example.com");

    // Until the user answers, the client is told to wait, and not to poll too fast.
    assert_eq!(err(&w.poll(&kiosk, &auth_req_id).await), "authorization_pending");
    assert_eq!(err(&w.poll(&kiosk, &auth_req_id).await), "slow_down");

    // The user sees what is asked, signed in as the named account only.
    let a = browser_sign_in(&w.app, BASE, "alice", &pw("alice")).await;
    let l = w.lookup(&a, &request).await;
    assert_eq!(l.status, StatusCode::OK, "{}", String::from_utf8_lossy(&l.body));
    let l = l.json();
    assert_eq!((l["client_name"].as_str(), l["binding_message"].as_str()), (Some("Kiosk"), Some("Order 42")));
    assert_eq!(l["scopes"], json!(["openid", "offline_access"]));
    let b = browser_sign_in(&w.app, BASE, "bob", &pw("bob")).await;
    let r = w.lookup(&b, &request).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.json()["detail"].as_str().unwrap().contains("another account"), "{}", r.json());
    assert_eq!(w.decide(&a, &request, true).await.status, StatusCode::NO_CONTENT);

    // The client collects the tokens once.
    let (s, t) = w.poll(&kiosk, &auth_req_id).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    assert!(t["access_token"].is_string() && t["refresh_token"].is_string(), "{t}");
    let id_token = t["id_token"].as_str().unwrap().to_owned();
    assert_eq!(jwt_claims(&id_token)["sub"], alice.as_str());
    assert_eq!(err(&w.poll(&kiosk, &auth_req_id).await), "invalid_grant");
    assert_eq!(w.lookup(&a, &request).await.status, StatusCode::NOT_FOUND, "answered requests are gone");

    // An ID token the client holds names the user too; a denial is final.
    let (s, r) = w.start(&kiosk, &[("id_token_hint", &id_token)]).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let denied = r["auth_req_id"].as_str().unwrap().to_owned();
    assert_eq!(w.decide(&a, &w.request_id("alice@example.com"), false).await.status, StatusCode::NO_CONTENT);
    assert_eq!(err(&w.poll(&kiosk, &denied).await), "access_denied");

    // Requests and answers are audited: by the app, then by the user.
    let events = audit(&w.state, "user.ciba_%").await;
    let kinds: Vec<(&str, &str)> = events.iter().map(|(e, a, _)| (e.as_str(), a.as_str())).collect();
    assert_eq!(kinds, [("user.ciba_requested", "app"), ("user.ciba_decided", "user"), ("user.ciba_requested", "app"), ("user.ciba_decided", "user")]);
    assert_eq!(events[0].2["binding_message"], "Order 42");
    assert_eq!(events[0].2["request_id"], request.as_str());
    assert!(events[0].2.get("approval_url").is_none(), "the link goes only to webhooks that ask the user: {}", events[0].2);
    assert_eq!((events[1].2["approved"].as_bool(), events[3].2["approved"].as_bool()), (Some(true), Some(false)));
    // A request for an org is filed under it, so the org's audit log shows
    // it; tenant-level ones under none.
    let (s, _) = w.api(Method::POST, &format!("/api/v1/orgs/{}/members", w.org), Some(json!({"principal_id": alice, "role": "member"}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(w.start(&kiosk, &[("login_hint", "alice@example.com"), ("org_id", &w.org)]).await.0, StatusCode::OK);
    assert_eq!(w.decide(&a, &w.request_id("alice@example.com"), false).await.status, StatusCode::NO_CONTENT);
    let orgs: Vec<(Option<String>,)> =
        sqlx::query_as("SELECT org_id FROM audit_events WHERE event_type LIKE 'user.ciba_%' ORDER BY seq").fetch_all(&w.state.db).await.unwrap();
    assert_eq!(orgs, [vec![(None,); 4], vec![(Some(w.org.clone()),); 2]].concat());

    assert_eq!(w.start(&kiosk, &[("login_hint", "alice@example.com"), ("requested_expiry", "60")]).await.0, StatusCode::OK, "a verified email");

    // By SMS: only to a verified phone.
    w.set_notify("sms").await;
    w.sql("UPDATE users SET phone = '+15550100' WHERE id = $1", &[&w.users["bob"]]).await;
    let r = w.start(&kiosk, &[("login_hint", "bob")]).await;
    assert_eq!((err(&r), r.1["error_description"].as_str()), ("invalid_request".into(), Some("the user has no verified address to be asked at")));
    w.sql("UPDATE users SET phone_verified = true WHERE id = $1", &[&w.users["bob"]]).await;
    // An unverified email address does not name anyone.
    assert_eq!(err(&w.start(&kiosk, &[("login_hint", "bob@example.com")]).await), "unknown_user_id");
    assert_eq!(w.start(&kiosk, &[("login_hint", "bob"), ("binding_message", "Till 3")]).await.0, StatusCode::OK);
    {
        let outbox = w.state.outbox.lock().unwrap();
        let m = outbox.iter().rev().find(|m| m.to == "+15550100").unwrap();
        assert!(m.text.starts_with("Kiosk asks to sign you in to oauthz. Check that it shows: Till 3 Approve or deny: https://"), "{}", m.text);
    }
    // By email, an unverified address is not used either.
    w.set_notify("email").await;
    assert_eq!(err(&w.start(&kiosk, &[("login_hint", "carol")]).await), "invalid_request");

    // With Actions, nothing is sent: the event carries what a webhook needs.
    w.set_notify("actions").await;
    let before = w.sent_to("carol@example.com");
    let (s, r) = w.start(&kiosk, &[("login_hint", "carol")]).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(w.sent_to("carol@example.com"), before);
    let last = audit(&w.state, "user.ciba_requested").await.pop().unwrap().2;
    assert_eq!(last["approval_url"], format!("https://{BASE}/ui/ciba?request={}", w.newest_request("carol").await));
    assert_eq!(last["client_name"], "Kiosk");
    // A webhook's user may answer before the endpoint has replied (here, at
    // once): the answer stands, and the client still gets its auth_req_id.
    w.sql("CREATE FUNCTION answered_at_once() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.status := 'denied'; RETURN NEW; END $$", &[]).await;
    w.sql("CREATE TRIGGER answered_at_once BEFORE INSERT ON ciba_requests FOR EACH ROW EXECUTE FUNCTION answered_at_once()", &[]).await;
    let (s, r) = w.start(&kiosk, &[("login_hint", "carol")]).await;
    w.sql("DROP TRIGGER answered_at_once ON ciba_requests", &[]).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(err(&w.poll(&kiosk, r["auth_req_id"].as_str().unwrap()).await), "access_denied");

    // How long a request waits: as asked, up to ten minutes.
    let expires = |r: (StatusCode, Value)| r.1["expires_in"].as_i64().unwrap_or_default();
    assert!((28..=30).contains(&expires(w.start(&kiosk, &[("login_hint", "carol"), ("requested_expiry", "30")]).await)));
    assert!((598..=600).contains(&expires(w.start(&kiosk, &[("login_hint", "carol"), ("requested_expiry", "9999")]).await)));
    for bad in ["0", "soon"] {
        assert_eq!(err(&w.start(&kiosk, &[("login_hint", "carol"), ("requested_expiry", bad)]).await), "invalid_request", "{bad}");
    }
}

#[tokio::test]
async fn what_is_refused() {
    let ctx = skip_without_db!();
    let mut w = W::new(&ctx).await;
    let alice = w.user("alice", true).await;
    for name in ["dave", "erin", "frank", "gina", "hank", "zed", "support"] {
        w.user(name, true).await;
    }
    let (s, _) = w.api(Method::POST, &format!("/api/v1/orgs/{}/members", w.org), Some(json!({"principal_id": alice, "role": "member"}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let kiosk = w.client(json!({})).await;
    let other = w.client(json!({"name": "Other"})).await;
    let plain = w.client(json!({"name": "Plain", "grant_types": ["authorization_code"], "redirect_uris": ["https://rp.example/cb"]})).await;
    let admin = w.client(json!({"name": "Admin", "allowed_scopes": ["openid", "oauthz:api"]})).await;

    // Only confidential clients registered for the grant.
    assert_eq!(err(&w.start(&plain, &[("login_hint", "alice")]).await), "unauthorized_client");
    let (s, e) =
        w.api(Method::POST, &format!("/api/v1/projects/{}/apps", w.pid), Some(json!({"name": "Phone", "app_type": "native", "grant_types": [CIBA]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");

    // What the request may carry.
    let long = "x".repeat(101);
    for (extra, error) in [
        (vec![], "invalid_request"),
        (vec![("login_hint", "alice"), ("id_token_hint", "x")], "invalid_request"),
        (vec![("login_hint_token", "x")], "invalid_request"),
        (vec![("login_hint", "alice"), ("request", "eyJ")], "invalid_request"),
        (vec![("login_hint", "alice"), ("user_code", "1234")], "invalid_request"),
        (vec![("login_hint", "alice"), ("authorization_details", "[]")], "invalid_authorization_details"),
        (vec![("login_hint", "alice"), ("scope", "profile")], "invalid_scope"),
        (vec![("login_hint", "alice"), ("scope", "openid bad\u{1}scope")], "invalid_scope"),
        (vec![("login_hint", "alice"), ("binding_message", "  ")], "invalid_binding_message"),
        (vec![("login_hint", "alice"), ("binding_message", &long)], "invalid_binding_message"),
        (vec![("login_hint", "alice"), ("binding_message", "a\tb")], "invalid_binding_message"),
        (vec![("login_hint", "nobody")], "unknown_user_id"),
        (vec![("login_hint", "alice"), ("org_id", "nonsense")], "invalid_request"),
        (vec![("id_token_hint", "not.a.jwt")], "invalid_request"),
    ] {
        let r = w.start(&kiosk, &extra).await;
        assert_eq!(err(&r), error, "{extra:?}: {}", r.1);
    }
    assert_eq!(err(&w.start(&admin, &[("login_hint", "alice"), ("scope", "openid oauthz:api")]).await), "invalid_scope");
    let narrow = w.client(json!({"name": "Narrow", "allowed_scopes": ["profile"]})).await;
    let r = w.start(&narrow, &[("login_hint", "alice"), ("scope", "openid profile")]).await;
    assert_eq!(err(&r), "invalid_scope", "openid filtered out by the app's scopes: {}", r.1);
    // A user id works as a hint; a locked user is unknown.
    assert_eq!(w.start(&kiosk, &[("login_hint", &alice)]).await.0, StatusCode::OK);
    w.sql("UPDATE users SET state = 'locked' WHERE id = $1", &[&w.users["erin"]]).await;
    assert_eq!(err(&w.start(&kiosk, &[("login_hint", "erin")]).await), "unknown_user_id");

    // ID tokens: only this client's, and only of a user who still exists.
    let z = browser_sign_in(&w.app, BASE, "zed", &pw("zed")).await;
    let (_, r) = w.start(&kiosk, &[("login_hint", "zed")]).await;
    assert_eq!(w.decide(&z, &w.request_id("zed@example.com"), true).await.status, StatusCode::NO_CONTENT);
    let (_, t) = w.poll(&kiosk, r["auth_req_id"].as_str().unwrap()).await;
    let zed_token = t["id_token"].as_str().unwrap().to_owned();
    let r = w.start(&kiosk, &[("id_token_hint", t["access_token"].as_str().unwrap())]).await;
    assert_eq!((err(&r), r.1["error_description"].as_str()), ("invalid_request".into(), Some("invalid id_token_hint")), "an access token is no ID token");
    let r = w.start(&other, &[("id_token_hint", &zed_token)]).await;
    assert_eq!((err(&r), r.1["error_description"].as_str()), ("invalid_request".into(), Some("id_token_hint was not issued to this client")));
    let zed = w.users["zed"].clone();
    assert_eq!(w.api(Method::DELETE, &format!("/api/v1/users/{zed}"), None).await.0, StatusCode::NO_CONTENT);
    assert_eq!(err(&w.start(&kiosk, &[("id_token_hint", &zed_token)]).await), "unknown_user_id");
    assert_eq!(err(&w.start(&kiosk, &[("login_hint", &zed)]).await), "unknown_user_id");

    // A request on an org's host is for that org.
    let (_, c) = get(&w.app, BASE, "/api/v1/context").await;
    let org_host = format!("alpha.{}.auth.example.com", c["tenant_slug"].as_str().unwrap());
    assert_eq!(w.start_at(&org_host, &kiosk, &[("login_hint", "gina")]).await.0, StatusCode::OK);
    let g = browser_sign_in(&w.app, BASE, "gina", &pw("gina")).await;
    let gina_handle = w.request_id("gina@example.com");
    let r = w.decide(&g, &gina_handle, true).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.json()["detail"].as_str().unwrap().contains("not a member of the organization this app asks for"), "{}", r.json());
    // Neither seen nor denied from outside the org.
    assert_eq!(w.lookup(&g, &gina_handle).await.status, StatusCode::FORBIDDEN);
    assert_eq!(w.decide(&g, &gina_handle, false).await.status, StatusCode::FORBIDDEN);

    // A client cannot flood a user with requests.
    for _ in 0..4 {
        assert_eq!(w.start(&kiosk, &[("login_hint", "dave")]).await.0, StatusCode::OK);
    }
    // Two at once for the last place: one gets it.
    let (x, y) = tokio::join!(w.start(&kiosk, &[("login_hint", "dave")]), w.start(&kiosk, &[("login_hint", "dave")]));
    let mut got = [x.0, y.0];
    got.sort();
    assert_eq!(got, [StatusCode::OK, StatusCode::BAD_REQUEST], "{} {}", x.1, y.1);
    let r = w.start(&kiosk, &[("login_hint", "dave")]).await;
    assert!(r.1["error_description"].as_str().unwrap().contains("too many pending requests"), "{}", r.1);
    assert_eq!(w.start(&other, &[("login_hint", "dave")]).await.0, StatusCode::OK, "another client may still ask");

    // Redeeming: the client's own, live requests only.
    let (_, r) = w.start(&kiosk, &[("login_hint", "hank")]).await;
    let hank_req = r["auth_req_id"].as_str().unwrap().to_owned();
    // Two polls at once: the second is too soon, and widens the interval.
    let (x, y) = tokio::join!(w.poll(&kiosk, &hank_req), w.poll(&kiosk, &hank_req));
    let mut got = [err(&x), err(&y)];
    got.sort();
    assert_eq!(got, ["authorization_pending", "slow_down"]);
    let (interval,): (i32,) =
        sqlx::query_as("SELECT interval_secs FROM ciba_requests WHERE user_id = $1").bind(&w.users["hank"]).fetch_one(&w.state.db).await.unwrap();
    assert_eq!(interval, 10);
    let r = w.form_at(BASE, "/oauth/token", &[("grant_type", CIBA), ("client_id", &kiosk.0), ("client_secret", &kiosk.1)]).await;
    assert_eq!(err(&r), "invalid_request");
    assert_eq!(err(&w.poll(&kiosk, "nope").await), "invalid_grant");
    assert_eq!(err(&w.poll(&other, &hank_req).await), "invalid_grant");
    let r = w
        .form_at(
            BASE,
            "/oauth/token",
            &[("grant_type", CIBA), ("auth_req_id", &hank_req), ("client_id", &kiosk.0), ("client_secret", &kiosk.1), ("authorization_details", "[]")],
        )
        .await;
    assert_eq!(err(&r), "invalid_authorization_details");
    w.sql("UPDATE ciba_requests SET expires_at = now() - interval '1 second' WHERE user_id = $1", &[&w.users["hank"]]).await;
    assert_eq!(err(&w.poll(&kiosk, &hank_req).await), "expired_token");

    // Answering: a live request, a session, the user themself.
    let a = browser_sign_in(&w.app, BASE, "alice", &pw("alice")).await;
    assert_eq!(w.lookup(&a, "nope").await.status, StatusCode::NOT_FOUND);
    let no_session = raw(
        &w.app,
        Method::POST,
        "/oauth/ciba/lookup",
        &[("content-type", "application/json".into()), ("x-oauthz-csrf", "1".into())],
        Some(json!({"request": "x"}).to_string()),
    )
    .await;
    assert_eq!(no_session.status, StatusCode::UNAUTHORIZED);
    // Not while impersonating.
    let (_, role) = w.api(Method::POST, "/api/v1/roles", Some(json!({"key": "support", "name": "Support", "permissions": ["impersonator"]}))).await;
    w.api(Method::POST, &format!("/api/v1/roles/{}/assignees", role["id"].as_str().unwrap()), Some(json!({"assignee_id": w.users["support"]}))).await;
    let sup = browser_sign_in(&w.app, BASE, "support", &pw("support")).await;
    let r = ui_call(&w.app, BASE, Method::POST, &format!("/api/v1/users/{alice}/impersonate"), &sup, Some(json!({"reason": "ticket 1"}))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    let url = url::Url::parse(r.json()["url"].as_str().unwrap()).unwrap();
    let redeemed = hraw(&w.app, Method::GET, BASE, &format!("{}?{}", url.path(), url.query().unwrap()), &[], None).await;
    let imp = named_cookie(&redeemed, "__Host-oauthz_session").expect("impersonated session");
    let (_, r) = w.start(&kiosk, &[("login_hint", "alice")]).await;
    let alice_req = r["auth_req_id"].as_str().unwrap().to_owned();
    let alice_handle = w.request_id("alice@example.com");
    let r = w.decide(&imp, &alice_handle, true).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.json()["detail"].as_str().unwrap().contains("impersonating"), "{}", r.json());
    assert_eq!(w.lookup(&imp, &alice_handle).await.status, StatusCode::FORBIDDEN);
    // Not once the account is locked.
    let f = browser_sign_in(&w.app, BASE, "frank", &pw("frank")).await;
    w.start(&kiosk, &[("login_hint", "frank")]).await;
    w.sql("UPDATE users SET state = 'locked' WHERE id = $1", &[&w.users["frank"]]).await;
    assert_eq!(w.decide(&f, &w.request_id("frank@example.com"), true).await.status, StatusCode::FORBIDDEN);

    // An org-bound approval is not redeemed once the user left the org.
    let (_, r) = w.start_at(&org_host, &kiosk, &[("login_hint", "alice")]).await;
    let in_org = r["auth_req_id"].as_str().unwrap().to_owned();
    assert_eq!(w.decide(&a, &w.request_id("alice@example.com"), true).await.status, StatusCode::NO_CONTENT);
    assert_eq!(w.api(Method::DELETE, &format!("/api/v1/orgs/{}/members/{alice}", w.org), None).await.0, StatusCode::NO_CONTENT);
    let r = w.poll(&kiosk, &in_org).await;
    assert_eq!(r.1["error_description"].as_str(), Some("no longer a member of the organization"), "{}", r.1);

    // An approval outlived by its session, or by the account, is refused.
    let a2 = browser_sign_in(&w.app, BASE, "alice", &pw("alice")).await;
    assert_eq!(w.decide(&a2, &alice_handle, true).await.status, StatusCode::NO_CONTENT);
    w.sql("UPDATE sessions SET expires_at = now() - interval '1 second' WHERE user_id = $1", &[&alice]).await;
    let r = w.poll(&kiosk, &alice_req).await;
    assert!(r.1["error_description"].as_str().unwrap().contains("session has ended"), "{}", r.1);
    let a3 = browser_sign_in(&w.app, BASE, "alice", &pw("alice")).await;
    let (_, r) = w.start(&kiosk, &[("login_hint", "alice")]).await;
    let later = r["auth_req_id"].as_str().unwrap().to_owned();
    assert_eq!(w.decide(&a3, &w.request_id("alice@example.com"), true).await.status, StatusCode::NO_CONTENT);
    w.sql("UPDATE users SET state = 'disabled' WHERE id = $1", &[&alice]).await;
    let r = w.poll(&kiosk, &later).await;
    assert!(r.1["error_description"].as_str().unwrap().contains("no longer active"), "{}", r.1);
    w.sql("UPDATE users SET state = 'active' WHERE id = $1", &[&alice]).await;
    // An approval without a session (not written by oauthz).
    let (_, r) = w.start(&kiosk, &[("login_hint", "alice")]).await;
    let odd = r["auth_req_id"].as_str().unwrap().to_owned();
    w.sql("UPDATE ciba_requests SET status = 'approved' WHERE id = $1", &[&w.request_id("alice@example.com")]).await;
    assert_eq!(err(&w.poll(&kiosk, &odd).await), "invalid_grant");
    // ... or with a session id that does not parse.
    w.sql("ALTER TABLE ciba_requests DROP CONSTRAINT ciba_requests_session_id_fkey", &[]).await;
    w.sql("UPDATE ciba_requests SET session_id = 'not-a-session' WHERE id = $1", &[&w.request_id("alice@example.com")]).await;
    assert_eq!(err(&w.poll(&kiosk, &odd).await), "server_error");

    // A request whose app does not read back; an answer a concurrent
    // request already gave; a session without a sign-in event.
    let a4 = browser_sign_in(&w.app, BASE, "alice", &pw("alice")).await;
    w.start(&kiosk, &[("login_hint", "alice")]).await;
    let handle = w.request_id("alice@example.com");
    w.sql("ALTER TABLE ciba_requests DROP CONSTRAINT ciba_requests_app_id_fkey", &[]).await;
    w.sql("UPDATE ciba_requests SET app_id = 'not-an-app' WHERE id = $1", &[&handle]).await;
    assert_eq!(w.lookup(&a4, &handle).await.status, StatusCode::NOT_FOUND);
    w.sql("UPDATE ciba_requests SET app_id = $1 WHERE id = $2", &[&oauthz_zid::AppId::generate().to_string(), &handle]).await;
    assert_eq!(w.lookup(&a4, &handle).await.status, StatusCode::NOT_FOUND);
    w.sql("UPDATE ciba_requests SET app_id = $1 WHERE id = $2", &[&kiosk.0, &handle]).await;
    w.sql("CREATE FUNCTION skip_row() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$", &[]).await;
    w.sql("CREATE TRIGGER skip_row BEFORE UPDATE ON ciba_requests FOR EACH ROW EXECUTE FUNCTION skip_row()", &[]).await;
    assert_eq!(w.decide(&a4, &handle, false).await.status, StatusCode::NOT_FOUND);
    w.sql("DROP TRIGGER skip_row ON ciba_requests", &[]).await;
    w.sql("UPDATE sessions SET auth_events = '[]' WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()", &[&alice]).await;
    assert_eq!(w.decide(&a4, &handle, false).await.status, StatusCode::UNAUTHORIZED);

    // A user who cannot be notified gets no request.
    let pending = |user: String| {
        let db = w.state.db.clone();
        async move {
            let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM ciba_requests WHERE user_id = $1").bind(user).fetch_one(&db).await.unwrap();
            n
        }
    };
    let gina_before = pending(w.users["gina"].clone()).await;
    let (s, _) = w
        .api(
            Method::PUT,
            "/api/v1/tenant/providers/email",
            Some(json!({"provider": "http", "endpoint": "http://127.0.0.1:1/x", "signing_key": "k".repeat(32)})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let r = w.start(&kiosk, &[("login_hint", "gina")]).await;
    assert_eq!((r.0, r.1["error_description"].as_str()), (StatusCode::INTERNAL_SERVER_ERROR, Some("the user could not be notified")), "{}", r.1);
    assert_eq!(pending(w.users["gina"].clone()).await, gina_before);
    // If even the withdrawal fails, the client still gets the error; the
    // request stays until it expires, with no link and no auth_req_id out.
    w.sql("CREATE FUNCTION keep_row() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'kept'; END $$", &[]).await;
    w.sql("CREATE TRIGGER keep_row BEFORE DELETE ON ciba_requests FOR EACH ROW EXECUTE FUNCTION keep_row()", &[]).await;
    let r = w.start(&kiosk, &[("login_hint", "gina")]).await;
    assert_eq!(r.1["error_description"].as_str(), Some("the user could not be notified"), "{}", r.1);
    assert_eq!(pending(w.users["gina"].clone()).await, gina_before + 1);
    // It was never opened, so even its handle cannot answer it.
    let kept = w.newest_request("gina").await;
    assert_eq!(w.lookup(&g, &kept).await.status, StatusCode::NOT_FOUND);
    assert_eq!(w.decide(&g, &kept, true).await.status, StatusCode::NOT_FOUND);
    w.api(Method::DELETE, "/api/v1/tenant/providers/email", None).await;
    // Delivered, but not opened (and not withdrawn): the link the user got
    // leads nowhere, as the client was told.
    w.sql("CREATE TRIGGER keep_closed BEFORE UPDATE OF announced ON ciba_requests FOR EACH ROW EXECUTE FUNCTION keep_row()", &[]).await;
    let r = w.start(&kiosk, &[("login_hint", "gina")]).await;
    assert_eq!((r.0, r.1["error_description"].as_str()), (StatusCode::INTERNAL_SERVER_ERROR, Some("the user could not be notified")), "{}", r.1);
    let mailed = w.request_id("gina@example.com");
    assert_eq!(mailed, w.newest_request("gina").await);
    assert_eq!(w.lookup(&g, &mailed).await.status, StatusCode::NOT_FOUND);
    assert_eq!(w.decide(&g, &mailed, true).await.status, StatusCode::NOT_FOUND);
    w.sql("DROP TRIGGER keep_closed ON ciba_requests", &[]).await;
    w.sql("DROP TRIGGER keep_row ON ciba_requests", &[]).await;

    // Storage failures.
    w.sql("ALTER TABLE ciba_requests ADD CONSTRAINT no_rows CHECK (false) NOT VALID", &[]).await;
    let r = w.start(&kiosk, &[("login_hint", "gina")]).await;
    assert_eq!((r.0, r.1["error_description"].as_str()), (StatusCode::INTERNAL_SERVER_ERROR, Some("internal error")), "{}", r.1);
    w.sql("ALTER TABLE users RENAME TO users_gone", &[]).await;
    for extra in [("login_hint", alice.as_str()), ("id_token_hint", zed_token.as_str())] {
        assert_eq!(w.start(&kiosk, &[extra]).await.0, StatusCode::INTERNAL_SERVER_ERROR, "{extra:?}");
    }
}

/// Waits for the receiver to have seen `n` calls.
async fn calls(seen: &std::sync::Arc<std::sync::Mutex<Vec<(axum::http::HeaderMap, Value)>>>, n: usize) -> Vec<(axum::http::HeaderMap, Value)> {
    for _ in 0..100 {
        if seen.lock().unwrap().len() >= n {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    seen.lock().unwrap().clone()
}

#[tokio::test]
async fn ping_mode_and_client_settings() {
    let ctx = skip_without_db!();
    let mut w = W::new(&ctx).await;
    w.user("alice", true).await;
    let apps = format!("/api/v1/projects/{}/apps", w.pid);

    // Delivery settings: ping needs an https endpoint, and only ping uses one.
    let base = json!({"name": "Bank", "app_type": "web", "grant_types": [CIBA]});
    let with = |extra: Value| {
        let mut b = base.clone();
        for (k, v) in extra.as_object().unwrap() {
            b[k] = v.clone();
        }
        b
    };
    for (extra, why) in [
        (json!({"backchannel_token_delivery_mode": "ping"}), "requires backchannel_client_notification_endpoint"),
        (json!({"backchannel_client_notification_endpoint": "https://rp.example/ping"}), "only used with ping"),
        (json!({"backchannel_token_delivery_mode": "push", "backchannel_client_notification_endpoint": "https://rp.example/ping"}), "use poll or ping"),
        (json!({"backchannel_token_delivery_mode": "ping", "backchannel_client_notification_endpoint": "http://rp.example/ping"}), "https URL"),
    ] {
        let (s, e) = w.api(Method::POST, &apps, Some(with(extra))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
        assert!(e["detail"].as_str().unwrap().contains(why), "{why}: {e}");
    }
    let (s, a) = w
        .api(
            Method::POST,
            &apps,
            Some(with(json!({"backchannel_token_delivery_mode": "ping", "backchannel_client_notification_endpoint": "https://rp.example/ping"}))),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{a}");
    assert_eq!(
        (a["backchannel_token_delivery_mode"].as_str(), a["backchannel_client_notification_endpoint"].as_str()),
        (Some("ping"), Some("https://rp.example/ping"))
    );
    let bank = (a["client_id"].as_str().unwrap().to_owned(), a["client_secret"].as_str().unwrap().to_owned());
    let app_path = format!("/api/v1/apps/{}", bank.0);
    assert_eq!(w.api(Method::PATCH, &app_path, Some(json!({"backchannel_token_delivery_mode": "poll"}))).await.0, StatusCode::BAD_REQUEST);
    let (s, e) = w.api(Method::PATCH, &app_path, Some(json!({"backchannel_client_notification_endpoint": "ftp://rp.example"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
    let (s, p) =
        w.api(Method::PATCH, &app_path, Some(json!({"backchannel_token_delivery_mode": "poll", "backchannel_client_notification_endpoint": null}))).await;
    assert_eq!((s, p["backchannel_token_delivery_mode"].as_str()), (StatusCode::OK, Some("poll")), "{p}");
    let (s, _) = w
        .api(
            Method::PATCH,
            &app_path,
            Some(json!({"backchannel_token_delivery_mode": "ping", "backchannel_client_notification_endpoint": "https://rp.example/ping"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);

    // Ping clients send a token to be called back with, and are not told to poll.
    let (hook, seen) = receiver(json!({})).await;
    w.sql("UPDATE apps SET backchannel_client_notification_endpoint = $1 WHERE id = $2", &[&hook, &bank.0]).await;
    for tok in [None, Some("has space"), Some(""), Some("has:colon"), Some("pad=ding"), Some("==")] {
        let mut extra = vec![("login_hint", "alice")];
        extra.extend(tok.map(|t| ("client_notification_token", t)));
        assert_eq!(err(&w.start(&bank, &extra).await), "invalid_request", "{tok:?}");
    }
    let (s, r) = w.start(&bank, &[("login_hint", "alice"), ("client_notification_token", "Tok-1.2_3~4+5/6==")]).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert!(r.get("interval").is_none(), "{r}");
    let auth_req_id = r["auth_req_id"].as_str().unwrap().to_owned();
    let a = browser_sign_in(&w.app, BASE, "alice", &pw("alice")).await;
    assert_eq!(w.decide(&a, &w.request_id("alice@example.com"), true).await.status, StatusCode::NO_CONTENT);
    let got = calls(&seen, 1).await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0["authorization"], "Bearer Tok-1.2_3~4+5/6==");
    assert_eq!(got[0].1, json!({"auth_req_id": auth_req_id}));
    assert_eq!(w.poll(&bank, &auth_req_id).await.0, StatusCode::OK);
    // A denial is pinged too.
    let (_, r) = w.start(&bank, &[("login_hint", "alice"), ("client_notification_token", "tok-456")]).await;
    let denied = r["auth_req_id"].as_str().unwrap().to_owned();
    assert_eq!(w.decide(&a, &w.request_id("alice@example.com"), false).await.status, StatusCode::NO_CONTENT);
    assert_eq!(calls(&seen, 2).await[1].1, json!({"auth_req_id": denied}));
    assert_eq!(err(&w.poll(&bank, &denied).await), "access_denied");
    // A request whose email failed, and whose withdrawal failed too, cannot
    // be approved by its handle, so its auth_req_id is never pinged to a
    // client that was told the request failed.
    let (s, _) = w
        .api(
            Method::PUT,
            "/api/v1/tenant/providers/email",
            Some(json!({"provider": "http", "endpoint": "http://127.0.0.1:1/x", "signing_key": "k".repeat(32)})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    w.sql("CREATE FUNCTION keep_row() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'kept'; END $$", &[]).await;
    w.sql("CREATE TRIGGER keep_row BEFORE DELETE ON ciba_requests FOR EACH ROW EXECUTE FUNCTION keep_row()", &[]).await;
    let r = w.start(&bank, &[("login_hint", "alice"), ("client_notification_token", "tok-lost")]).await;
    assert_eq!((r.0, r.1["error_description"].as_str()), (StatusCode::INTERNAL_SERVER_ERROR, Some("the user could not be notified")), "{}", r.1);
    let lost = w.newest_request("alice").await;
    assert_eq!(w.lookup(&a, &lost).await.status, StatusCode::NOT_FOUND);
    assert_eq!(w.decide(&a, &lost, true).await.status, StatusCode::NOT_FOUND);
    w.sql("DROP TRIGGER keep_row ON ciba_requests", &[]).await;
    w.api(Method::DELETE, "/api/v1/tenant/providers/email", None).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(seen.lock().unwrap().len(), 2, "nothing pinged");

    // The token goes only to the endpoint the client had when it asked: one
    // changed while the request was pending gets nothing.
    let (moved, seen_moved) = receiver(json!({})).await;
    w.start(&bank, &[("login_hint", "alice"), ("client_notification_token", "tok-moved")]).await;
    w.sql("UPDATE apps SET backchannel_client_notification_endpoint = $1 WHERE id = $2", &[&moved, &bank.0]).await;
    assert_eq!(w.decide(&a, &w.request_id("alice@example.com"), true).await.status, StatusCode::NO_CONTENT);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!((seen.lock().unwrap().len(), seen_moved.lock().unwrap().len()), (2, 0), "nothing pinged anywhere");

    // Endpoints refused by the outbound policy, unreachable, or removed
    // since: the answer stands, and nothing is sent.
    for endpoint in [Some("ftp://rp.example/ping"), Some("http://127.0.0.1:1/ping"), None] {
        sqlx::query("UPDATE apps SET backchannel_client_notification_endpoint = $1 WHERE id = $2")
            .bind(endpoint)
            .bind(&bank.0)
            .execute(&w.state.db)
            .await
            .unwrap();
        w.start(&bank, &[("login_hint", "alice"), ("client_notification_token", "tok")]).await;
        assert_eq!(w.decide(&a, &w.request_id("alice@example.com"), true).await.status, StatusCode::NO_CONTENT, "{endpoint:?}");
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(seen.lock().unwrap().len(), 2);

    // `oauthz rekey` re-seals the ping secrets; one sealed under a key the
    // server no longer has is not sent.
    w.sql("UPDATE apps SET backchannel_client_notification_endpoint = $1 WHERE id = $2", &[&hook, &bank.0]).await;
    let (_, r) = w.start(&bank, &[("login_hint", "alice"), ("client_notification_token", "tok-789")]).await;
    let rotated = r["auth_req_id"].as_str().unwrap().to_owned();
    let mut config = (*w.state.config).clone();
    let new_key = oauthz_domain::crypto::Sealer::generate_key();
    config.master_key = format!("{new_key},{}", w.state.config.master_key);
    let report = oauthz_server::rekey(&config).await.unwrap();
    assert!(report.resealed.get("ciba_requests").copied().unwrap_or(0) >= 1, "{report:?}");
    let handle = w.request_id("alice@example.com");
    let (sealed,): (Vec<u8>,) = sqlx::query_as("SELECT ping_sealed FROM ciba_requests WHERE id = $1").bind(&handle).fetch_one(&w.state.db).await.unwrap();
    let opened =
        oauthz_domain::crypto::Sealer::from_base64(&new_key).unwrap().open(&format!("ciba_ping:{handle}"), &sealed).expect("opens under the new key alone");
    let ping: Value = serde_json::from_slice(&opened).unwrap();
    assert!(
        ping["auth_req_id"] == rotated.as_str() && ping["token"] == "tok-789" && ping["endpoint"] == hook.as_str(),
        "the re-sealed payload is the request's"
    );
    // A second run finds them already under the primary key.
    let again = oauthz_server::rekey(&config).await.unwrap();
    assert!(!again.resealed.contains_key("ciba_requests"), "{again:?}");
    assert_eq!(w.decide(&a, &w.request_id("alice@example.com"), true).await.status, StatusCode::NO_CONTENT);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(seen.lock().unwrap().len(), 2);

    // Dynamic client registration takes the same settings.
    let (_, t) = w.api(Method::POST, &format!("/api/v1/projects/{}/registration-tokens", w.pid), Some(json!({"name": "t"}))).await;
    let iat = t["token"].as_str().unwrap().to_owned();
    let register = |meta: Value| {
        let (app, iat) = (w.app.clone(), iat.clone());
        async move {
            let r = hraw(&app, Method::POST, BASE, "/oauth/register", &[("authorization", format!("Bearer {iat}"))], Some(meta)).await;
            (r.status, r.json())
        }
    };
    let meta = json!({"client_name": "Registered", "grant_types": [CIBA], "backchannel_token_delivery_mode": "ping", "backchannel_client_notification_endpoint": "https://rp.example/ping"});
    let (s, v) = register(meta.clone()).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(
        (v["backchannel_token_delivery_mode"].as_str(), v["backchannel_client_notification_endpoint"].as_str()),
        (Some("ping"), Some("https://rp.example/ping"))
    );
    for (k, val) in [
        ("backchannel_token_delivery_mode", json!("push")),
        ("backchannel_authentication_request_signing_alg", json!("ES256")),
        ("backchannel_user_code_parameter", json!(true)),
        ("backchannel_client_notification_endpoint", json!("http://rp.example/ping")),
    ] {
        let mut m = meta.clone();
        m[k] = val;
        let (s, e) = register(m).await;
        assert_eq!((s, e["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_client_metadata")), "{k}: {e}");
    }
}
