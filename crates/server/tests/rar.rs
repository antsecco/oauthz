//! Rich Authorization Requests (RFC 9396; `oauth/rar.rs`): tenant-declared
//! detail types, the client's allowed types, `authorization_details` at the
//! authorization endpoint (plain, pushed and in request objects), consent,
//! tokens, refresh, introspection, client credentials, dynamic registration
//! and the refusals of each.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use oauthz_oidc::pq::{PqAlg, PqSigningKey};
use serde_json::{Value, json};

const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CB: &str = "https://app.example/cb";

fn urlencoding(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn payment() -> Value {
    json!({"type": "payment_initiation", "actions": ["initiate"], "locations": ["https://pay.example.com"],
           "instructedAmount": {"currency": "EUR", "amount": "123.50"}, "creditorName": "Merchant A"})
}

fn accounts() -> Value {
    json!({"type": "account_information", "actions": ["read"], "identifier": "acc-1"})
}

fn types() -> Value {
    json!([
        {"type": "payment_initiation", "description": "Make a payment from your account",
         "actions": ["initiate", "status"], "locations": ["https://pay.example.com"], "fields": ["instructedAmount", "creditorName"]},
        {"type": "account_information", "description": "Read your account balances"},
    ])
}

/// The error a completed JSON step redirects the client with.
fn redirect_error(r: &Raw) -> Option<String> {
    let to = url::Url::parse(r.json()["redirect_to"].as_str()?).ok()?;
    query(&to, "error")
}

struct World {
    app: axum::Router,
    state: oauthz_server::AppState,
    su: String,
    client: String,
    secret: String,
    plain: String,
    plain_secret: String,
    apps: String,
}

impl World {
    async fn api(&self, m: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        call(&self.app, m, BASE, path, Some(&self.su), body).await
    }

    /// Starts an authorization request; returns the redirect.
    async fn authorize(&self, client: &str, extra: &str, cookie: Option<&str>) -> Raw {
        let url = format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid%20offline_access&state=xyz\
             &code_challenge={CHALLENGE}&code_challenge_method=S256{extra}",
            urlencoding(client),
            urlencoding(CB)
        );
        let headers: Vec<(&str, String)> = cookie.map(|c| vec![("cookie", c.to_owned())]).unwrap_or_default();
        let r = raw(&self.app, Method::GET, &url, &headers, None).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
        r
    }

    fn flow(r: &Raw) -> (String, String) {
        let flow = query(&r.location(), "flow").unwrap_or_else(|| panic!("no flow: {}", r.location()));
        let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
        (flow, fc)
    }

    async fn describe(&self, flow: &str, fc: &str) -> Value {
        let r = raw(&self.app, Method::GET, &format!("/login/flows/{flow}"), &[("cookie", fc.to_owned())], None).await;
        assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
        r.json()
    }

    /// Signs alice in on a flow and approves the consent it asks for;
    /// returns the code.
    async fn consent(&self, flow: &str, fc: &str) -> String {
        let r = step(&self.app, flow, fc, "password", json!({"username": "alice", "password": "alice's long password"})).await;
        assert_eq!(r.json()["flow"]["stage"], "consent", "{}", r.json());
        let r = step(&self.app, flow, fc, "consent", json!({"approve": true})).await;
        let to = url::Url::parse(r.json()["redirect_to"].as_str().unwrap()).unwrap();
        query(&to, "code").unwrap_or_else(|| panic!("no code: {to}"))
    }

    async fn token(&self, client: &str, secret: &str, form: &[(&str, &str)]) -> Raw {
        raw(&self.app, Method::POST, "/oauth/token", &[("content-type", FORM.into()), basic(client, secret)], Some(enc(form))).await
    }

    async fn redeem(&self, code: &str, details: Option<&str>) -> Raw {
        let mut form = vec![("grant_type", "authorization_code"), ("code", code), ("redirect_uri", CB), ("code_verifier", VERIFIER)];
        form.extend(details.map(|d| ("authorization_details", d)));
        self.token(&self.client, &self.secret, &form).await
    }
}

async fn world(ctx: &Ctx) -> World {
    let (app, su) = (ctx.app.clone(), ctx.super_token.clone());
    let w = World {
        app: app.clone(),
        state: ctx.state.clone(),
        su: su.clone(),
        client: String::new(),
        secret: String::new(),
        plain: String::new(),
        plain_secret: String::new(),
        apps: String::new(),
    };
    w.api(Method::POST, "/api/v1/users", Some(json!({"username": "alice", "email": "alice@example.com", "password": "alice's long password"}))).await;
    let (_, o) = w.api(Method::POST, "/api/v1/orgs", Some(json!({"slug": "alpha", "name": "Alpha"}))).await;
    let (_, p) = w.api(Method::POST, "/api/v1/projects", Some(json!({"org_id": o["id"], "slug": "p", "name": "P"}))).await;
    let apps = format!("/api/v1/projects/{}/apps", p["id"].as_str().unwrap());
    let (_, mut settings) = w.api(Method::GET, "/api/v1/tenant/settings", None).await;
    settings["authorization_details_types"] = types();
    let (s, b) = w.api(Method::PUT, "/api/v1/tenant/settings", Some(settings)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let grants = json!(["authorization_code", "refresh_token", "client_credentials"]);
    let (s, pay) = w
        .api(
            Method::POST,
            &apps,
            Some(json!({"name": "Pay", "app_type": "web", "redirect_uris": [CB], "grant_types": grants,
                        "allowed_scopes": ["openid", "offline_access"],
                        "authorization_details_types": ["payment_initiation", "account_information"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{pay}");
    assert_eq!(pay["authorization_details_types"], json!(["payment_initiation", "account_information"]));
    let (_, plain) = w
        .api(Method::POST, &apps, Some(json!({"name": "Plain", "app_type": "web", "redirect_uris": [CB], "grant_types": grants, "allowed_scopes": ["openid"]})))
        .await;
    World {
        client: pay["client_id"].as_str().unwrap().to_owned(),
        secret: pay["client_secret"].as_str().unwrap().to_owned(),
        plain: plain["client_id"].as_str().unwrap().to_owned(),
        plain_secret: plain["client_secret"].as_str().unwrap().to_owned(),
        apps,
        ..w
    }
}

#[tokio::test]
async fn declarations() {
    let ctx = skip_without_db!();
    let w = world(&ctx).await;

    // Discovery lists the declared types, and the claim.
    let (_, d) = get(&w.app, BASE, "/.well-known/openid-configuration").await;
    assert_eq!(d["authorization_details_types_supported"], json!(["payment_initiation", "account_information"]));
    assert!(d["claims_supported"].as_array().unwrap().contains(&json!("authorization_details")));

    // The tenant's declarations are checked.
    let (_, mut settings) = w.api(Method::GET, "/api/v1/tenant/settings", None).await;
    // Stored with the lists filled in.
    assert_eq!(settings["authorization_details_types"][0], types()[0]);
    assert_eq!(settings["authorization_details_types"][1]["actions"], json!([]));
    settings["authorization_details_types"] = json!([{"type": "a", "description": "A"}, {"type": "a", "description": "B"}]);
    let (s, b) = w.api(Method::PUT, "/api/v1/tenant/settings", Some(settings.clone())).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b["detail"].as_str().unwrap().contains("declared twice"), "{b}");

    // So are an app's: valid names, each once, at most 32.
    let pay = format!("/api/v1/apps/{}", w.client);
    for (types, want) in [
        (json!(["bad name"]), "not a valid type name"),
        (json!(["a", "a"]), "listed twice"),
        (json!((0..33).map(|i| format!("t{i}")).collect::<Vec<_>>()), "at most 32"),
    ] {
        let (s, b) = w.api(Method::PATCH, &pay, Some(json!({"authorization_details_types": types}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
        assert!(b["detail"].as_str().unwrap().contains(want), "{want}: {b}");
    }
    let (s, b) =
        w.api(Method::POST, &w.apps, Some(json!({"name": "Bad", "app_type": "web", "redirect_uris": [CB], "authorization_details_types": ["x", "x"]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    // An app may list a type the tenant has not declared (yet): it cannot be requested.
    let (s, b) = w.api(Method::PATCH, &pay, Some(json!({"authorization_details_types": ["payment_initiation", "future_type"]}))).await;
    assert_eq!((s, b["authorization_details_types"].clone()), (StatusCode::OK, json!(["payment_initiation", "future_type"])), "{b}");
    let audit: (Value,) =
        sqlx::query_as("SELECT data FROM audit_events WHERE event_type = 'app.updated' ORDER BY seq DESC LIMIT 1").fetch_one(&w.state.db).await.unwrap();
    assert_eq!(audit.0["authorization_details_types"], json!(["payment_initiation", "future_type"]));
    let details = urlencoding(&json!([{"type": "future_type"}]).to_string());
    let r = w.authorize(&w.client, &format!("&authorization_details={details}"), None).await;
    assert_eq!(query(&r.location(), "error").as_deref(), Some("invalid_authorization_details"));
}

#[tokio::test]
async fn authorization_code_and_refresh() {
    let ctx = skip_without_db!();
    let w = world(&ctx).await;
    let both = json!([payment(), accounts()]).to_string();
    let r = w.authorize(&w.client, &format!("&authorization_details={}", urlencoding(&both)), None).await;
    let (flow, fc) = World::flow(&r);

    // The consent stage lists each detail with its type's description.
    let r = step(&w.app, &flow, &fc, "password", json!({"username": "alice", "password": "alice's long password"})).await;
    let f = &r.json()["flow"];
    assert_eq!(f["stage"], "consent", "{f}");
    assert_eq!(f["authorization_details"][0]["description"], "Make a payment from your account");
    assert_eq!(f["authorization_details"][0]["detail"], payment());
    assert_eq!(f["authorization_details"][1]["type"], "account_information");
    assert_eq!(w.describe(&flow, &fc).await["authorization_details"][1]["description"], "Read your account balances");
    // The built-in page shows them too.
    let page = raw(&w.app, Method::GET, &format!("/login?flow={flow}"), &[("cookie", fc.clone())], None).await;
    let html = String::from_utf8_lossy(&page.body);
    assert!(html.contains("Make a payment from your account") && html.contains("Merchant A"), "{html}");
    let r = step(&w.app, &flow, &fc, "consent", json!({"approve": true})).await;
    let to = url::Url::parse(r.json()["redirect_to"].as_str().unwrap()).unwrap();
    let code = query(&to, "code").unwrap();
    let consent: (Value,) = sqlx::query_as("SELECT data FROM audit_events WHERE event_type = 'user.consent_granted' ORDER BY seq DESC LIMIT 1")
        .fetch_one(&w.state.db)
        .await
        .unwrap();
    assert_eq!(consent.0["authorization_details"], json!([payment(), accounts()]));

    // A token request may narrow the details to some of those granted, never widen them.
    let wider = json!([payment(), accounts(), {"type": "account_information"}]).to_string();
    let r = w.redeem(&code, Some(&wider)).await;
    assert_eq!((r.status, r.json()["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_authorization_details")), "{}", r.json());
    let only_payment = json!([payment()]).to_string();
    let r = w.redeem(&code, Some(&only_payment)).await;
    assert_eq!(r.status, StatusCode::OK, "the refused request left the code unused: {}", r.json());
    let t = r.json();
    assert_eq!(t["authorization_details"], json!([payment()]));
    let at = jwt_claims(t["access_token"].as_str().unwrap());
    assert_eq!(at["authorization_details"], json!([payment()]));
    let audit: (Value,) =
        sqlx::query_as("SELECT data FROM audit_events WHERE event_type = 'token.issued' ORDER BY seq DESC LIMIT 1").fetch_one(&w.state.db).await.unwrap();
    assert_eq!(audit.0["authorization_details_types"], json!(["payment_initiation"]));

    // Introspection reports the access token's details, and the refresh
    // token's whole grant.
    let introspect = |token: String| {
        let w = &w;
        async move {
            raw(&w.app, Method::POST, "/oauth/introspect", &[("content-type", FORM.into()), basic(&w.client, &w.secret)], Some(enc(&[("token", &token)])))
                .await
                .json()
        }
    };
    assert_eq!(introspect(t["access_token"].as_str().unwrap().to_owned()).await["authorization_details"], json!([payment()]));
    let rt = t["refresh_token"].as_str().unwrap().to_owned();
    assert_eq!(introspect(rt.clone()).await["authorization_details"], json!([payment(), accounts()]));

    // Refresh: everything granted by default (narrowed at the code or not) …
    let r = w.token(&w.client, &w.secret, &[("grant_type", "refresh_token"), ("refresh_token", &rt)]).await;
    assert_eq!(r.json()["authorization_details"], json!([payment(), accounts()]), "{}", r.json());
    let rt = r.json()["refresh_token"].as_str().unwrap().to_owned();
    // … or a subset; a detail never granted is refused without rotating the token.
    let r = w.token(&w.client, &w.secret, &[("grant_type", "refresh_token"), ("refresh_token", &rt), ("authorization_details", &wider)]).await;
    assert_eq!(r.json()["error"], "invalid_authorization_details", "{}", r.json());
    let accounts_only = json!([accounts()]).to_string();
    let r = w.token(&w.client, &w.secret, &[("grant_type", "refresh_token"), ("refresh_token", &rt), ("authorization_details", &accounts_only)]).await;
    assert_eq!(r.json()["authorization_details"], json!([accounts()]), "{}", r.json());
    // The narrowing is for that access token: the grant keeps everything.
    let rt = r.json()["refresh_token"].as_str().unwrap().to_owned();
    assert_eq!(introspect(rt).await["authorization_details"], json!([payment(), accounts()]));

    // Without details, nothing changes: no claim, no member.
    let session = browser_sign_in(&w.app, BASE, "alice", "alice's long password").await;
    let r = w.authorize(&w.client, "", Some(&session)).await;
    let code = query(&r.location(), "code").expect("no consent asked without details");
    let t = w.redeem(&code, None).await.json();
    assert!(t.get("authorization_details").is_none() && jwt_claims(t["access_token"].as_str().unwrap()).get("authorization_details").is_none());
    let rt = t["refresh_token"].as_str().unwrap().to_owned();
    assert!(introspect(rt.clone()).await.get("authorization_details").is_none());
    // A grant without details cannot gain some on refresh.
    let r = w.token(&w.client, &w.secret, &[("grant_type", "refresh_token"), ("refresh_token", &rt), ("authorization_details", &only_payment)]).await;
    assert_eq!(r.json()["error"], "invalid_authorization_details");
}

#[tokio::test]
async fn consent_every_time() {
    let ctx = skip_without_db!();
    let w = world(&ctx).await;
    let session = browser_sign_in(&w.app, BASE, "alice", "alice's long password").await;
    let details = format!("&authorization_details={}", urlencoding(&json!([payment()]).to_string()));

    // A signed-in user is still asked: details are about this request.
    let r = w.authorize(&w.client, &details, Some(&session)).await;
    let (flow, fc) = World::flow(&r);
    let f = w.describe(&flow, &fc).await;
    assert_eq!((f["stage"].as_str(), f["authorization_details"][0]["type"].as_str()), (Some("consent"), Some("payment_initiation")), "{f}");
    // Refused …
    let r = step(&w.app, &flow, &fc, "consent", json!({"approve": false})).await;
    assert_eq!(redirect_error(&r).as_deref(), Some("access_denied"));
    // … or approved; and the next request asks again, even after approval.
    let r = w.authorize(&w.client, &details, Some(&session)).await;
    let (flow, fc) = World::flow(&r);
    let r = step(&w.app, &flow, &fc, "consent", json!({"approve": true})).await;
    let to = url::Url::parse(r.json()["redirect_to"].as_str().unwrap()).unwrap();
    assert!(query(&to, "code").is_some(), "{to}");
    let r = w.authorize(&w.client, &details, Some(&session)).await;
    assert!(query(&r.location(), "flow").is_some(), "asked again: {}", r.location());
    // prompt=none cannot ask: consent_required.
    let r = w.authorize(&w.client, &format!("{details}&prompt=none"), Some(&session)).await;
    assert_eq!(query(&r.location(), "error").as_deref(), Some("consent_required"));
    // Not shown outside the consent stage.
    let r = w.authorize(&w.client, &details, None).await;
    let (flow, fc) = World::flow(&r);
    assert!(w.describe(&flow, &fc).await["authorization_details"].is_null());
}

#[tokio::test]
async fn refusals() {
    let ctx = skip_without_db!();
    let w = world(&ctx).await;
    let err = |r: &Raw| (query(&r.location(), "error"), query(&r.location(), "state"));
    let want = (Some("invalid_authorization_details".to_owned()), Some("xyz".to_owned()));
    for d in [
        "not json".to_owned(),
        json!({"type": "payment_initiation"}).to_string(),
        json!([{"type": "payment_initiation", "actions": ["refund"]}]).to_string(),
        json!([{"type": "payment_initiation", "unknown": 1}]).to_string(),
        json!([{"type": "undeclared"}]).to_string(),
    ] {
        let r = w.authorize(&w.client, &format!("&authorization_details={}", urlencoding(&d)), None).await;
        assert_eq!(err(&r), want, "{d}");
    }
    // A client without detail types may send none.
    let r = w.authorize(&w.plain, &format!("&authorization_details={}", urlencoding(&json!([accounts()]).to_string())), None).await;
    assert_eq!(err(&r), want);

    // Grants whose user never sees the details refuse them.
    let d = json!([accounts()]).to_string();
    let r = raw(
        &w.app,
        Method::POST,
        "/oauth/token",
        &[("content-type", FORM.into()), basic(&w.client, &w.secret)],
        Some(enc(&[("grant_type", "urn:ietf:params:oauth:grant-type:device_code"), ("device_code", "x"), ("authorization_details", &d)])),
    )
    .await;
    // (The client is not registered for the device grant: that is checked first.)
    assert_eq!(r.json()["error"], "unauthorized_client");
    sqlx::query("UPDATE apps SET grant_types = grant_types || $1::text[] WHERE name = 'Pay'")
        .bind(vec!["urn:ietf:params:oauth:grant-type:device_code", "urn:ietf:params:oauth:grant-type:token-exchange"])
        .execute(&w.state.db)
        .await
        .unwrap();
    for g in ["urn:ietf:params:oauth:grant-type:device_code", "urn:ietf:params:oauth:grant-type:token-exchange"] {
        let r = w.token(&w.client, &w.secret, &[("grant_type", g), ("authorization_details", &d)]).await;
        assert_eq!((r.status, r.json()["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_authorization_details")), "{g}");
    }
    let r = raw(
        &w.app,
        Method::POST,
        "/oauth/device_authorization",
        &[("content-type", FORM.into()), basic(&w.client, &w.secret)],
        Some(enc(&[("authorization_details", &d)])),
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_authorization_details", "{}", r.json());

    // Settings that cannot be read are the server's fault.
    sqlx::query("UPDATE tenants SET settings = jsonb_set(settings, '{session_ttl_secs}', '\"broken\"')").execute(&w.state.db).await.unwrap();
    let r = raw(
        &w.app,
        Method::GET,
        &format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&code_challenge={CHALLENGE}&code_challenge_method=S256&authorization_details={}",
            urlencoding(&w.client),
            urlencoding(CB),
            urlencoding(&d)
        ),
        &[],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    let r = w.token(&w.client, &w.secret, &[("grant_type", "client_credentials"), ("authorization_details", &d)]).await;
    assert_eq!(r.json()["error"], "server_error");
    let r = raw(
        &w.app,
        Method::POST,
        "/oauth/par",
        &[("content-type", FORM.into()), basic(&w.client, &w.secret)],
        Some(enc(&[("response_type", "code"), ("redirect_uri", CB), ("authorization_details", &d)])),
    )
    .await;
    assert_eq!(r.json()["error"], "server_error");
    // Discovery then lists no types rather than failing.
    let (s, disc) = get(&w.app, BASE, "/.well-known/openid-configuration").await;
    assert_eq!((s, disc["authorization_details_types_supported"].clone()), (StatusCode::OK, json!([])));
}

#[tokio::test]
async fn client_credentials() {
    let ctx = skip_without_db!();
    let w = world(&ctx).await;
    let d = json!([accounts()]).to_string();
    let r = w.token(&w.client, &w.secret, &[("grant_type", "client_credentials"), ("authorization_details", &d)]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    assert_eq!(r.json()["authorization_details"], json!([accounts()]));
    assert_eq!(jwt_claims(r.json()["access_token"].as_str().unwrap())["authorization_details"], json!([accounts()]));
    let r = w.token(&w.plain, &w.plain_secret, &[("grant_type", "client_credentials"), ("authorization_details", &d)]).await;
    assert_eq!(r.json()["error"], "invalid_authorization_details");
    let r = w.token(&w.client, &w.secret, &[("grant_type", "client_credentials")]).await;
    assert!(r.json().get("authorization_details").is_none());
}

#[tokio::test]
async fn pushed_and_signed_requests() {
    let ctx = skip_without_db!();
    let w = world(&ctx).await;
    let push = |form: Vec<(&'static str, String)>| {
        let w = &w;
        async move {
            let pairs: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
            raw(&w.app, Method::POST, "/oauth/par", &[("content-type", FORM.into()), basic(&w.client, &w.secret)], Some(enc(&pairs))).await
        }
    };
    let base = || {
        vec![
            ("response_type", "code".to_owned()),
            ("redirect_uri", CB.to_owned()),
            ("state", "pushed".to_owned()),
            ("code_challenge", CHALLENGE.to_owned()),
            ("code_challenge_method", "S256".to_owned()),
        ]
    };

    // Pushed: bad details are refused to the client, at once.
    let mut form = base();
    form.push(("authorization_details", json!([{"type": "payment_initiation", "actions": ["refund"]}]).to_string()));
    let r = push(form).await;
    assert_eq!((r.status, r.json()["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_authorization_details")));
    let mut form = base();
    form.push(("authorization_details", json!([payment()]).to_string()));
    let r = push(form).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let uri = r.json()["request_uri"].as_str().unwrap().to_owned();
    let r = raw(&w.app, Method::GET, &format!("/oauth/authorize?client_id={}&request_uri={}", urlencoding(&w.client), urlencoding(&uri)), &[], None).await;
    let (flow, fc) = World::flow(&r);
    let code = w.consent(&flow, &fc).await;
    assert_eq!(w.redeem(&code, None).await.json()["authorization_details"], json!([payment()]));

    // In a request object the details are a JSON array (RFC 9396 §3).
    let key = PqSigningKey::generate(PqAlg::MlDsa65).unwrap();
    let (s, b) = w.api(Method::PATCH, &format!("/api/v1/apps/{}", w.client), Some(json!({"jwks": {"keys": [key.public_jwk()]}}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let claims = |details: Value| {
        json!({
            "iss": w.client, "client_id": w.client, "aud": format!("https://{BASE}"), "iat": now, "exp": now + 300,
            "response_type": "code", "redirect_uri": CB, "scope": "openid", "state": "signed",
            "code_challenge": CHALLENGE, "code_challenge_method": "S256", "authorization_details": details,
        })
    };
    let sign = |c: &Value| oauthz_oidc::proof::sign_with_header(&key, &json!({"alg": key.alg.as_str(), "kid": key.kid}), c).unwrap();
    let by_value = |jwt: String| {
        let w = &w;
        async move { raw(&w.app, Method::GET, &format!("/oauth/authorize?client_id={}&request={jwt}", urlencoding(&w.client)), &[], None).await }
    };
    let r = by_value(sign(&claims(json!([accounts()])))).await;
    let (flow, fc) = World::flow(&r);
    let code = w.consent(&flow, &fc).await;
    assert_eq!(w.redeem(&code, None).await.json()["authorization_details"], json!([accounts()]));
    // Not an array, nor a string holding one: refused.
    let r = by_value(sign(&claims(json!({"type": "account_information"})))).await;
    assert!(String::from_utf8_lossy(&r.body).contains("authorization_details must be a string or a number"));
    // Pushed in a request object, too.
    let r = push(vec![("request", sign(&claims(json!([accounts()]))))]).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
}

#[tokio::test]
async fn dynamic_registration() {
    let ctx = skip_without_db!();
    let w = world(&ctx).await;
    let (_, p) = w.api(Method::GET, &w.apps.replace("/apps", ""), None).await;
    let (s, iat) =
        w.api(Method::POST, &format!("/api/v1/projects/{}/registration-tokens", p["id"].as_str().unwrap()), Some(json!({"name": "rar", "max_uses": 5}))).await;
    assert_eq!(s, StatusCode::CREATED, "{iat}");
    let iat = iat["token"].as_str().unwrap().to_owned();
    let register = |body: Value| {
        let (w, iat) = (&w, iat.clone());
        async move {
            raw(
                &w.app,
                Method::POST,
                "/oauth/register",
                &[("content-type", "application/json".into()), ("authorization", format!("Bearer {iat}"))],
                Some(body.to_string()),
            )
            .await
        }
    };
    let r = register(json!({"redirect_uris": [CB], "authorization_details_types": ["undeclared"]})).await;
    assert_eq!(r.json()["error"], "invalid_client_metadata", "{}", r.json());
    assert!(r.json()["error_description"].as_str().unwrap().contains("undeclared"));
    let r = register(json!({"redirect_uris": [CB], "authorization_details_types": ["account_information"]})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let c = r.json();
    assert_eq!(c["authorization_details_types"], json!(["account_information"]));
    // Read back, and replaced without them (the member is then left out).
    let (cid, rat) = (c["client_id"].as_str().unwrap().to_owned(), c["registration_access_token"].as_str().unwrap().to_owned());
    let path = format!("/oauth/register/{cid}");
    let r = raw(&w.app, Method::GET, &path, &[("authorization", format!("Bearer {rat}"))], None).await;
    assert_eq!(r.json()["authorization_details_types"], json!(["account_information"]));
    let r = raw(
        &w.app,
        Method::PUT,
        &path,
        &[("content-type", "application/json".into()), ("authorization", format!("Bearer {rat}"))],
        Some(json!({"client_id": cid, "redirect_uris": [CB]}).to_string()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    assert!(r.json().get("authorization_details_types").is_none(), "{}", r.json());
}
