//! Dynamic client registration (RFC 7591) and client management (RFC 7592):
//! initial access tokens in the management API, the registration endpoint's
//! metadata rules, and reading, replacing and deleting a registered client
//! with its registration access token.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

const PASSWORD: &str = "a long enough password";

/// `POST /oauth/register` with `token` as the bearer (the whole header if
/// it has a space). Bodies are raw: some tests send ones that are not JSON.
async fn register(app: &axum::Router, host: &str, token: Option<&str>, body: &str) -> Raw {
    let mut h = vec![("content-type", "application/json".to_owned())];
    h.extend(token.map(|t| ("authorization", if t.contains(' ') { t.to_owned() } else { format!("Bearer {t}") })));
    manage(app, host, Method::POST, "/oauth/register", &h, Some(body)).await
}

async fn manage(app: &axum::Router, host: &str, method: Method, path: &str, h: &[(&str, String)], body: Option<&str>) -> Raw {
    use axum::body::Body;
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let mut req = axum::http::Request::builder().method(method).uri(path).header("host", host).header("x-forwarded-for", "203.0.113.9");
    for (k, v) in h {
        req = req.header(*k, v);
    }
    let res = app.clone().oneshot(req.body(body.map(|b| Body::from(b.to_owned())).unwrap_or_else(Body::empty)).unwrap()).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = res.into_body().collect().await.unwrap().to_bytes().to_vec();
    Raw { status, headers, body }
}

fn rat(t: &str) -> Vec<(&'static str, String)> {
    vec![("authorization", format!("Bearer {t}")), ("content-type", "application/json".into())]
}

fn assert_error(r: &Raw, status: StatusCode, code: &str, why: &str) {
    assert_eq!(r.status, status, "{}", String::from_utf8_lossy(&r.body));
    let b = r.json();
    assert_eq!(b["error"], code, "{b}");
    assert!(b["error_description"].as_str().unwrap().contains(why), "{b}");
    assert_eq!(r.headers["cache-control"], "no-store");
    if status == StatusCode::UNAUTHORIZED {
        assert!(r.headers["www-authenticate"].to_str().unwrap().starts_with("Bearer error=\"invalid_token\""), "{:?}", r.headers);
    }
}

#[tokio::test]
async fn initial_access_tokens_are_managed_per_project() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let (_, o) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "alpha", "name": "Alpha"}))).await;
    let (_, p) = call(&app, Method::POST, BASE, "/api/v1/projects", su, Some(json!({"org_id": o["id"], "slug": "p", "name": "P"}))).await;
    let pid = p["id"].as_str().unwrap();
    let tokens = format!("/api/v1/projects/{pid}/registration-tokens");

    let (s, t) = call(&app, Method::POST, BASE, &tokens, su, Some(json!({"name": "CI", "expires_in": 3600, "max_uses": 2}))).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    assert!(t["token"].as_str().unwrap().starts_with("oaz_iat_"));
    assert_eq!(t["registration_endpoint"], format!("https://{BASE}/oauth/register"));
    assert_eq!((t["project_id"].as_str(), t["max_uses"].as_i64(), t["uses"].as_i64()), (Some(pid), Some(2), Some(0)));
    assert!(t["expires_at"].is_string());
    let (s, plain) = call(&app, Method::POST, BASE, &tokens, su, Some(json!({"name": "forever"}))).await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!((plain["expires_at"].clone(), plain["max_uses"].clone()), (Value::Null, Value::Null));

    let (s, l) = call(&app, Method::GET, BASE, &tokens, su, None).await;
    assert_eq!(s, StatusCode::OK, "{l}");
    let listed = l["registration_tokens"].as_array().unwrap();
    assert_eq!(listed.len(), 2);
    // The token is shown once only.
    assert!(listed.iter().all(|x| x.get("token").is_none()));
    assert_eq!(l["registration_endpoint"], t["registration_endpoint"]);

    for (body, why) in [
        (json!({"name": " "}), "name must be"),
        (json!({"name": "x", "max_uses": 0}), "max_uses must be at least 1"),
        (json!({"name": "x", "expires_in": 0}), "expires_in must be"),
        (json!({"name": "x", "expires_in": 400 * 24 * 3600}), "expires_in must be"),
    ] {
        let (s, e) = call(&app, Method::POST, BASE, &tokens, su, Some(body.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}: {e}");
        assert!(e["detail"].as_str().unwrap().contains(why), "{body}: {e}");
    }
    let (s, _) = call(&app, Method::POST, BASE, &tokens, su, Some(json!({"name": "x", "scopes": []}))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    // An unknown project is refused by the authorization check, and by the
    // store if it were reached.
    let ghost = oauthz_zid::ProjectId::generate();
    let (s, _) = call(&app, Method::POST, BASE, &format!("/api/v1/projects/{ghost}/registration-tokens"), su, Some(json!({"name": "x"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let tenant: String = sqlx::query_scalar("SELECT id FROM tenants WHERE is_default").fetch_one(&state.db).await.unwrap();
    let ctx = oauthz_store::AuditCtx { tenant_id: tenant.parse().unwrap(), actor: oauthz_store::Actor::system(), meta: Default::default() };
    let mut tx = oauthz_store::AuditedTx::begin(&state.db, ctx).await.unwrap();
    let r = oauthz_store::registration::create(&mut tx, ghost, "x", None, None).await;
    assert!(matches!(r, Err(oauthz_store::StoreError::NotFound)), "{r:?}");

    // A plain user may not touch them; neither may another tenant.
    let (s, b) = call(&app, Method::POST, BASE, "/api/v1/users", su, Some(json!({"username": "ada", "email": "ada@example.com", "password": PASSWORD}))).await;
    assert!(s.is_success(), "{b}");
    let cookie = browser_sign_in(&app, BASE, "ada", PASSWORD).await;
    for (m, path, body) in [
        (Method::GET, tokens.clone(), None),
        (Method::POST, tokens.clone(), Some(json!({"name": "x"}))),
        (Method::DELETE, format!("/api/v1/registration-tokens/{}", t["id"].as_str().unwrap()), None),
    ] {
        let r = ui_call(&app, BASE, m, &path, &cookie, body).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}: {}", String::from_utf8_lossy(&r.body));
    }
    let (s, other) = call(&app, Method::POST, BASE, "/api/v1/system/tenants", su, Some(json!({"slug": "acme", "name": "Acme"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{other}");
    let admin = Some(other["admin"]["token"].as_str().unwrap());
    let acme = "acme.auth.example.com";
    let (s, _) = call(&app, Method::GET, acme, &tokens, admin, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, Method::DELETE, acme, &format!("/api/v1/registration-tokens/{}", t["id"].as_str().unwrap()), admin, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Revoked once; then gone.
    let del = format!("/api/v1/registration-tokens/{}", t["id"].as_str().unwrap());
    let (s, _) = call(&app, Method::DELETE, BASE, &del, su, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(&app, Method::DELETE, BASE, &del, su, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, l) = call(&app, Method::GET, BASE, &tokens, su, None).await;
    assert!(l["registration_tokens"][1]["revoked_at"].is_string() || l["registration_tokens"][0]["revoked_at"].is_string(), "{l}");

    let actions: Vec<String> =
        sqlx::query_scalar("SELECT event_type FROM audit_events WHERE event_type LIKE 'registration.%' ORDER BY seq").fetch_all(&state.db).await.unwrap();
    assert_eq!(actions, ["registration.token_created", "registration.token_created", "registration.token_revoked"]);
}

#[tokio::test]
async fn registration_creates_apps_under_the_console_rules() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let (_, disco) = get(&app, BASE, "/.well-known/openid-configuration").await;
    assert_eq!(disco["registration_endpoint"], format!("https://{BASE}/oauth/register"));
    let (_, o) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "alpha", "name": "Alpha"}))).await;
    let (_, p) = call(&app, Method::POST, BASE, "/api/v1/projects", su, Some(json!({"org_id": o["id"], "slug": "p", "name": "P"}))).await;
    let pid = p["id"].as_str().unwrap().to_owned();
    let tokens = format!("/api/v1/projects/{pid}/registration-tokens");
    let (_, t) = call(&app, Method::POST, BASE, &tokens, su, Some(json!({"name": "open"}))).await;
    let plain = t["token"].as_str().unwrap().to_owned();
    let iat = Some(plain.as_str());

    // Without an accepted initial access token: 401 with a Bearer challenge.
    let web = json!({"client_name": "Web", "redirect_uris": ["https://app.example/cb"]}).to_string();
    assert_error(&register(&app, BASE, None, &web).await, StatusCode::UNAUTHORIZED, "invalid_token", "initial access token is required");
    assert_error(&register(&app, BASE, Some("Basic abc"), &web).await, StatusCode::UNAUTHORIZED, "invalid_token", "is required");
    assert_error(&register(&app, BASE, Some("oaz_iat_nope"), &web).await, StatusCode::UNAUTHORIZED, "invalid_token", "initial access token");

    // A confidential web client: the defaults of RFC 7591 §2.
    let r = register(&app, BASE, Some(&format!("bearer {plain}")), &web).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.headers["cache-control"], "no-store");
    let w = r.json();
    assert_eq!(w["client_name"], "Web");
    assert_eq!(w["application_type"], "web");
    assert_eq!(w["grant_types"], json!(["authorization_code"]));
    assert_eq!(w["response_types"], json!(["code"]));
    assert_eq!(w["token_endpoint_auth_method"], "client_secret_basic");
    assert_eq!(w["scope"], "");
    assert!(w["client_secret"].as_str().unwrap().starts_with("oaz_cs_"));
    assert_eq!(w["client_secret_expires_at"], 0);
    assert!(w["client_id_issued_at"].as_i64().unwrap() > 0);
    assert!(w["registration_access_token"].as_str().unwrap().starts_with("oaz_rat_"));
    let wid = w["client_id"].as_str().unwrap();
    assert_eq!(w["registration_client_uri"], format!("https://{BASE}/oauth/register/{wid}"));
    // It is an app of the token's project, shown in the console.
    let (s, a) = call(&app, Method::GET, BASE, &format!("/api/v1/apps/{wid}"), su, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!((a["project_id"].as_str(), a["app_type"].as_str()), (Some(pid.as_str()), Some("web")));
    // Audited as the initial access token's work.
    let (actor, cred, data): (String, String, Value) =
        sqlx::query_as("SELECT actor_type, actor_cred_id, data FROM audit_events WHERE event_type = 'app.created' AND resource_id = $1")
            .bind(wid)
            .fetch_one(&state.db)
            .await
            .unwrap();
    assert_eq!((actor.as_str(), cred.as_str()), ("anonymous", t["id"].as_str().unwrap()));
    assert_eq!(data["project_id"], pid.as_str());

    // A service: client credentials, with a secret posted in the form.
    let svc = json!({"client_name": "Svc", "grant_types": ["client_credentials"], "token_endpoint_auth_method": "client_secret_post", "scope": "read write", "response_types": []});
    let r = register(&app, BASE, iat, &svc.to_string()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    let svc = r.json();
    assert_eq!(svc["response_types"], json!([]));
    assert_eq!(svc["scope"], "read write");
    let (sid, secret) = (svc["client_id"].as_str().unwrap(), svc["client_secret"].as_str().unwrap());
    let (_, a) = call(&app, Method::GET, BASE, &format!("/api/v1/apps/{sid}"), su, None).await;
    assert_eq!(a["app_type"], "service");
    let tok = raw(
        &app,
        Method::POST,
        "/oauth/token",
        &[("content-type", FORM.into())],
        Some(enc(&[("grant_type", "client_credentials"), ("client_id", sid), ("client_secret", secret), ("scope", "read")])),
    )
    .await;
    assert_eq!(tok.status, StatusCode::OK, "{}", String::from_utf8_lossy(&tok.body));
    assert_eq!(tok.json()["scope"], "read");

    // Public clients: a single-page app, a native app, a device.
    let key = oauthz_oidc::pq::PqSigningKey::generate(oauthz_oidc::pq::PqAlg::MlDsa65).unwrap().public_jwk().clone();
    for (body, kind) in [
        (
            json!({"redirect_uris": ["https://spa.example/cb"], "token_endpoint_auth_method": "none", "grant_types": ["authorization_code", "refresh_token"]}),
            "spa",
        ),
        (json!({"application_type": "native", "redirect_uris": ["com.example.app:/cb"], "token_endpoint_auth_method": "none"}), "native"),
        (json!({"grant_types": ["urn:ietf:params:oauth:grant-type:device_code"], "token_endpoint_auth_method": "none"}), "device"),
    ] {
        let r = register(&app, BASE, iat, &body.to_string()).await;
        assert_eq!(r.status, StatusCode::CREATED, "{body}: {}", String::from_utf8_lossy(&r.body));
        let c = r.json();
        assert!(c.get("client_secret").is_none(), "{c}");
        assert_eq!(c["client_name"], "Registered client");
        assert_eq!(c["application_type"], if kind == "native" { "native" } else { "web" });
        let (_, a) = call(&app, Method::GET, BASE, &format!("/api/v1/apps/{}", c["client_id"].as_str().unwrap()), su, None).await;
        assert_eq!(a["app_type"], kind, "{body}");
    }
    // Every stored field comes back; unknown metadata is ignored.
    let full = json!({
        "client_name": "Keys", "redirect_uris": ["https://k.example/cb"], "post_logout_redirect_uris": ["https://k.example/out"],
        "token_endpoint_auth_method": "private_key_jwt", "jwks": {"keys": [key]}, "scope": "openid profile",
        "backchannel_logout_uri": "https://k.example/bc", "frontchannel_logout_uri": "https://k.example/fc",
        "logo_uri": "https://k.example/logo.png", "contacts": ["ops@k.example"], "response_types": ["code"],
    });
    let r = register(&app, BASE, iat, &full.to_string()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    let k = r.json();
    for f in ["post_logout_redirect_uris", "jwks", "backchannel_logout_uri", "frontchannel_logout_uri", "token_endpoint_auth_method"] {
        assert_eq!(k[f], full[f], "{f}");
    }
    assert_eq!(k["scope"], "openid profile");
    assert!(k.get("logo_uri").is_none());

    // Refused metadata: RFC 7591 §3.2.2 errors.
    let meta = "invalid_client_metadata";
    for (body, code, why) in [
        ("not json".to_owned(), meta, "must be a JSON object"),
        ("[]".to_owned(), meta, "must be a JSON object"),
        (json!({"software_statement": "eyJ"}).to_string(), meta, "software statements"),
        (json!({"jwks_uri": "https://k.example/jwks"}).to_string(), meta, "jwks_uri is not supported"),
        (json!({"redirect_uris": ["https://a.example/cb"], "response_types": ["token"]}).to_string(), meta, "response_types"),
        (json!({"redirect_uris": ["https://a.example/cb"], "response_types": []}).to_string(), meta, "response_types"),
        (json!({"grant_types": ["client_credentials"], "response_types": ["code"]}).to_string(), meta, "response_types"),
        (json!({"application_type": "native", "redirect_uris": ["com.example.app:/cb"]}).to_string(), meta, "native applications are public"),
        (json!({"application_type": "desktop"}).to_string(), meta, "unknown application_type"),
        (json!({"redirect_uris": ["http://a.example/cb"]}).to_string(), "invalid_redirect_uri", "http is only allowed"),
        (json!({"redirect_uris": ["https://a.example/cb"], "post_logout_redirect_uris": ["myapp:/x"]}).to_string(), meta, "post_logout_redirect_uris"),
        (
            json!({"redirect_uris": ["https://a.example/cb"], "backchannel_logout_uri": "http://a.example/bc"}).to_string(),
            meta,
            "backchannel_logout_uri must be",
        ),
        (json!({"redirect_uris": ["https://a.example/cb"], "frontchannel_logout_uri": "fc"}).to_string(), meta, "frontchannel_logout_uri must be"),
        (json!({"redirect_uris": ["https://a.example/cb"], "scope": "a\\b"}).to_string(), meta, "invalid scope token"),
        (json!({"redirect_uris": ["https://a.example/cb"], "scope": "openid oauthz:api"}).to_string(), meta, "oauthz:api scope cannot be registered"),
        // The store's own rules, as in the console.
        (json!({"client_name": "x"}).to_string(), meta, "requires at least one redirect URI"),
        (json!({"grant_types": ["client_credentials"], "token_endpoint_auth_method": "none"}).to_string(), meta, "requires a confidential client"),
        (json!({"redirect_uris": ["https://a.example/cb"], "token_endpoint_auth_method": "private_key_jwt"}).to_string(), meta, "requires jwks"),
        (json!({"redirect_uris": ["https://a.example/cb"], "client_name": "n".repeat(201)}).to_string(), meta, "name must be"),
    ] {
        assert_error(&register(&app, BASE, iat, &body).await, StatusCode::BAD_REQUEST, code, why);
    }
}

#[tokio::test]
async fn initial_access_tokens_expire_run_out_and_stay_in_their_tenant() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let (_, o) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "alpha", "name": "Alpha"}))).await;
    let (_, p) = call(&app, Method::POST, BASE, "/api/v1/projects", su, Some(json!({"org_id": o["id"], "slug": "p", "name": "P"}))).await;
    let tokens = format!("/api/v1/projects/{}/registration-tokens", p["id"].as_str().unwrap());
    let ok = json!({"redirect_uris": ["https://app.example/cb"]}).to_string();
    let bad = json!({"redirect_uris": ["ftp:/x"]}).to_string();

    // One use: a refused registration does not spend it; a successful one does.
    let (_, once) = call(&app, Method::POST, BASE, &tokens, su, Some(json!({"name": "once", "max_uses": 1}))).await;
    let once_tok = once["token"].as_str().unwrap();
    assert_eq!(register(&app, BASE, Some(once_tok), &bad).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(register(&app, BASE, Some(once_tok), &ok).await.status, StatusCode::CREATED);
    assert_error(&register(&app, BASE, Some(once_tok), &ok).await, StatusCode::UNAUTHORIZED, "invalid_token", "used up");
    let (_, l) = call(&app, Method::GET, BASE, &tokens, su, None).await;
    assert_eq!(l["registration_tokens"][0]["uses"], 1);
    assert!(l["registration_tokens"][0]["last_used_at"].is_string());

    // Expired.
    let (_, old) = call(&app, Method::POST, BASE, &tokens, su, Some(json!({"name": "old", "expires_in": 60}))).await;
    sqlx::query("UPDATE registration_tokens SET expires_at = now() - interval '1 second' WHERE id = $1")
        .bind(old["id"].as_str().unwrap())
        .execute(&state.db)
        .await
        .unwrap();
    assert_eq!(register(&app, BASE, old["token"].as_str(), &ok).await.status, StatusCode::UNAUTHORIZED);

    // Revoked: apps it registered stay.
    let (_, rev) = call(&app, Method::POST, BASE, &tokens, su, Some(json!({"name": "rev"}))).await;
    let r = register(&app, BASE, rev["token"].as_str(), &ok).await;
    let kept = r.json()["client_id"].as_str().unwrap().to_owned();
    call(&app, Method::DELETE, BASE, &format!("/api/v1/registration-tokens/{}", rev["id"].as_str().unwrap()), su, None).await;
    assert_eq!(register(&app, BASE, rev["token"].as_str(), &ok).await.status, StatusCode::UNAUTHORIZED);
    let (s, _) = call(&app, Method::GET, BASE, &format!("/api/v1/apps/{kept}"), su, None).await;
    assert_eq!(s, StatusCode::OK);

    // Another tenant's host does not accept this tenant's token, nor its
    // registration access tokens.
    let (_, other) = call(&app, Method::POST, BASE, "/api/v1/system/tenants", su, Some(json!({"slug": "acme", "name": "Acme"}))).await;
    let acme = "acme.auth.example.com";
    let (_, live) = call(&app, Method::POST, BASE, &tokens, su, Some(json!({"name": "live"}))).await;
    assert_eq!(register(&app, acme, live["token"].as_str(), &ok).await.status, StatusCode::UNAUTHORIZED);
    let c = register(&app, BASE, live["token"].as_str(), &ok).await.json();
    let path = format!("/oauth/register/{}", c["client_id"].as_str().unwrap());
    let r = manage(&app, acme, Method::GET, &path, &rat(c["registration_access_token"].as_str().unwrap()), None).await;
    assert_error(&r, StatusCode::UNAUTHORIZED, "invalid_token", "invalid registration access token");
    assert!(other["admin"]["token"].is_string());

    // A storage failure is the server's: the use is given back.
    let (_, db) = call(&app, Method::POST, BASE, &tokens, su, Some(json!({"name": "db", "max_uses": 1}))).await;
    sqlx::query("ALTER TABLE relation_tuples RENAME TO relation_tuples_gone").execute(&state.db).await.unwrap();
    let r = register(&app, BASE, db["token"].as_str(), &ok).await;
    sqlx::query("ALTER TABLE relation_tuples_gone RENAME TO relation_tuples").execute(&state.db).await.unwrap();
    assert_error(&r, StatusCode::INTERNAL_SERVER_ERROR, "server_error", "internal error");
    assert_eq!(register(&app, BASE, db["token"].as_str(), &ok).await.status, StatusCode::CREATED);
    sqlx::query("ALTER TABLE registration_tokens RENAME TO registration_tokens_gone").execute(&state.db).await.unwrap();
    let r = register(&app, BASE, db["token"].as_str(), &ok).await;
    sqlx::query("ALTER TABLE registration_tokens_gone RENAME TO registration_tokens").execute(&state.db).await.unwrap();
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn registered_clients_are_managed_with_their_registration_access_token() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let (_, o) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "alpha", "name": "Alpha"}))).await;
    let (_, p) = call(&app, Method::POST, BASE, "/api/v1/projects", su, Some(json!({"org_id": o["id"], "slug": "p", "name": "P"}))).await;
    let pid = p["id"].as_str().unwrap();
    let (_, t) = call(&app, Method::POST, BASE, &format!("/api/v1/projects/{pid}/registration-tokens"), su, Some(json!({"name": "t"}))).await;
    let iat = t["token"].as_str();
    let c = register(&app, BASE, iat, &json!({"client_name": "Web", "redirect_uris": ["https://app.example/cb"]}).to_string()).await.json();
    let (id, secret, token) = (c["client_id"].as_str().unwrap(), c["client_secret"].as_str().unwrap(), c["registration_access_token"].as_str().unwrap());
    let path = format!("/oauth/register/{id}");
    let h = rat(token);

    // Read.
    let r = manage(&app, BASE, Method::GET, &path, &h, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let read = r.json();
    assert_eq!(read["client_name"], "Web");
    assert_eq!(read["registration_client_uri"], c["registration_client_uri"]);
    assert!(read.get("client_secret").is_none() && read.get("registration_access_token").is_none());

    // Refused alike: no token, a wrong one, an unknown or console client.
    let (_, console) = call(
        &app,
        Method::POST,
        BASE,
        &format!("/api/v1/projects/{pid}/apps"),
        su,
        Some(json!({"name": "C", "app_type": "spa", "redirect_uris": ["https://c.example/cb"]})),
    )
    .await;
    for (p, hdr, why) in [
        (path.clone(), vec![], "registration access token is required"),
        (path.clone(), rat("oaz_rat_wrong"), "invalid registration access token"),
        ("/oauth/register/not-an-id".to_owned(), h.clone(), "invalid registration access token"),
        (format!("/oauth/register/{}", oauthz_zid::AppId::generate()), h.clone(), "invalid registration access token"),
        (format!("/oauth/register/{}", console["id"].as_str().unwrap()), h.clone(), "invalid registration access token"),
    ] {
        for m in [Method::GET, Method::PUT, Method::DELETE] {
            assert_error(&manage(&app, BASE, m.clone(), &p, &hdr, Some("{}")).await, StatusCode::UNAUTHORIZED, "invalid_token", why);
        }
    }

    // Replace: the whole metadata, with the client's id and, if given, its secret.
    let put = |body: Value| {
        let (app, path, h) = (app.clone(), path.clone(), h.clone());
        async move { manage(&app, BASE, Method::PUT, &path, &h, Some(&body.to_string())).await }
    };
    for (body, why) in [
        (json!({"redirect_uris": ["https://app.example/cb"]}), "client_id must be"),
        (json!({"client_id": "other", "redirect_uris": ["https://app.example/cb"]}), "client_id must be"),
        (json!({"client_id": id, "client_secret": "wrong", "redirect_uris": ["https://app.example/cb"]}), "client_secret does not match"),
        (json!({"client_id": id, "token_endpoint_auth_method": "none", "redirect_uris": ["https://app.example/cb"]}), "cannot change"),
        (json!({"client_id": id, "redirect_uris": ["http://app.example/cb"]}), "http is only allowed"),
        (json!({"client_id": id, "redirect_uris": [], "grant_types": ["authorization_code"]}), "requires at least one redirect URI"),
    ] {
        let r = put(body.clone()).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{body}: {}", String::from_utf8_lossy(&r.body));
        assert!(r.json()["error_description"].as_str().unwrap().contains(why), "{body}: {}", String::from_utf8_lossy(&r.body));
    }
    assert_eq!(manage(&app, BASE, Method::PUT, &path, &h, Some("nope")).await.status, StatusCode::BAD_REQUEST);
    let r = put(json!({
        "client_id": id, "client_secret": secret, "client_name": "Renamed", "redirect_uris": ["https://app.example/cb2"],
        "grant_types": ["authorization_code", "refresh_token", "client_credentials"], "scope": "read",
        "backchannel_logout_uri": "https://app.example/bc",
    }))
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let u = r.json();
    assert_eq!(u["client_name"], "Renamed");
    assert_eq!(u["redirect_uris"], json!(["https://app.example/cb2"]));
    assert_eq!(u["scope"], "read");
    assert_eq!(u["backchannel_logout_uri"], "https://app.example/bc");
    assert!(u.get("client_secret").is_none());
    // Omitted fields reset; the secret still works.
    let r = put(json!({"client_id": id, "redirect_uris": ["https://app.example/cb2"]})).await;
    let u = r.json();
    assert_eq!((u["client_name"].as_str(), u["scope"].as_str()), (Some("Registered client"), Some("")));
    assert!(u.get("backchannel_logout_uri").is_none(), "{u}");
    let (actor, actor_id): (String, String) =
        sqlx::query_as("SELECT actor_type, actor_id FROM audit_events WHERE event_type = 'app.updated' AND resource_id = $1 ORDER BY seq DESC LIMIT 1")
            .bind(id)
            .fetch_one(&state.db)
            .await
            .unwrap();
    assert_eq!((actor.as_str(), actor_id.as_str()), ("app", id));
    // A confidential client may turn into a service (and back); its type
    // in the console stays as registered.
    let r = put(json!({"client_id": id, "grant_types": ["client_credentials"], "response_types": []})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));

    // A public client cannot become native.
    let spa = register(&app, BASE, iat, &json!({"redirect_uris": ["https://s.example/cb"], "token_endpoint_auth_method": "none"}).to_string()).await.json();
    let r = manage(
        &app,
        BASE,
        Method::PUT,
        &format!("/oauth/register/{}", spa["client_id"].as_str().unwrap()),
        &rat(spa["registration_access_token"].as_str().unwrap()),
        Some(&json!({"client_id": spa["client_id"], "application_type": "native", "token_endpoint_auth_method": "none", "redirect_uris": ["com.example.app:/cb"]}).to_string()),
    )
    .await;
    assert_error(&r, StatusCode::BAD_REQUEST, "invalid_client_metadata", "cannot change");
    // A secret given to a public client never matches.
    let r = manage(
        &app,
        BASE,
        Method::PUT,
        &format!("/oauth/register/{}", spa["client_id"].as_str().unwrap()),
        &rat(spa["registration_access_token"].as_str().unwrap()),
        Some(
            &json!({"client_id": spa["client_id"], "client_secret": "x", "token_endpoint_auth_method": "none", "redirect_uris": ["https://s.example/cb"]})
                .to_string(),
        ),
    )
    .await;
    assert_error(&r, StatusCode::BAD_REQUEST, "invalid_client_metadata", "client_secret does not match");

    // Storage failures are the server's.
    sqlx::query("ALTER TABLE apps RENAME TO apps_gone").execute(&state.db).await.unwrap();
    let r = manage(&app, BASE, Method::GET, &path, &h, None).await;
    sqlx::query("ALTER TABLE apps_gone RENAME TO apps").execute(&state.db).await.unwrap();
    assert_error(&r, StatusCode::INTERNAL_SERVER_ERROR, "server_error", "internal error");
    sqlx::query("ALTER TABLE relation_tuples RENAME TO relation_tuples_gone").execute(&state.db).await.unwrap();
    let r = manage(&app, BASE, Method::DELETE, &path, &h, None).await;
    sqlx::query("ALTER TABLE relation_tuples_gone RENAME TO relation_tuples").execute(&state.db).await.unwrap();
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);

    // Delete: the client is gone, and so is its token's reach.
    let r = manage(&app, BASE, Method::DELETE, &path, &h, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(manage(&app, BASE, Method::GET, &path, &h, None).await.status, StatusCode::UNAUTHORIZED);
    let (s, _) = call(&app, Method::GET, BASE, &format!("/api/v1/apps/{id}"), su, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}
