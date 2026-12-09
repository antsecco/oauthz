//! Signed request objects (JAR, RFC 9101; `oauth/jar.rs`): by value at the
//! authorization endpoint and pushed to `/oauth/par`, the refusals of each,
//! and apps that require them.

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

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn urlencoding(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// The claims of a valid request object of `client_id`.
fn claims(client_id: &str) -> Value {
    let now = now();
    json!({
        "iss": client_id, "client_id": client_id, "aud": format!("https://{BASE}"), "iat": now, "exp": now + 300,
        "response_type": "code", "redirect_uri": "https://app.example/cb", "scope": "openid profile", "state": "signed",
        "code_challenge": CHALLENGE, "code_challenge_method": "S256", "max_age": 3600,
    })
}

fn sign(key: &PqSigningKey, claims: &Value) -> String {
    oauthz_oidc::proof::sign_with_header(key, &json!({"alg": key.alg.as_str(), "kid": key.kid, "typ": "oauth-authz-req+jwt"}), claims).unwrap()
}

/// The error code shown on the authorization endpoint's error page.
fn page_error(r: &Raw) -> String {
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&r.body));
    let body = String::from_utf8_lossy(&r.body);
    body.split("<code>").nth(1).and_then(|s| s.split("</code>").next()).unwrap_or_default().to_owned()
}

#[tokio::test]
async fn signed_request_objects() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = |m: Method, path: String, body: Option<Value>| {
        let (app, tok) = (app.clone(), super_token.clone());
        async move { call(&app, m, BASE, &path, Some(&tok), body).await }
    };
    su(Method::POST, "/api/v1/users".into(), Some(json!({"username": "alice", "email": "alice@example.com", "password": "alice's long password"}))).await;
    let (_, o) = su(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "alpha", "name": "Alpha"}))).await;
    let (_, p) = su(Method::POST, "/api/v1/projects".into(), Some(json!({"org_id": o["id"], "slug": "p", "name": "P"}))).await;
    let apps = format!("/api/v1/projects/{}/apps", p["id"].as_str().unwrap());
    let key = PqSigningKey::generate(PqAlg::MlDsa65).unwrap();
    // Keys for request objects need no private_key_jwt: this client uses a secret.
    let (s, signer) = su(
        Method::POST,
        apps.clone(),
        Some(json!({"name": "Signer", "app_type": "web", "redirect_uris": ["https://app.example/cb"], "jwks": {"keys": [key.public_jwk()]}})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{signer}");
    assert_eq!(signer["require_signed_request_object"], false);
    let (cid, secret) = (signer["client_id"].as_str().unwrap().to_owned(), signer["client_secret"].as_str().unwrap().to_owned());
    let (_, keyless) = su(Method::POST, apps.clone(), Some(json!({"name": "Keyless", "app_type": "web", "redirect_uris": ["https://app.example/cb"]}))).await;
    let keyless = keyless["client_id"].as_str().unwrap().to_owned();

    // Discovery advertises request objects by value (and pushed), signed with ML-DSA.
    let (_, d) = get(&app, BASE, "/.well-known/openid-configuration").await;
    assert_eq!(d["request_parameter_supported"], true);
    assert_eq!(d["request_object_signing_alg_values_supported"], json!(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]));
    assert_eq!(d["request_uri_parameter_supported"], false, "never fetched by reference");

    let session = browser_sign_in(&app, BASE, "alice", "alice's long password").await;
    let by_value = |client: &str, jwt: &str, extra: &str| {
        let (app, session) = (app.clone(), session.clone());
        let path = format!("/oauth/authorize?client_id={}&request={jwt}{extra}", urlencoding(client));
        async move { raw(&app, Method::GET, &path, &[("cookie", session)], None).await }
    };

    // --- By value ----------------------------------------------------------
    // Only the object's parameters count: the query's state and redirect_uri are ignored.
    let r = by_value(&cid, &sign(&key, &claims(&cid)), "&state=query&redirect_uri=https%3A%2F%2Fevil.example%2F").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    let to = r.location();
    assert_eq!((to.host_str(), query(&to, "state").as_deref()), (Some("app.example"), Some("signed")));
    let code = query(&to, "code").expect("code");
    let t = raw(
        &app,
        Method::POST,
        "/oauth/token",
        &[("content-type", FORM.into()), basic(&cid, &secret)],
        Some(enc(&[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)])),
    )
    .await;
    assert_eq!(t.status, StatusCode::OK, "the code redeems: {}", String::from_utf8_lossy(&t.body));
    // Values that are neither strings nor numbers (an OIDC claims request) are ignored.
    let mut c = claims(&cid);
    c["claims"] = json!({"userinfo": {"email": null}});
    assert!(query(&by_value(&cid, &sign(&key, &c), "").await.location(), "code").is_some());
    // Errors in the request the object carries go back to its redirect URI.
    let mut c = claims(&cid);
    c["response_type"] = json!("token");
    let r = by_value(&cid, &sign(&key, &c), "").await;
    assert_eq!(query(&r.location(), "error").as_deref(), Some("unsupported_response_type"));
    assert_eq!(query(&r.location(), "state").as_deref(), Some("signed"));

    // Refusals are shown on the error page: the redirect URI is not trusted yet.
    let jwt = sign(&key, &claims(&cid));
    assert_eq!(page_error(&by_value(&cid, &jwt, "&request_uri=urn%3Ax").await), "invalid_request", "request and request_uri");
    let r = raw(&app, Method::GET, &format!("/oauth/authorize?request={jwt}"), &[], None).await;
    assert_eq!(page_error(&r), "invalid_request", "no client_id");
    assert_eq!(page_error(&by_value("not-a-client", &jwt, "").await), "invalid_request", "unknown client_id");
    assert_eq!(page_error(&by_value(&keyless, &sign(&key, &claims(&keyless)), "").await), "invalid_request_object", "a client without keys");
    let stranger = PqSigningKey::generate(PqAlg::MlDsa65).unwrap();
    let forged = oauthz_oidc::proof::sign_with_header(&stranger, &json!({"alg": "ML-DSA-65", "kid": key.kid}), &claims(&cid)).unwrap();
    assert_eq!(page_error(&by_value(&cid, &forged, "").await), "invalid_request_object", "another key");
    assert_eq!(page_error(&by_value(&keyless, &jwt, "").await), "invalid_request_object", "another client's object");
    let none = format!("eyJhbGciOiJub25lIn0.{}.", jwt.split('.').nth(1).unwrap());
    assert_eq!(page_error(&by_value(&cid, &none, "").await), "invalid_request_object", "unsigned");
    let mut c = claims(&cid);
    c["aud"] = json!("https://elsewhere.example");
    assert_eq!(page_error(&by_value(&cid, &sign(&key, &c), "").await), "invalid_request_object", "another audience");
    let mut c = claims(&cid);
    c["exp"] = json!(now() - 60);
    assert_eq!(page_error(&by_value(&cid, &sign(&key, &c), "").await), "invalid_request_object", "expired");
    // An authorization parameter of the wrong type is refused, not dropped:
    // dropping it would skip the re-authentication these ask for.
    for (k, v) in [("prompt", json!(["login"])), ("max_age", json!(true)), ("scope", json!(null))] {
        let mut c = claims(&cid);
        c[k] = v;
        let r = by_value(&cid, &sign(&key, &c), "").await;
        assert_eq!(page_error(&r), "invalid_request_object", "{k}");
        assert!(String::from_utf8_lossy(&r.body).contains(&format!("{k} must be a string or a number")), "{k}");
    }
    for nested in ["request", "request_uri"] {
        let mut c = claims(&cid);
        c[nested] = json!("x");
        let r = by_value(&cid, &sign(&key, &c), "").await;
        assert_eq!(page_error(&r), "invalid_request_object", "{nested} inside");
        assert!(String::from_utf8_lossy(&r.body).contains("cannot hold"));
    }

    // --- Pushed ------------------------------------------------------------
    let push = |client: &str, secret: &str, pairs: Vec<(&'static str, String)>| {
        let (app, auth) = (app.clone(), basic(client, secret));
        async move {
            let p: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
            raw(&app, Method::POST, "/oauth/par", &[("content-type", FORM.into()), auth], Some(enc(&p))).await
        }
    };
    let take = |client: &str, uri: &str| {
        let (app, session) = (app.clone(), session.clone());
        let path = format!("/oauth/authorize?client_id={}&request_uri={}", urlencoding(client), urlencoding(uri));
        async move { raw(&app, Method::GET, &path, &[("cookie", session)], None).await }
    };
    // Form parameters beside the object are ignored, like the query's.
    let r = push(&cid, &secret, vec![("request", sign(&key, &claims(&cid))), ("state", "form".into()), ("scope", "openid email".into())]).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    let uri = r.json()["request_uri"].as_str().unwrap().to_owned();
    let r = take(&cid, &uri).await;
    assert_eq!(query(&r.location(), "state").as_deref(), Some("signed"), "{}", r.location());
    assert!(query(&r.location(), "code").is_some());
    // The object is checked when pushed.
    let r = push(&cid, &secret, vec![("request", forged.clone())]).await;
    assert_eq!((r.status, r.json()["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_request_object")));
    let mut c = claims(&cid);
    c["redirect_uri"] = json!("https://evil.example/cb");
    assert_eq!(push(&cid, &secret, vec![("request", sign(&key, &c))]).await.json()["error"], "invalid_request", "an unregistered redirect URI");

    // --- Required ----------------------------------------------------------
    let (s, b) = su(Method::PATCH, format!("/api/v1/apps/{keyless}"), Some(json!({"require_signed_request_object": true}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "it needs keys to verify with: {b}");
    let (s, b) = su(
        Method::POST,
        apps.clone(),
        Some(json!({"name": "Strict", "app_type": "web", "redirect_uris": ["https://app.example/cb"], "jwks": {"keys": [key.public_jwk()]}, "require_signed_request_object": true})),
    )
    .await;
    assert_eq!((s, &b["require_signed_request_object"]), (StatusCode::CREATED, &json!(true)), "{b}");
    // A plain pushed request made before the setting, posing as a signed one.
    let r = push(
        &cid,
        &secret,
        vec![
            ("response_type", "code".into()),
            ("redirect_uri", "https://app.example/cb".into()),
            ("code_challenge", CHALLENGE.into()),
            ("code_challenge_method", "S256".into()),
            ("signed", "true".into()),
            ("params", "{}".into()),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let posing = r.json()["request_uri"].as_str().unwrap().to_owned();
    let (s, b) = su(Method::PATCH, format!("/api/v1/apps/{cid}"), Some(json!({"require_signed_request_object": true}))).await;
    assert_eq!((s, &b["require_signed_request_object"]), (StatusCode::OK, &json!(true)), "{b}");
    let error = |r: Raw| query(&r.location(), "error").unwrap_or_else(|| panic!("{} {}", r.status, String::from_utf8_lossy(&r.body)));
    assert_eq!(error(take(&cid, &posing).await), "invalid_request", "a plain pushed request is not signed");
    let plain = format!(
        "/oauth/authorize?response_type=code&client_id={}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&code_challenge={CHALLENGE}&code_challenge_method=S256",
        urlencoding(&cid)
    );
    let r = raw(&app, Method::GET, &plain, &[("cookie", session.clone())], None).await;
    assert_eq!(error(r), "invalid_request", "a plain request");
    let r = push(&cid, &secret, vec![("response_type", "code".into()), ("redirect_uri", "https://app.example/cb".into())]).await;
    assert_eq!(r.json()["error"], "invalid_request", "a plain pushed request");
    assert!(r.json()["error_description"].as_str().unwrap().contains("signed request object"));
    // Signed requests still pass, by value and pushed.
    assert!(query(&by_value(&cid, &sign(&key, &claims(&cid)), "").await.location(), "code").is_some());
    let r = push(&cid, &secret, vec![("request", sign(&key, &claims(&cid)))]).await;
    assert!(query(&take(&cid, r.json()["request_uri"].as_str().unwrap()).await.location(), "code").is_some());
    // With PAR also required, an object by value is not enough.
    su(Method::PATCH, format!("/api/v1/apps/{cid}"), Some(json!({"require_par": true}))).await;
    assert_eq!(error(by_value(&cid, &sign(&key, &claims(&cid)), "").await), "invalid_request");
    let r = push(&cid, &secret, vec![("request", sign(&key, &claims(&cid)))]).await;
    assert!(query(&take(&cid, r.json()["request_uri"].as_str().unwrap()).await.location(), "code").is_some());

    // The setting is audited.
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM audit_events WHERE event_type = 'app.updated' AND data->>'require_signed_request_object' = 'true'")
        .fetch_one(&state.db)
        .await
        .unwrap();
    assert!(n >= 2, "{n}");
}
