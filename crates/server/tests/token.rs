//! Token, introspection and revocation endpoints (`oauth/token.rs`): client
//! authentication mistakes, grants a client may not use, codes and refresh
//! tokens that outlived their session or membership, and storage failures.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";

struct World {
    app: axum::Router,
    su: String,
    org: String,
    web: (String, String),
    other: (String, String),
}

impl World {
    async fn new(app: &axum::Router, su: &str) -> Self {
        let api = |m: Method, path: String, body: Value| {
            let (app, su) = (app.clone(), su.to_owned());
            async move {
                let (s, b) = call(&app, m, BASE, &path, Some(&su), Some(body)).await;
                assert!(s.is_success(), "{path}: {b}");
                b
            }
        };
        let org = api(Method::POST, "/api/v1/orgs".into(), json!({"slug": "corp", "name": "Corp"})).await["id"].as_str().unwrap().to_owned();
        let pid = api(Method::POST, "/api/v1/projects".into(), json!({"org_id": org, "slug": "p", "name": "P"})).await["id"].as_str().unwrap().to_owned();
        let mk = |name: &str, grants: Value| {
            api(
                Method::POST,
                format!("/api/v1/projects/{pid}/apps"),
                json!({"name": name, "app_type": "web", "redirect_uris": ["https://app.example/cb"], "grant_types": grants,
                       "allowed_scopes": ["openid", "email", "offline_access", "orders:read"]}),
            )
        };
        let creds = |a: Value| (a["client_id"].as_str().unwrap().to_owned(), a["client_secret"].as_str().unwrap().to_owned());
        let web = creds(mk("Web", json!(["authorization_code", "refresh_token", "client_credentials", TOKEN_EXCHANGE])).await);
        let other = creds(mk("Other", json!(["authorization_code", "refresh_token"])).await);
        World { app: app.clone(), su: su.to_owned(), org, web, other }
    }

    async fn api(&self, m: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        call(&self.app, m, BASE, path, Some(&self.su), body).await
    }

    async fn member(&self, name: &str) -> String {
        let (s, u) = self
            .api(
                Method::POST,
                "/api/v1/users",
                Some(json!({"username": name, "email": format!("{name}@example.com"), "password": format!("{name}'s long password")})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{u}");
        let id = u["id"].as_str().unwrap().to_owned();
        let (s, _) = self.api(Method::POST, &format!("/api/v1/orgs/{}/members", self.org), Some(json!({"principal_id": id}))).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        id
    }

    /// Signs `name` in through an authorization request of the web app;
    /// returns (code, session cookie).
    async fn code(&self, name: &str) -> (String, String) {
        let url = format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid%20offline_access\
             &state=s&code_challenge={CHALLENGE}&code_challenge_method=S256&org_id={}",
            self.web.0, self.org
        );
        let r = raw(&self.app, Method::GET, &url, &[], None).await;
        let flow = query(&r.location(), "flow").expect("flow");
        let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
        let r = step(&self.app, &flow, &fc, "password", json!({"username": name, "password": format!("{name}'s long password")})).await;
        let to = url::Url::parse(r.json()["redirect_to"].as_str().unwrap_or_else(|| panic!("{}", r.json()))).unwrap();
        (query(&to, "code").expect("code"), session_cookie(&r))
    }

    async fn token(&self, client: &(String, String), pairs: &[(&str, &str)]) -> Raw {
        raw(&self.app, Method::POST, "/oauth/token", &[("content-type", FORM.into()), basic(&client.0, &client.1)], Some(enc(pairs))).await
    }

    async fn redeem(&self, code: &str) -> Raw {
        self.token(&self.web, &[("grant_type", "authorization_code"), ("code", code), ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)])
            .await
    }

    async fn post(&self, path: &str, headers: &[(&str, String)], pairs: &[(&str, &str)]) -> Raw {
        let mut h = vec![("content-type", FORM.to_owned())];
        h.extend(headers.iter().cloned());
        raw(&self.app, Method::POST, path, &h, Some(enc(pairs))).await
    }
}

fn oauth_error(r: &Raw) -> (StatusCode, String) {
    (r.status, r.json()["error"].as_str().unwrap_or_default().to_owned())
}

/// An unsigned JWT naming `sub`: enough for the endpoint to find the client.
fn assertion(sub: &str) -> String {
    use base64::Engine as _;
    let b = |v: Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string());
    format!("{}.{}.c2ln", b(json!({"alg": "ES256"})), b(json!({"sub": sub})))
}

#[tokio::test]
async fn client_authentication_and_grants() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World::new(&app, &super_token).await;
    let (web, _) = w.web.clone();

    // A client id of the right form that names no client.
    let ghost = oauthz_zid::AppId::generate().to_string();
    let r = w.token(&(ghost.clone(), "secret".into()), &[("grant_type", "client_credentials")]).await;
    assert_eq!(oauth_error(&r), (StatusCode::UNAUTHORIZED, "invalid_client".into()), "basic");
    let jwt_bearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    let r = w
        .post("/oauth/token", &[], &[("grant_type", "client_credentials"), ("client_assertion", &assertion(&ghost)), ("client_assertion_type", jwt_bearer)])
        .await;
    assert_eq!(oauth_error(&r), (StatusCode::UNAUTHORIZED, "invalid_client".into()), "assertion");

    // Basic credentials for one client, client_id for another.
    let r = w.post("/oauth/token", &[basic(&w.web.0, &w.web.1)], &[("grant_type", "client_credentials"), ("client_id", &w.other.0)]).await;
    assert_eq!(oauth_error(&r), (StatusCode::UNAUTHORIZED, "invalid_client".into()));
    // Assertions: of the registered type, for the client named, by a
    // client registered for them.
    let a = assertion(&web);
    let r = w.post("/oauth/token", &[], &[("grant_type", "client_credentials"), ("client_assertion", &a), ("client_assertion_type", "jwt")]).await;
    assert_eq!(oauth_error(&r), (StatusCode::UNAUTHORIZED, "invalid_client".into()));
    let r = w
        .post(
            "/oauth/token",
            &[],
            &[("grant_type", "client_credentials"), ("client_assertion", &a), ("client_assertion_type", jwt_bearer), ("client_id", &w.other.0)],
        )
        .await;
    assert_eq!(oauth_error(&r), (StatusCode::UNAUTHORIZED, "invalid_client".into()));
    let r = w.post("/oauth/token", &[], &[("grant_type", "client_credentials"), ("client_assertion", &a), ("client_assertion_type", jwt_bearer)]).await;
    assert_eq!(oauth_error(&r), (StatusCode::UNAUTHORIZED, "invalid_client".into()), "the web app uses a secret");

    // Grants: unknown to the server, or not registered for the client.
    let r = w.token(&w.web, &[("grant_type", "password"), ("username", "a"), ("password", "b")]).await;
    assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "unsupported_grant_type".into()));
    let r = w.token(&w.other, &[("grant_type", "client_credentials")]).await;
    assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "unauthorized_client".into()));

    // Client credentials for a registered resource only.
    let r = w.token(&w.web, &[("grant_type", "client_credentials"), ("scope", "orders:read"), ("resource", "https://api.example/")]).await;
    assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "invalid_target".into()));
    let r = w.token(&w.web, &[("grant_type", "client_credentials"), ("scope", "orders:read openid")]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let cc = r.json();
    assert_eq!(cc["scope"], "orders:read", "no OIDC scopes without a user: {cc}");
    let access = cc["access_token"].as_str().unwrap().to_owned();

    // Introspection and revocation: client authentication and the token
    // parameter are required.
    for path in ["/oauth/introspect", "/oauth/revoke"] {
        let r = w.post(path, &[basic(&w.web.0, "wrong")], &[("token", &access)]).await;
        assert_eq!(oauth_error(&r), (StatusCode::UNAUTHORIZED, "invalid_client".into()), "{path}");
        let r = w.post(path, &[basic(&w.web.0, &w.web.1)], &[]).await;
        assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "invalid_request".into()), "{path}");
    }
    let r = w.post("/oauth/introspect", &[basic(&w.web.0, &w.web.1)], &[("token", &access)]).await;
    assert_eq!((r.json()["active"].as_bool(), r.json()["token_type"].as_str()), (Some(true), Some("Bearer")), "{}", r.json());
    // Revoking something that is no token is fine (RFC 7009 §2.2).
    let r = w.post("/oauth/revoke", &[basic(&w.web.0, &w.web.1)], &[("token", "not-a-token")]).await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn codes_and_refresh_tokens_outlive_nothing() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World::new(&app, &super_token).await;
    let alice = w.member("alice").await;
    let bob = w.member("bob").await;

    // A code whose session ended before it was redeemed.
    let (code, cookie) = w.code("alice").await;
    let r = raw(&app, Method::POST, "/login/logout", &[("cookie", cookie), ("x-oauthz-csrf", "1".into())], None).await;
    assert!(r.status.is_success() || r.status.is_redirection());
    let r = w.redeem(&code).await;
    assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "invalid_grant".into()));
    assert!(r.json()["error_description"].as_str().unwrap().contains("session has ended"), "{}", r.json());

    // A code for an org its user has since left.
    let (code, _) = w.code("bob").await;
    let (s, _) = w.api(Method::DELETE, &format!("/api/v1/orgs/{}/members/{bob}", w.org), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let r = w.redeem(&code).await;
    assert!(r.json()["error_description"].as_str().unwrap().contains("no longer a member"), "{}", r.json());

    // A code whose user was disabled behind the session's back.
    let (code, _) = w.code("alice").await;
    sqlx::query("UPDATE users SET state = 'disabled' WHERE id = $1").bind(&alice).execute(&state.db).await.unwrap();
    let r = w.redeem(&code).await;
    sqlx::query("UPDATE users SET state = 'active' WHERE id = $1").bind(&alice).execute(&state.db).await.unwrap();
    assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "invalid_grant".into()));
    assert!(r.json()["error_description"].as_str().unwrap().contains("no longer active"), "{}", r.json());

    // Refresh tokens: introspected only by their client, unknown ones are
    // nothing, and refreshing without `scope` keeps the grant.
    let (code, _) = w.code("alice").await;
    let t = w.redeem(&code).await.json();
    let rt = t["refresh_token"].as_str().unwrap_or_else(|| panic!("{t}")).to_owned();
    let r = w.post("/oauth/introspect", &[basic(&w.web.0, &w.web.1)], &[("token", &rt)]).await.json();
    assert_eq!((r["active"].as_bool(), r["token_type"].as_str(), r["sub"].as_str()), (Some(true), Some("refresh_token"), Some(alice.as_str())), "{r}");
    let r = w.post("/oauth/introspect", &[basic(&w.other.0, &w.other.1)], &[("token", &rt)]).await.json();
    assert_eq!(r["active"], false, "another client's refresh token");
    let unknown = format!("{}AAAA", &rt[..rt.len() - 4]);
    let r = w.post("/oauth/introspect", &[basic(&w.web.0, &w.web.1)], &[("token", &unknown)]).await.json();
    assert_eq!(r["active"], false);
    let r = w.token(&w.web, &[("grant_type", "refresh_token"), ("refresh_token", &unknown)]).await;
    assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "invalid_grant".into()));
    let r = w.token(&w.web, &[("grant_type", "refresh_token"), ("refresh_token", &rt)]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let rt = r.json()["refresh_token"].as_str().unwrap().to_owned();
    // Another client can't revoke it; its own client can.
    let r = w.post("/oauth/revoke", &[basic(&w.other.0, &w.other.1)], &[("token", &rt)]).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = w.post("/oauth/introspect", &[basic(&w.web.0, &w.web.1)], &[("token", &rt)]).await.json();
    assert_eq!(r["active"], true, "still live after another client's revocation");
    let r = w.post("/oauth/revoke", &[basic(&w.web.0, &w.web.1)], &[("token", &rt)]).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = w.post("/oauth/introspect", &[basic(&w.web.0, &w.web.1)], &[("token", &rt)]).await.json();
    assert_eq!(r["active"], false, "revoked by its client");
    let r = w.token(&w.web, &[("grant_type", "refresh_token"), ("refresh_token", "not-a-refresh-token")]).await;
    assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "invalid_grant".into()));

    // A refresh token whose user no longer exists.
    let (code, _) = w.code("alice").await;
    let orphan = w.redeem(&code).await.json()["refresh_token"].as_str().unwrap().to_owned();
    sqlx::query("UPDATE refresh_tokens SET subject_id = $1 WHERE subject_id = $2")
        .bind(oauthz_zid::UserId::generate().to_string())
        .bind(&alice)
        .execute(&state.db)
        .await
        .unwrap();
    let r = w.token(&w.web, &[("grant_type", "refresh_token"), ("refresh_token", &orphan)]).await;
    assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "invalid_grant".into()), "{}", r.json());

    // Storage failures are server errors, never a token.
    sqlx::query("ALTER TABLE refresh_tokens RENAME TO refresh_tokens_gone").execute(&state.db).await.unwrap();
    let r = w.token(&w.web, &[("grant_type", "refresh_token"), ("refresh_token", &rt)]).await;
    assert_eq!(oauth_error(&r), (StatusCode::INTERNAL_SERVER_ERROR, "server_error".into()));
    let r = w.post("/oauth/revoke", &[basic(&w.web.0, &w.web.1)], &[("token", &rt)]).await;
    assert_eq!(oauth_error(&r), (StatusCode::INTERNAL_SERVER_ERROR, "server_error".into()));
    let r = w.post("/oauth/introspect", &[basic(&w.web.0, &w.web.1)], &[("token", &rt)]).await.json();
    assert_eq!(r["active"], false);
    sqlx::query("ALTER TABLE refresh_tokens_gone RENAME TO refresh_tokens").execute(&state.db).await.unwrap();
}

#[tokio::test]
async fn storage_failures_are_server_errors() {
    use base64::Engine as _;
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World::new(&app, &super_token).await;
    let r = w.token(&w.web, &[("grant_type", "client_credentials"), ("scope", "orders:read")]).await;
    let access = r.json()["access_token"].as_str().unwrap_or_else(|| panic!("{}", r.json())).to_owned();

    // A user who can't be looked up is a server error, not an inactive user.
    w.member("alice").await;
    let (code, _) = w.code("alice").await;
    let t = w.redeem(&code).await.json();
    let rt = t["refresh_token"].as_str().unwrap_or_else(|| panic!("{t}")).to_owned();
    let (code, _) = w.code("alice").await;
    sqlx::query("ALTER TABLE users RENAME TO users_gone").execute(&state.db).await.unwrap();
    let r = w.redeem(&code).await;
    assert_eq!(oauth_error(&r), (StatusCode::INTERNAL_SERVER_ERROR, "server_error".into()), "code");
    let r = w.token(&w.web, &[("grant_type", "refresh_token"), ("refresh_token", &rt)]).await;
    assert_eq!(oauth_error(&r), (StatusCode::INTERNAL_SERVER_ERROR, "server_error".into()), "refresh");
    sqlx::query("ALTER TABLE users_gone RENAME TO users").execute(&state.db).await.unwrap();
    let r = w.token(&w.web, &[("grant_type", "refresh_token"), ("refresh_token", &rt)]).await;
    assert_eq!(r.status, StatusCode::OK, "the failed attempt changed nothing: {}", String::from_utf8_lossy(&r.body));

    // A client that can't be looked up is a server error, not a bad client.
    sqlx::query("ALTER TABLE apps RENAME TO apps_gone").execute(&state.db).await.unwrap();
    for path in ["/oauth/token", "/oauth/introspect", "/oauth/revoke"] {
        let r = w.post(path, &[basic(&w.web.0, &w.web.1)], &[("grant_type", "client_credentials"), ("token", &access)]).await;
        assert_eq!(oauth_error(&r), (StatusCode::INTERNAL_SERVER_ERROR, "server_error".into()), "{path}");
    }
    let r = w
        .post(
            "/oauth/token",
            &[],
            &[
                ("grant_type", "client_credentials"),
                ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
                ("client_assertion", &assertion(&w.web.0)),
            ],
        )
        .await;
    assert_eq!(oauth_error(&r), (StatusCode::INTERNAL_SERVER_ERROR, "server_error".into()), "assertion");
    sqlx::query("ALTER TABLE apps_gone RENAME TO apps").execute(&state.db).await.unwrap();

    // Revoking an access token whose keys can't be loaded fails, and leaves
    // nothing revoked, rather than answering 200 for a token it never checked. A kid
    // no cached key has forces a fresh load.
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let (head, rest) = access.split_once('.').unwrap();
    let mut header: Value = serde_json::from_slice(&b64.decode(head).unwrap()).unwrap();
    header["kid"] = json!("not-a-key");
    let unknown_kid = format!("{}.{rest}", b64.encode(header.to_string()));
    sqlx::query("ALTER TABLE signing_keys RENAME TO signing_keys_gone").execute(&state.db).await.unwrap();
    let r = w.post("/oauth/revoke", &[basic(&w.web.0, &w.web.1)], &[("token", &unknown_kid)]).await;
    assert_eq!(oauth_error(&r), (StatusCode::INTERNAL_SERVER_ERROR, "server_error".into()));
    sqlx::query("ALTER TABLE signing_keys_gone RENAME TO signing_keys").execute(&state.db).await.unwrap();

    // Issuance that can't sign, read the tenant's token lifetimes or store
    // the refresh token is a server error.
    let cc = [("grant_type", "client_credentials"), ("scope", "orders:read")];
    sqlx::query("ALTER TABLE signing_keys RENAME TO signing_keys_gone").execute(&state.db).await.unwrap();
    assert_eq!(oauth_error(&w.token(&w.web, &cc).await), (StatusCode::INTERNAL_SERVER_ERROR, "server_error".into()), "signing key");
    sqlx::query("ALTER TABLE signing_keys_gone RENAME TO signing_keys").execute(&state.db).await.unwrap();
    sqlx::query("ALTER TABLE tenants RENAME COLUMN settings TO settings_gone").execute(&state.db).await.unwrap();
    assert_eq!(oauth_error(&w.token(&w.web, &cc).await), (StatusCode::INTERNAL_SERVER_ERROR, "server_error".into()), "settings");
    sqlx::query("ALTER TABLE tenants RENAME COLUMN settings_gone TO settings").execute(&state.db).await.unwrap();
    let (code, _) = w.code("alice").await;
    sqlx::query("ALTER TABLE refresh_tokens RENAME TO refresh_tokens_gone").execute(&state.db).await.unwrap();
    assert_eq!(oauth_error(&w.redeem(&code).await), (StatusCode::INTERNAL_SERVER_ERROR, "server_error".into()), "refresh token");
    sqlx::query("ALTER TABLE refresh_tokens_gone RENAME TO refresh_tokens").execute(&state.db).await.unwrap();
    assert_eq!(w.token(&w.web, &cc).await.status, StatusCode::OK);
}

#[tokio::test]
async fn token_exchange_refusals() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World::new(&app, &super_token).await;
    w.member("alice").await;
    let (code, _) = w.code("alice").await;
    let at = w.redeem(&code).await.json()["access_token"].as_str().unwrap().to_owned();
    let exchange = |subject: String, extra: Vec<(&'static str, String)>| {
        let w = &w;
        async move {
            let mut pairs = vec![("grant_type", TOKEN_EXCHANGE.to_owned()), ("subject_token", subject), ("subject_token_type", ACCESS_TOKEN.to_owned())];
            pairs.extend(extra);
            let p: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
            w.token(&w.web, &p).await
        }
    };
    let refused = |r: &Raw, code: &str, why: &str| assert_eq!(oauth_error(r), (StatusCode::BAD_REQUEST, code.to_owned()), "{why}: {}", r.json());
    let cc = || w.token(&w.web, &[("grant_type", "client_credentials")]);
    let actor = cc().await.json()["access_token"].as_str().unwrap().to_owned();

    // Only access tokens go in and come out.
    let r = exchange(at.clone(), vec![("requested_token_type", "urn:ietf:params:oauth:token-type:id_token".into())]).await;
    refused(&r, "invalid_request", "an ID token was requested");
    let r = w
        .token(&w.web, &[("grant_type", TOKEN_EXCHANGE), ("subject_token", &at), ("subject_token_type", "urn:ietf:params:oauth:token-type:refresh_token")])
        .await;
    refused(&r, "invalid_request", "a refresh token as subject");
    let r = w.token(&w.web, &[("grant_type", TOKEN_EXCHANGE), ("subject_token_type", ACCESS_TOKEN)]).await;
    refused(&r, "invalid_request", "no subject token");
    // A user token whose user has since been deleted.
    w.member("bob").await;
    let (code, _) = w.code("bob").await;
    let bobs = w.redeem(&code).await.json()["access_token"].as_str().unwrap().to_owned();
    let bob = jwt_claims(&bobs)["sub"].as_str().unwrap().to_owned();
    // Gone while its session lingers (deleting through the API ends it first).
    sqlx::query("ALTER TABLE sessions DROP CONSTRAINT sessions_user_id_fkey").execute(&state.db).await.unwrap();
    sqlx::query("DELETE FROM users WHERE id = $1").bind(&bob).execute(&state.db).await.unwrap();
    refused(&exchange(bobs, vec![]).await, "invalid_grant", "a deleted user's token");
    // A client's own token (no user) cannot be exchanged.
    refused(&exchange(actor.clone(), vec![]).await, "invalid_grant", "a client token as subject");
    // Tokens that don't verify, or were revoked, are invalid grants.
    refused(&exchange("not-a-token".into(), vec![]).await, "invalid_grant", "an unverifiable subject token");
    let as_actor = |t: &str| vec![("actor_token", t.to_owned()), ("actor_token_type", ACCESS_TOKEN.to_owned())];
    refused(&exchange(at.clone(), as_actor("not-a-token")).await, "invalid_grant", "an unverifiable actor token");
    let revoked_actor = cc().await.json()["access_token"].as_str().unwrap().to_owned();
    let r = w.post("/oauth/revoke", &[basic(&w.web.0, &w.web.1)], &[("token", &revoked_actor)]).await;
    assert_eq!(r.status, StatusCode::OK);
    refused(&exchange(at.clone(), as_actor(&revoked_actor)).await, "invalid_grant", "a revoked actor token");
    // A DPoP-bound actor token is refused like a bound subject token.
    let key = oauthz_oidc::pq::PqSigningKey::generate(oauthz_oidc::pq::PqAlg::MlDsa65).unwrap();
    let proof =
        oauthz_oidc::proof::dpop_proof(&key, "POST", &format!("https://{BASE}/oauth/token"), None, time::OffsetDateTime::now_utc().unix_timestamp()).unwrap();
    let r = raw(
        &app,
        Method::POST,
        "/oauth/token",
        &[("content-type", FORM.into()), basic(&w.web.0, &w.web.1), ("dpop", proof)],
        Some(enc(&[("grant_type", "client_credentials")])),
    )
    .await;
    assert_eq!(r.json()["token_type"], "DPoP", "{}", r.json());
    let bound = r.json()["access_token"].as_str().unwrap().to_owned();
    refused(&exchange(at.clone(), as_actor(&bound)).await, "invalid_grant", "a DPoP-bound actor token");

    // A delegated token exchanged again keeps the earlier delegation nested
    // under the new actor.
    let r = exchange(at.clone(), as_actor(&actor)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let delegated = r.json()["access_token"].as_str().unwrap().to_owned();
    let r = exchange(delegated, as_actor(&actor)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let claims = jwt_claims(r.json()["access_token"].as_str().unwrap());
    assert_eq!(claims["act"]["sub"], w.web.0.as_str(), "{claims}");
    assert_eq!(claims["act"]["client_id"], w.web.0.as_str(), "{claims}");
    assert_eq!(claims["act"]["act"]["sub"], w.web.0.as_str(), "the earlier actor stays named: {claims}");

    // Storage failures are server errors, not refusals.
    sqlx::query("ALTER TABLE users RENAME TO users_gone").execute(&state.db).await.unwrap();
    let r = exchange(at.clone(), vec![]).await;
    assert_eq!(oauth_error(&r), (StatusCode::INTERNAL_SERVER_ERROR, "server_error".into()), "user lookup");
    sqlx::query("ALTER TABLE users_gone RENAME TO users").execute(&state.db).await.unwrap();
    sqlx::query("ALTER TABLE apps DROP CONSTRAINT apps_app_type_check").execute(&state.db).await.unwrap();
    sqlx::query("UPDATE apps SET app_type = 'unreadable' WHERE id = $1").bind(&w.other.0).execute(&state.db).await.unwrap();
    let r = exchange(at.clone(), vec![("audience", w.other.0.clone())]).await;
    assert_eq!(oauth_error(&r), (StatusCode::INTERNAL_SERVER_ERROR, "server_error".into()), "audience lookup: {}", r.json());
    sqlx::query("UPDATE apps SET app_type = 'web' WHERE id = $1").bind(&w.other.0).execute(&state.db).await.unwrap();

    // A user disabled behind the token's back (its session still live).
    sqlx::query("UPDATE users SET state = 'disabled' WHERE username = 'alice'").execute(&state.db).await.unwrap();
    refused(&exchange(at.clone(), vec![]).await, "invalid_grant", "an inactive user");
    sqlx::query("UPDATE users SET state = 'active' WHERE username = 'alice'").execute(&state.db).await.unwrap();
    // A revoked subject token.
    let r = w.post("/oauth/revoke", &[basic(&w.web.0, &w.web.1)], &[("token", &at)]).await;
    assert_eq!(r.status, StatusCode::OK);
    refused(&exchange(at.clone(), vec![]).await, "invalid_grant", "a revoked subject token");

    // Public clients may not exchange, even one registered before the rule.
    sqlx::query("UPDATE apps SET app_type = 'spa', token_endpoint_auth_method = 'none', client_secret_hash = NULL, grant_types = $2 WHERE id = $1")
        .bind(&w.other.0)
        .bind(vec![TOKEN_EXCHANGE])
        .execute(&state.db)
        .await
        .unwrap();
    let r = raw(
        &app,
        Method::POST,
        "/oauth/token",
        &[("content-type", FORM.into())],
        Some(enc(&[("grant_type", TOKEN_EXCHANGE), ("client_id", &w.other.0), ("subject_token", &actor), ("subject_token_type", ACCESS_TOKEN)])),
    )
    .await;
    assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "unauthorized_client".into()), "{}", r.json());
}

/// Grants mint tokens without holding a lock (REQ-OAUTH-CODE-001): a code or
/// refresh token that changed meanwhile is read again, up to three times.
#[tokio::test]
async fn redemptions_start_over_when_their_row_changes() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World::new(&app, &super_token).await;
    w.member("alice").await;
    let codes = Arc::new(AtomicUsize::new(0));
    let bump = "UPDATE authorization_codes SET expires_at = expires_at + interval '1 second'; \
                UPDATE refresh_tokens SET expires_at = expires_at + interval '1 second'";
    changing_hook(&app, &super_token, state.db.clone(), bump, codes.clone()).await;

    // Changed once: the second attempt issues.
    let (code, _) = w.code("alice").await;
    codes.store(1, Ordering::SeqCst);
    let t = w.redeem(&code).await.json();
    let rt = t["refresh_token"].as_str().unwrap_or_else(|| panic!("{t}")).to_owned();
    assert_eq!(codes.load(Ordering::SeqCst), 0);
    // Changed at every attempt: nothing is issued or consumed.
    let (code, _) = w.code("alice").await;
    codes.store(usize::MAX, Ordering::SeqCst);
    let r = w.redeem(&code).await;
    codes.store(0, Ordering::SeqCst);
    assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "invalid_grant".into()));
    assert!(r.json()["error_description"].as_str().unwrap().contains("changed while it was being redeemed"), "{}", r.json());
    assert!(w.redeem(&code).await.json()["access_token"].is_string(), "the code is still good");
    // Likewise for a refresh token.
    codes.store(usize::MAX, Ordering::SeqCst);
    let r = w.token(&w.web, &[("grant_type", "refresh_token"), ("refresh_token", &rt)]).await;
    codes.store(1, Ordering::SeqCst);
    assert!(r.json()["error_description"].as_str().unwrap().contains("changed while it was being redeemed"), "{}", r.json());
    let t = w.token(&w.web, &[("grant_type", "refresh_token"), ("refresh_token", &rt)]).await.json();
    let rotated = t["refresh_token"].as_str().unwrap_or_else(|| panic!("{t}")).to_owned();

    // A replayed code or a reused refresh token that changes while the
    // request waits for its lock is read again, then revokes the grant.
    let replay = |pairs: Vec<(&'static str, String)>| {
        let (app, web) = (app.clone(), w.web.clone());
        tokio::spawn(async move {
            let pairs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
            raw(&app, Method::POST, "/oauth/token", &[("content-type", FORM.into()), basic(&web.0, &web.1)], Some(enc(&pairs))).await
        })
    };
    for (table, pairs, says) in [
        (
            "authorization_codes",
            vec![
                ("grant_type", "authorization_code".to_owned()),
                ("code", code.clone()),
                ("redirect_uri", "https://app.example/cb".into()),
                ("code_verifier", VERIFIER.into()),
            ],
            "already used",
        ),
        ("refresh_tokens", vec![("grant_type", "refresh_token".to_owned()), ("refresh_token", rt.clone())], "reuse detected"),
    ] {
        let mut tx = state.db.begin().await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!("SELECT 1 FROM {table} FOR UPDATE"))).execute(&mut *tx).await.unwrap();
        let pending = replay(pairs);
        until_waiting_on_a_lock(&state.db).await;
        sqlx::query(sqlx::AssertSqlSafe(format!("UPDATE {table} SET expires_at = expires_at + interval '1 second'"))).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        let r = pending.await.unwrap();
        assert!(r.json()["error_description"].as_str().unwrap().contains(says), "{}", r.json());
    }
    let r = w.token(&w.web, &[("grant_type", "refresh_token"), ("refresh_token", &rotated)]).await;
    assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "invalid_grant".into()), "the family was revoked");
}

/// Minting takes a while and the row is locked only after it
/// (REQ-OAUTH-CODE-001): membership is checked again once the tokens are
/// minted, and expiry once the lock is held.
#[tokio::test]
async fn redemptions_check_membership_after_minting_and_expiry_under_the_lock() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World::new(&app, &super_token).await;
    let alice = w.member("alice").await;
    let (code, _) = w.code("alice").await;
    let rt = w.redeem(&code).await.json()["refresh_token"].as_str().unwrap().to_owned();

    // Removed from the org while the hook runs.
    let removals = Arc::new(AtomicUsize::new(0));
    let (hook_app, su, path) = (app.clone(), super_token.clone(), format!("/api/v1/orgs/{}/members/{alice}", w.org));
    let left = removals.clone();
    acting_hook(&app, &super_token, move || {
        let (app, su, path, left) = (hook_app.clone(), su.clone(), path.clone(), left.clone());
        async move {
            if left.load(Ordering::SeqCst) > 0 {
                left.fetch_sub(1, Ordering::SeqCst);
                let (s, b) = call(&app, Method::DELETE, BASE, &path, Some(&su), None).await;
                assert_eq!(s, StatusCode::NO_CONTENT, "{b}");
            }
        }
    })
    .await;
    let rejoin = || async {
        assert_eq!(w.api(Method::POST, &format!("/api/v1/orgs/{}/members", w.org), Some(json!({"principal_id": alice}))).await.0, StatusCode::NO_CONTENT)
    };
    let (code, _) = w.code("alice").await;
    removals.store(1, Ordering::SeqCst);
    let r = w.redeem(&code).await;
    assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "invalid_grant".into()));
    assert!(r.json()["error_description"].as_str().unwrap().contains("no longer a member"), "{}", r.json());
    rejoin().await;
    removals.store(1, Ordering::SeqCst);
    let r = w.token(&w.web, &[("grant_type", "refresh_token"), ("refresh_token", &rt)]).await;
    assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "invalid_grant".into()), "{}", r.json());
    rejoin().await;

    // Expired while waiting for the lock: nothing is issued or consumed.
    let (code, _) = w.code("alice").await;
    let r = expiring_while_locked(&state.db, "authorization_codes", {
        let (app, web) = (app.clone(), w.web.clone());
        async move {
            let pairs =
                [("grant_type", "authorization_code"), ("code", code.as_str()), ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)];
            raw(&app, Method::POST, "/oauth/token", &[("content-type", FORM.into()), basic(&web.0, &web.1)], Some(enc(&pairs))).await
        }
    })
    .await;
    assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "invalid_grant".into()), "{}", r.json());
    let (consumed,): (i64,) = sqlx::query_as("SELECT count(*) FROM authorization_codes WHERE consumed_at IS NOT NULL").fetch_one(&state.db).await.unwrap();
    assert_eq!(consumed, 1, "only the first code");
    let r = expiring_while_locked(&state.db, "refresh_tokens", {
        let (app, web, rt) = (app.clone(), w.web.clone(), rt.clone());
        async move {
            let pairs = [("grant_type", "refresh_token"), ("refresh_token", rt.as_str())];
            raw(&app, Method::POST, "/oauth/token", &[("content-type", FORM.into()), basic(&web.0, &web.1)], Some(enc(&pairs))).await
        }
    })
    .await;
    assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "invalid_grant".into()), "{}", r.json());
    let (used,): (i64,) = sqlx::query_as("SELECT count(*) FROM refresh_tokens WHERE used_at IS NOT NULL").fetch_one(&state.db).await.unwrap();
    assert_eq!(used, 0);
}
