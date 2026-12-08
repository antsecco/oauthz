//! Per-tenant signing keys (`signing.rs`): concurrent first use, a stored
//! key that does not match its algorithm, a stale JWKS cache and tokens
//! bound to another tenant.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use std::time::Duration;

use oauthz_oidc::{Alg, jwt::JwtError};
use oauthz_server::signing;
use oauthz_zid::TenantId;
use serde_json::json;

#[tokio::test]
async fn signing_keys_under_races_corruption_and_stale_caches() {
    // Caching on, so a stale JWKS entry is really served.
    let Some(Ctx { app, state, super_token, _guard: _g, .. }) = setup_with(|c| c.cache_ttl_secs = 60).await else { return };
    let db = state.db.clone();
    let tenant: String = sqlx::query_scalar("SELECT id FROM tenants ORDER BY created_at LIMIT 1").fetch_one(&db).await.unwrap();
    let tid: TenantId = tenant.parse().unwrap();
    let issuer = format!("https://{BASE}");

    // Two first uses at once: one generates the key, the other waits for
    // it and uses the same key.
    let mut lock = db.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('oauthz.signing_keys:' || $1))").bind(&tenant).execute(&mut *lock).await.unwrap();
    let first = |st: oauthz_server::AppState| {
        tokio::spawn(async move {
            let k = signing::signing_key(&st, tid, Alg::ES256).await.unwrap();
            k.public_jwk().clone()
        })
    };
    let (a, b) = (first(state.clone()), first(state.clone()));
    let waiting = "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted";
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while sqlx::query_scalar::<_, i64>(waiting).fetch_one(&db).await.unwrap() < 2 {
        assert!(tokio::time::Instant::now() < deadline, "both requests wait for the key lock");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    lock.commit().await.unwrap();
    let (a, b) = (a.await.unwrap(), b.await.unwrap());
    assert_eq!(a, b);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM signing_keys WHERE tenant_id = $1 AND alg = 'ES256'").bind(&tenant).fetch_one(&db).await.unwrap();
    assert_eq!(n, 1, "only one key was generated");

    // A stored key of the wrong type is an internal error, not a token
    // signed with an unexpected algorithm.
    sqlx::query("UPDATE signing_keys SET alg = 'EdDSA' WHERE tenant_id = $1 AND alg = 'ES256'").bind(&tenant).execute(&db).await.unwrap();
    let e = signing::signing_key(&state, tid, Alg::EdDSA).await.map(|_| ()).expect_err("a mismatched key is refused");
    assert_eq!(e.status, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    sqlx::query("UPDATE signing_keys SET alg = 'ES256' WHERE tenant_id = $1 AND alg = 'EdDSA'").bind(&tenant).execute(&db).await.unwrap();

    let key = signing::signing_key(&state, tid, Alg::ES256).await.unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let token = |tenant_claim: &str| {
        let claims = json!({"iss": issuer, "sub": "u", "aud": "x", "iat": now, "exp": now + 60, "jti": "j", "tenant_id": tenant_claim});
        oauthz_oidc::jwt::encode(&key, "at+jwt", &claims).unwrap()
    };
    // A key this instance has not seen yet (rotated in elsewhere): the JWKS
    // is reloaded once.
    state.caches.jwks.insert(tid, Vec::new());
    assert_eq!(state.caches.jwks.get(&tid).map(|k| k.len()), Some(0), "the stale entry is cached");
    let claims = signing::verify_access_token(&state, tid, &issuer, &token(&tenant)).await.unwrap();
    assert_eq!(claims["sub"], "u");
    // A token naming another tenant is refused even with this tenant's key.
    assert!(matches!(signing::verify_access_token(&state, tid, &issuer, &token("zid:other")).await, Err(JwtError::Issuer)));

    // The management API refuses a well-signed token it cannot attribute.
    let (_, u) = call(&app, axum::http::Method::POST, BASE, "/api/v1/users", Some(&super_token), Some(json!({"username": "signer"}))).await;
    let user = u["id"].as_str().expect("user created").to_owned();
    let mint = |extra: serde_json::Value| {
        let mut claims = json!({"iss": issuer, "aud": "x", "iat": now, "exp": now + 60, "jti": "k", "tenant_id": tenant, "scope": "openid oauthz:api"});
        claims.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        oauthz_oidc::jwt::encode(&key, "at+jwt", &claims).unwrap()
    };
    let me = |token: String| {
        let app = app.clone();
        async move { call(&app, axum::http::Method::GET, BASE, "/api/v1/me", Some(&token), None).await }
    };
    assert_eq!(me(mint(json!({"sub": user}))).await.0, axum::http::StatusCode::OK, "a well-formed token is accepted");
    for (why, token, detail) in [
        ("not a JWT", "a.b.c".to_owned(), "invalid access token"),
        ("no user subject", mint(json!({"sub": "service"})), "access token has no user subject"),
        ("unknown user", mint(json!({"sub": oauthz_zid::UserId::generate().to_string()})), "unknown user"),
        ("actor claim without an id", mint(json!({"sub": user, "act": {"impersonation_id": 7}})), "unsupported actor claim"),
        (
            "actor claim naming no impersonation",
            mint(json!({"sub": user, "act": {"impersonation_id": oauthz_zid::ImpersonationId::generate().to_string()}})),
            "unknown impersonation",
        ),
    ] {
        let (status, body) = me(token).await;
        assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED, "{why}: {body}");
        assert_eq!(body["detail"], detail, "{why}");
    }
}
