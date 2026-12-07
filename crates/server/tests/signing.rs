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
    let Some(Ctx { state, _guard: _g, .. }) = setup_with(|c| c.cache_ttl_secs = 60).await else { return };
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
}
