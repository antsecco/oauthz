//! Per-tenant signing keys: lazy generation, rotation, JWKS, and access
//! token verification.

use oauthz_oidc::jwt::{self, JwtError, Validation};
use oauthz_oidc::{Alg, SigningKey};
use oauthz_store::keys;
use oauthz_store::{Actor, AuditCtx, AuditedTx, RequestMeta};
use oauthz_zid::TenantId;
use serde_json::Value;

use crate::error::ApiError;
use crate::state::AppState;

/// Algorithm used for tokens unless a client asks otherwise.
pub const DEFAULT_ALG: Alg = Alg::RS256;
/// How long a rotated-out key stays in the JWKS.
pub const ROTATION_GRACE_SECS: i64 = 24 * 3600;

fn internal(e: impl std::fmt::Display) -> ApiError {
    ApiError::internal(e.to_string())
}

/// The tenant's active key for `alg`, generating one on first use.
pub async fn signing_key(state: &AppState, tenant_id: TenantId, alg: Alg) -> Result<SigningKey, ApiError> {
    if let Some(k) = keys::active(&state.db, &state.sealer, tenant_id, alg.as_str()).await? {
        return SigningKey::from_pkcs8(alg, k.pkcs8).map_err(internal);
    }
    let ctx = AuditCtx { tenant_id, actor: Actor::system(), meta: RequestMeta::default() };
    let mut tx = AuditedTx::begin(&state.db, ctx).await?;
    if !keys::has_active(&mut tx, alg.as_str()).await? {
        let key = tokio::task::spawn_blocking(move || SigningKey::generate(alg)).await.map_err(internal)?.map_err(internal)?;
        keys::install_active(&mut tx, &state.sealer, alg.as_str(), key.pkcs8(), key.public_jwk(), ROTATION_GRACE_SECS).await?;
        tx.commit().await?;
        return Ok(key);
    }
    drop(tx); // another request generated it; nothing to commit
    let k = keys::active(&state.db, &state.sealer, tenant_id, alg.as_str()).await?.ok_or(ApiError::internal("key vanished"))?;
    SigningKey::from_pkcs8(alg, k.pkcs8).map_err(internal)
}

/// Generates a new active key for `alg`, retiring the current one.
pub async fn rotate(state: &AppState, tx: &mut AuditedTx, alg: Alg) -> Result<keys::KeyInfo, ApiError> {
    let key = tokio::task::spawn_blocking(move || SigningKey::generate(alg)).await.map_err(internal)?.map_err(internal)?;
    Ok(keys::install_active(tx, &state.sealer, alg.as_str(), key.pkcs8(), key.public_jwk(), ROTATION_GRACE_SECS).await?)
}

/// Verifies an access token (RFC 9068 `at+jwt`) issued for this tenant.
async fn fresh_jwks(state: &AppState, tenant_id: TenantId) -> Result<Vec<Value>, JwtError> {
    let jwks = keys::published_jwks(&state.db, tenant_id).await.map_err(|_| JwtError::KeysUnavailable)?;
    state.caches.jwks.insert(tenant_id, jwks.clone());
    Ok(jwks)
}

pub async fn verify_access_token(state: &AppState, tenant_id: TenantId, issuer: &str, token: &str) -> Result<Value, JwtError> {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let validation = Validation { issuer, typ: Some("at+jwt"), now, leeway: 30 };
    let claims = match state.caches.jwks.get(&tenant_id) {
        // A key rotated in on another instance: reload once.
        Some(jwks) => match jwt::verify(token, &jwks, &validation) {
            Err(JwtError::UnknownKey) => jwt::verify(token, &fresh_jwks(state, tenant_id).await?, &validation)?,
            other => other?,
        },
        None => jwt::verify(token, &fresh_jwks(state, tenant_id).await?, &validation)?,
    };
    // Tokens are tenant-bound: a token minted for another tenant (even with
    // a key of this one, which cannot happen) is rejected.
    if claims.get("tenant_id").and_then(Value::as_str) != Some(tenant_id.to_string().as_str()) {
        return Err(JwtError::Issuer);
    }
    Ok(claims)
}
