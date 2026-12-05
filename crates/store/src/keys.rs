//! Per-tenant token signing keys. Private keys are sealed (AES-256-GCM
//! under the deployment master key, bound to the key id) before storage.

use oauthz_domain::crypto::Sealer;
use oauthz_zid::{KeyId, TenantId};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::audit::{AuditedTx, Event, EventType};
use crate::error::{Result, StoreError};

#[derive(Debug, Clone, Serialize)]
pub struct KeyInfo {
    pub id: String,
    pub alg: String,
    pub kid: String,
    pub status: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub retire_after: Option<OffsetDateTime>,
}

/// A stored key with its decrypted PKCS#8 material.
pub struct StoredKey {
    pub info: KeyInfo,
    pub pkcs8: Vec<u8>,
    pub public_jwk: Value,
}

fn aad(id: &str) -> String {
    format!("signing_key:{id}")
}

type KeyRow = (String, String, Vec<u8>, Value, String, OffsetDateTime, Option<OffsetDateTime>);

fn decode(sealer: &Sealer, r: KeyRow) -> Result<StoredKey> {
    let (id, alg, sealed, public_jwk, status, created_at, retire_after) = r;
    let pkcs8 = sealer.open(&aad(&id), &sealed)?;
    let kid = public_jwk.get("kid").and_then(Value::as_str).ok_or_else(|| StoreError::Corrupt("jwk kid".into()))?.to_owned();
    Ok(StoredKey { info: KeyInfo { id, alg, kid, status, created_at, retire_after }, pkcs8, public_jwk })
}

/// Active key for `alg`, if any.
pub async fn active(pool: &PgPool, sealer: &Sealer, tenant_id: TenantId, alg: &str) -> Result<Option<StoredKey>> {
    let row: Option<KeyRow> = sqlx::query_as(
        "SELECT id, alg, private_key, public_jwk, status, created_at, retire_after
           FROM signing_keys WHERE tenant_id = $1 AND alg = $2 AND status = 'active'",
    )
    .bind(tenant_id.to_string())
    .bind(alg)
    .fetch_optional(pool)
    .await?;
    row.map(|r| decode(sealer, r)).transpose()
}

/// Public JWKs to publish: active and next keys, plus retired keys until
/// their `retire_after` (tokens they signed may still be in circulation).
pub async fn published_jwks(pool: &PgPool, tenant_id: TenantId) -> Result<Vec<Value>> {
    let rows: Vec<(Value,)> = sqlx::query_as(
        "SELECT public_jwk FROM signing_keys
          WHERE tenant_id = $1 AND (status IN ('active', 'next') OR retire_after > now())
          ORDER BY status = 'active' DESC, created_at DESC",
    )
    .bind(tenant_id.to_string())
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(j,)| j).collect())
}

pub async fn list(pool: &PgPool, tenant_id: TenantId) -> Result<Vec<KeyInfo>> {
    let rows: Vec<(String, String, Value, String, OffsetDateTime, Option<OffsetDateTime>)> = sqlx::query_as(
        "SELECT id, alg, public_jwk, status, created_at, retire_after FROM signing_keys
          WHERE tenant_id = $1 ORDER BY created_at DESC",
    )
    .bind(tenant_id.to_string())
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, alg, jwk, status, created_at, retire_after)| KeyInfo {
            id,
            alg,
            kid: jwk.get("kid").and_then(Value::as_str).unwrap_or_default().to_owned(),
            status,
            created_at,
            retire_after,
        })
        .collect())
}

/// Stores a freshly generated key as the active key for its algorithm.
/// The previous active key (if any) is retired but stays published for
/// `grace_secs` so outstanding tokens keep verifying.
pub async fn install_active(
    tx: &mut AuditedTx,
    sealer: &Sealer,
    alg: &str,
    pkcs8: &[u8],
    public_jwk: &Value,
    grace_secs: i64,
) -> Result<KeyInfo> {
    let tenant_id = tx.ctx().tenant_id;
    // Serialize concurrent generation/rotation per tenant.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('oauthz.signing_keys:' || $1))")
        .bind(tenant_id.to_string())
        .execute(tx.conn())
        .await?;
    let retired = sqlx::query(
        "UPDATE signing_keys SET status = 'retired', retire_after = now() + make_interval(secs => $3)
          WHERE tenant_id = $1 AND alg = $2 AND status = 'active'",
    )
    .bind(tenant_id.to_string())
    .bind(alg)
    .bind(grace_secs as f64)
    .execute(tx.conn())
    .await?
    .rows_affected();
    let id = KeyId::generate().to_string();
    let sealed = sealer.seal(&aad(&id), pkcs8);
    let (created_at,): (OffsetDateTime,) = sqlx::query_as(
        "INSERT INTO signing_keys (id, tenant_id, alg, private_key, public_jwk, status)
         VALUES ($1, $2, $3, $4, $5, 'active') RETURNING created_at",
    )
    .bind(&id)
    .bind(tenant_id.to_string())
    .bind(alg)
    .bind(sealed)
    .bind(public_jwk)
    .fetch_one(tx.conn())
    .await?;
    let kid = public_jwk.get("kid").and_then(Value::as_str).unwrap_or_default().to_owned();
    let event = if retired > 0 { EventType::KeyRotated } else { EventType::KeyCreated };
    tx.record(Event::new(event).data(json!({"key_id": id, "alg": alg, "kid": kid})));
    Ok(KeyInfo { id, alg: alg.to_owned(), kid, status: "active".into(), created_at, retire_after: None })
}

/// Whether another transaction installed an active key meanwhile (used
/// after taking the lock for lazy generation).
pub async fn has_active(tx: &mut AuditedTx, alg: &str) -> Result<bool> {
    let tenant_id = tx.ctx().tenant_id;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('oauthz.signing_keys:' || $1))")
        .bind(tenant_id.to_string())
        .execute(tx.conn())
        .await?;
    let r: Option<(i32,)> =
        sqlx::query_as("SELECT 1 FROM signing_keys WHERE tenant_id = $1 AND alg = $2 AND status = 'active'")
            .bind(tenant_id.to_string())
            .bind(alg)
            .fetch_optional(tx.conn())
            .await?;
    Ok(r.is_some())
}
