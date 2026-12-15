//! Deployment-wide secrets and master key rotation (re-sealing).

use oauthz_domain::crypto::Sealer;
use serde_json::Value;
use sqlx::PgPool;

use crate::error::{Result, StoreError};

const KDF_CONTEXT: &str = "deployment_secret:kdf";

/// Loads the key-derivation secret into `sealer`, storing the current one on
/// first start (the one the deployment used before it was persisted).
pub async fn load_kdf(pool: &PgPool, sealer: &mut Sealer) -> Result<()> {
    let sealed = sealer.seal(KDF_CONTEXT, &sealer.kdf_secret());
    sqlx::query("INSERT INTO deployment_secrets (name, sealed) VALUES ('kdf', $1) ON CONFLICT (name) DO NOTHING").bind(&sealed).execute(pool).await?;
    let (stored,): (Vec<u8>,) = sqlx::query_as("SELECT sealed FROM deployment_secrets WHERE name = 'kdf'").fetch_one(pool).await?;
    let plain = sealer.open(KDF_CONTEXT, &stored)?;
    let secret: [u8; 32] = plain.try_into().map_err(|_| StoreError::Corrupt("kdf secret".into()))?;
    sealer.set_kdf(secret);
    Ok(())
}

/// What a re-seal changed, per kind of secret.
#[derive(Debug, Default, serde::Serialize)]
pub struct RekeyReport {
    pub resealed: std::collections::BTreeMap<&'static str, u64>,
    pub current: u64,
}

impl RekeyReport {
    fn count(&mut self, what: &'static str, changed: bool) {
        if changed {
            *self.resealed.entry(what).or_default() += 1;
        } else {
            self.current += 1;
        }
    }
}

/// Re-seals every secret at rest under the primary key, in one transaction.
/// Afterwards older keys can be removed from the keyring. Fails, changing
/// nothing, if any secret opens with none of the keys.
///
/// Secrets at rest are infrastructure state, not tenant data: this runs as
/// an operator command outside audited transactions.
pub async fn rekey(pool: &PgPool, sealer: &Sealer) -> Result<RekeyReport> {
    let mut report = RekeyReport::default();
    let mut tx = pool.begin().await?;

    // Each sealed value is re-sealed for the context it was sealed for.
    let rows: Vec<(String, Vec<u8>)> = sqlx::query_as("SELECT name, sealed FROM deployment_secrets FOR UPDATE").fetch_all(&mut *tx).await?;
    for (name, sealed) in rows {
        let new = sealer.reseal(&format!("deployment_secret:{name}"), &sealed)?;
        if let Some(n) = &new {
            sqlx::query("UPDATE deployment_secrets SET sealed = $2 WHERE name = $1").bind(&name).bind(n).execute(&mut *tx).await?;
        }
        report.count("deployment_secrets", new.is_some());
    }
    let rows: Vec<(String, Vec<u8>)> = sqlx::query_as("SELECT id, private_key FROM signing_keys FOR UPDATE").fetch_all(&mut *tx).await?;
    for (id, sealed) in rows {
        let new = sealer.reseal(&format!("signing_key:{id}"), &sealed)?;
        if let Some(n) = &new {
            sqlx::query("UPDATE signing_keys SET private_key = $2 WHERE id = $1").bind(&id).bind(n).execute(&mut *tx).await?;
        }
        report.count("signing_keys", new.is_some());
    }
    let rows: Vec<(String, Vec<u8>)> = sqlx::query_as("SELECT id, signing_key_sealed FROM action_targets FOR UPDATE").fetch_all(&mut *tx).await?;
    for (id, sealed) in rows {
        let new = sealer.reseal(&format!("action_target:{id}"), &sealed)?;
        if let Some(n) = &new {
            sqlx::query("UPDATE action_targets SET signing_key_sealed = $2 WHERE id = $1").bind(&id).bind(n).execute(&mut *tx).await?;
        }
        report.count("action_targets", new.is_some());
    }
    let rows: Vec<(String, String, Vec<u8>)> =
        sqlx::query_as("SELECT tenant_id, kind, config_sealed FROM tenant_providers FOR UPDATE").fetch_all(&mut *tx).await?;
    for (tenant, kind, sealed) in rows {
        let new = sealer.reseal(&format!("provider:{tenant}:{kind}"), &sealed)?;
        if let Some(n) = &new {
            sqlx::query("UPDATE tenant_providers SET config_sealed = $3 WHERE tenant_id = $1 AND kind = $2")
                .bind(&tenant)
                .bind(&kind)
                .bind(n)
                .execute(&mut *tx)
                .await?;
        }
        report.count("tenant_providers", new.is_some());
    }
    let rows: Vec<(String, Vec<u8>)> =
        sqlx::query_as("SELECT id, client_secret_sealed FROM identity_providers WHERE client_secret_sealed IS NOT NULL FOR UPDATE").fetch_all(&mut *tx).await?;
    for (id, sealed) in rows {
        let new = sealer.reseal(&format!("idp_secret:{id}"), &sealed)?;
        if let Some(n) = &new {
            sqlx::query("UPDATE identity_providers SET client_secret_sealed = $2 WHERE id = $1").bind(&id).bind(n).execute(&mut *tx).await?;
        }
        report.count("identity_providers", new.is_some());
    }
    let rows: Vec<(String, Vec<u8>)> =
        sqlx::query_as("SELECT id, sp_key_sealed FROM identity_providers WHERE sp_key_sealed IS NOT NULL FOR UPDATE").fetch_all(&mut *tx).await?;
    for (id, sealed) in rows {
        let new = sealer.reseal(&format!("idp_sp_key:{id}"), &sealed)?;
        if let Some(n) = &new {
            sqlx::query("UPDATE identity_providers SET sp_key_sealed = $2 WHERE id = $1").bind(&id).bind(n).execute(&mut *tx).await?;
        }
        report.count("saml_sp_keys", new.is_some());
    }
    let rows: Vec<(String, Vec<u8>)> = sqlx::query_as("SELECT directory, credentials_sealed FROM acme_accounts FOR UPDATE").fetch_all(&mut *tx).await?;
    for (dir, sealed) in rows {
        let new = sealer.reseal(&format!("acme_account:{dir}"), &sealed)?;
        if let Some(n) = &new {
            sqlx::query("UPDATE acme_accounts SET credentials_sealed = $2 WHERE directory = $1").bind(&dir).bind(n).execute(&mut *tx).await?;
        }
        report.count("acme_accounts", new.is_some());
    }
    let rows: Vec<(String, Vec<u8>)> = sqlx::query_as("SELECT host, key_sealed FROM tls_certificates FOR UPDATE").fetch_all(&mut *tx).await?;
    for (host, sealed) in rows {
        let new = sealer.reseal(&format!("tls_key:{host}"), &sealed)?;
        if let Some(n) = &new {
            sqlx::query("UPDATE tls_certificates SET key_sealed = $2 WHERE host = $1").bind(&host).bind(n).execute(&mut *tx).await?;
        }
        report.count("tls_certificates", new.is_some());
    }
    let rows: Vec<(String, Vec<u8>)> =
        sqlx::query_as("SELECT id, ping_sealed FROM backchannel_requests WHERE ping_sealed IS NOT NULL FOR UPDATE").fetch_all(&mut *tx).await?;
    for (id, sealed) in rows {
        let new = sealer.reseal(&crate::ciba::seal_context(&id), &sealed)?;
        if let Some(n) = &new {
            sqlx::query("UPDATE backchannel_requests SET ping_sealed = $2 WHERE id = $1").bind(&id).bind(n).execute(&mut *tx).await?;
        }
        report.count("backchannel_requests", new.is_some());
    }
    // Challenge keys live minutes; stale ones are simply dropped.
    sqlx::query("DELETE FROM acme_challenges").execute(&mut *tx).await?;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    let rows: Vec<(String, String, Value)> =
        sqlx::query_as("SELECT id, user_id, data FROM credentials WHERE kind = 'totp' FOR UPDATE").fetch_all(&mut *tx).await?;
    for (id, user, mut data) in rows {
        let sealed = data
            .get("sealed")
            .and_then(Value::as_str)
            .and_then(|b| STANDARD.decode(b).ok())
            .ok_or_else(|| StoreError::Corrupt(format!("totp credential {id}")))?;
        let new = sealer.reseal(&format!("totp:{user}"), &sealed)?;
        if let Some(n) = &new {
            data["sealed"] = Value::String(STANDARD.encode(n));
            sqlx::query("UPDATE credentials SET data = $2 WHERE id = $1").bind(&id).bind(&data).execute(&mut *tx).await?;
        }
        report.count("totp", new.is_some());
    }
    tx.commit().await?;
    Ok(report)
}
