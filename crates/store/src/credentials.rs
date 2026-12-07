//! Second-factor and passwordless credentials: TOTP authenticators, passkeys
//! and recovery codes. Secret material (TOTP seeds) is sealed by the caller;
//! passkeys hold only public keys; recovery codes are stored hashed.

use oauthz_zid::{CredentialId, TenantId, UserId};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use crate::audit::{AuditedTx, Event, EventType};
use crate::error::{Result, StoreError, id};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Password,
    Passkey,
    Totp,
    RecoveryCodes,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Password => "password",
            Kind::Passkey => "passkey",
            Kind::Totp => "totp",
            Kind::RecoveryCodes => "recovery_codes",
        }
    }
    fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "password" => Kind::Password,
            "passkey" => Kind::Passkey,
            "totp" => Kind::Totp,
            "recovery_codes" => Kind::RecoveryCodes,
            o => return Err(StoreError::Corrupt(format!("credential kind {o:?}"))),
        })
    }
}

/// A credential as listed to its owner or an admin (no secret material).
#[derive(Debug, Clone, Serialize)]
pub struct CredentialInfo {
    pub id: CredentialId,
    pub kind: Kind,
    pub name: Option<String>,
    pub confirmed: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Recovery codes: how many are left.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining: Option<usize>,
}

/// A credential with its data (server-side use only).
#[derive(Debug, Clone)]
pub struct Credential {
    pub id: CredentialId,
    pub user_id: UserId,
    pub kind: Kind,
    pub name: Option<String>,
    pub lookup_key: Option<String>,
    pub data: Value,
    pub confirmed: bool,
    pub totp_last_step: Option<i64>,
}

type Row = (String, String, String, Option<String>, Option<String>, Value, bool, Option<i64>);
const COLS: &str = "id, user_id, kind, name, lookup_key, data, confirmed, totp_last_step";

fn cred(r: Row) -> Result<Credential> {
    Ok(Credential { id: id(&r.0)?, user_id: id(&r.1)?, kind: Kind::parse(&r.2)?, name: r.3, lookup_key: r.4, data: r.5, confirmed: r.6, totp_last_step: r.7 })
}

/// Confirmed credentials of a user, optionally of one kind.
pub async fn of_user(pool: &PgPool, tenant_id: TenantId, user_id: UserId, kind: Option<Kind>) -> Result<Vec<Credential>> {
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM credentials WHERE tenant_id = $1 AND user_id = $2 AND confirmed
           AND ($3::text IS NULL OR kind = $3) ORDER BY created_at"
    )))
    .bind(tenant_id.to_string())
    .bind(user_id.to_string())
    .bind(kind.map(Kind::as_str))
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(cred).collect()
}

pub async fn get(pool: &PgPool, tenant_id: TenantId, cid: CredentialId) -> Result<Credential> {
    let r: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM credentials WHERE id = $1 AND tenant_id = $2")))
        .bind(cid.to_string())
        .bind(tenant_id.to_string())
        .fetch_one(pool)
        .await?;
    cred(r)
}

/// A passkey by credential id (base64url), for usernameless sign-in.
pub async fn passkey_by_lookup(pool: &PgPool, tenant_id: TenantId, lookup: &str) -> Result<Option<Credential>> {
    let r: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM credentials WHERE tenant_id = $1 AND kind = 'passkey' AND lookup_key = $2 AND confirmed"
    )))
    .bind(tenant_id.to_string())
    .bind(lookup)
    .fetch_optional(pool)
    .await?;
    r.map(cred).transpose()
}

/// Which kinds of second factor / passwordless credentials a user has.
pub async fn kinds(pool: &PgPool, user_id: UserId) -> Result<Vec<Kind>> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT DISTINCT kind FROM credentials WHERE user_id = $1 AND confirmed").bind(user_id.to_string()).fetch_all(pool).await?;
    rows.iter().map(|(k,)| Kind::parse(k)).collect()
}

#[allow(clippy::type_complexity)]
pub async fn list_info(pool: &PgPool, tenant_id: TenantId, user_id: UserId) -> Result<Vec<CredentialInfo>> {
    let rows: Vec<(String, String, Option<String>, bool, Option<OffsetDateTime>, OffsetDateTime, Value)> = sqlx::query_as(
        "SELECT id, kind, name, confirmed, last_used_at, created_at, data FROM credentials
          WHERE tenant_id = $1 AND user_id = $2 ORDER BY created_at",
    )
    .bind(tenant_id.to_string())
    .bind(user_id.to_string())
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            let kind = Kind::parse(&r.1)?;
            Ok(CredentialInfo {
                id: id(&r.0)?,
                kind,
                name: r.2,
                confirmed: r.3,
                last_used_at: r.4,
                created_at: r.5,
                remaining: (kind == Kind::RecoveryCodes).then(|| r.6.get("hashes").and_then(Value::as_array).map_or(0, Vec::len)),
            })
        })
        .collect()
}

pub struct NewCredential<'a> {
    pub user_id: UserId,
    pub kind: Kind,
    pub name: Option<&'a str>,
    pub lookup_key: Option<&'a str>,
    pub data: Value,
    pub confirmed: bool,
}

/// Adds a credential. Recovery codes replace any previous set; a confirmed
/// TOTP replaces pending enrollments.
pub async fn add(tx: &mut AuditedTx, n: NewCredential<'_>) -> Result<CredentialId> {
    let tenant_id = tx.ctx().tenant_id;
    if n.kind == Kind::Password {
        return Err(StoreError::Invalid("use users::set_password".into()));
    }
    if n.kind == Kind::RecoveryCodes {
        sqlx::query("DELETE FROM credentials WHERE user_id = $1 AND kind = 'recovery_codes'").bind(n.user_id.to_string()).execute(tx.conn()).await?;
    }
    let cid = CredentialId::generate();
    sqlx::query(
        "INSERT INTO credentials (id, tenant_id, user_id, kind, name, lookup_key, data, confirmed)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(cid.to_string())
    .bind(tenant_id.to_string())
    .bind(n.user_id.to_string())
    .bind(n.kind.as_str())
    .bind(n.name)
    .bind(n.lookup_key)
    .bind(&n.data)
    .bind(n.confirmed)
    .execute(tx.conn())
    .await?;
    let ty = if n.confirmed { EventType::CredentialAdded } else { EventType::CredentialEnrolling };
    tx.record(Event::new(ty).resource(n.user_id).data(json!({"kind": n.kind.as_str(), "credential_id": cid, "name": n.name})));
    Ok(cid)
}

/// Confirms a pending credential (TOTP enrollment verified).
pub async fn confirm(tx: &mut AuditedTx, user_id: UserId, cid: CredentialId, last_step: Option<i64>) -> Result<()> {
    let tenant_id = tx.ctx().tenant_id;
    let row: Option<(String,)> = sqlx::query_as(
        "UPDATE credentials SET confirmed = TRUE, totp_last_step = COALESCE($4, totp_last_step), last_used_at = now()
          WHERE id = $1 AND tenant_id = $2 AND user_id = $3 AND NOT confirmed RETURNING kind",
    )
    .bind(cid.to_string())
    .bind(tenant_id.to_string())
    .bind(user_id.to_string())
    .bind(last_step)
    .fetch_optional(tx.conn())
    .await?;
    let Some((kind,)) = row else { return Err(StoreError::NotFound) };
    // Drop other abandoned enrollments of the same kind.
    sqlx::query("DELETE FROM credentials WHERE user_id = $1 AND kind = $2 AND NOT confirmed").bind(user_id.to_string()).bind(&kind).execute(tx.conn()).await?;
    tx.record(Event::new(EventType::CredentialAdded).resource(user_id).data(json!({"kind": kind, "credential_id": cid})));
    Ok(())
}

/// Removes a credential of a user (not the password).
pub async fn remove(tx: &mut AuditedTx, user_id: UserId, cid: CredentialId) -> Result<()> {
    let tenant_id = tx.ctx().tenant_id;
    let row: Option<(String,)> =
        sqlx::query_as("DELETE FROM credentials WHERE id = $1 AND tenant_id = $2 AND user_id = $3 AND kind <> 'password' RETURNING kind")
            .bind(cid.to_string())
            .bind(tenant_id.to_string())
            .bind(user_id.to_string())
            .fetch_optional(tx.conn())
            .await?;
    let Some((kind,)) = row else { return Err(StoreError::NotFound) };
    tx.record(Event::new(EventType::CredentialRemoved).resource(user_id).data(json!({"kind": kind, "credential_id": cid})));
    Ok(())
}

/// Removes every second-factor credential of a user (admin MFA reset).
pub async fn reset_mfa(tx: &mut AuditedTx, user_id: UserId) -> Result<u64> {
    let tenant_id = tx.ctx().tenant_id;
    let n = sqlx::query("DELETE FROM credentials WHERE tenant_id = $1 AND user_id = $2 AND kind IN ('totp', 'passkey', 'recovery_codes')")
        .bind(tenant_id.to_string())
        .bind(user_id.to_string())
        .execute(tx.conn())
        .await?
        .rows_affected();
    tx.record(Event::new(EventType::MfaReset).resource(user_id).data(json!({"count": n})));
    Ok(n)
}

/// Records a TOTP use: only succeeds if `step` is newer than the stored one
/// (concurrent replays of the same code serialize here).
pub async fn use_totp(conn: &mut PgConnection, cid: CredentialId, step: i64) -> Result<bool> {
    let n = sqlx::query(
        "UPDATE credentials SET totp_last_step = $2, last_used_at = now()
          WHERE id = $1 AND (totp_last_step IS NULL OR totp_last_step < $2)",
    )
    .bind(cid.to_string())
    .bind(step)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Replaces a credential's data (passkey counter update) and marks it used.
pub async fn touch(conn: &mut PgConnection, cid: CredentialId, data: Option<&Value>) -> Result<()> {
    sqlx::query("UPDATE credentials SET data = COALESCE($2, data), last_used_at = now() WHERE id = $1").bind(cid.to_string()).bind(data).execute(conn).await?;
    Ok(())
}

/// Consumes one recovery code (by hash). Atomic: the code is removed from
/// the set in the same statement that finds it.
pub async fn use_recovery_code(conn: &mut PgConnection, user_id: UserId, code_hash_hex: &str) -> Result<bool> {
    let n = sqlx::query(
        "UPDATE credentials
            SET data = jsonb_set(data, '{hashes}', (data->'hashes') - $2), last_used_at = now()
          WHERE user_id = $1 AND kind = 'recovery_codes' AND data->'hashes' ? $2",
    )
    .bind(user_id.to_string())
    .bind(code_hash_hex)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_round_trip() {
        for k in [Kind::Password, Kind::Passkey, Kind::Totp, Kind::RecoveryCodes] {
            assert_eq!(Kind::parse(k.as_str()).unwrap(), k);
        }
        assert!(matches!(Kind::parse("sms"), Err(StoreError::Corrupt(_))));
    }
}
