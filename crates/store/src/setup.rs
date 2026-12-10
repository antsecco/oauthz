//! Self-service setup links. An org's administrators hand a link to a
//! customer's IT admin, who has no account here; until it expires or is
//! revoked, the link configures the org's identity provider (the one whose
//! id it reserves) and creates SCIM tokens for the org.

use oauthz_domain::token::{NewSecret, SecretKind, generate_secret, hash_secret};
use oauthz_zid::{IdpId, OrgId, SetupLinkId, TenantId};
use serde::Serialize;
use serde_json::json;
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::audit::{AuditedTx, Event, EventType};
use crate::error::{Result, StoreError, id};

#[derive(Debug, Clone, Serialize)]
pub struct SetupLink {
    pub id: SetupLinkId,
    pub org_id: OrgId,
    /// The identity provider the link configures (reserved until created).
    pub idp_id: IdpId,
    pub name: String,
    /// May configure the org's identity provider.
    pub sso: bool,
    /// May create SCIM tokens for the org.
    pub scim: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

type Row = (String, String, String, String, bool, bool, OffsetDateTime, Option<OffsetDateTime>, Option<OffsetDateTime>, OffsetDateTime);

const COLS: &str = "id, org_id, idp_id, name, allow_sso, allow_scim, expires_at, last_used_at, revoked_at, created_at";

fn link(r: Row) -> Result<SetupLink> {
    Ok(SetupLink {
        id: id(&r.0)?,
        org_id: id(&r.1)?,
        idp_id: id(&r.2)?,
        name: r.3,
        sso: r.4,
        scim: r.5,
        expires_at: r.6,
        last_used_at: r.7,
        revoked_at: r.8,
        created_at: r.9,
    })
}

/// Creates a setup link for `org_id`; returns it with the plaintext token
/// (shown once, stored hashed).
pub async fn create(tx: &mut AuditedTx, org_id: OrgId, name: &str, sso: bool, scim: bool, expires_at: OffsetDateTime) -> Result<(SetupLink, NewSecret)> {
    if name.trim().is_empty() || name.len() > 200 {
        return Err(StoreError::Invalid("name must be 1-200 characters".into()));
    }
    if !sso && !scim {
        return Err(StoreError::Invalid("a setup link must allow sso, scim or both".into()));
    }
    let secret = generate_secret(SecretKind::Setup);
    let lid = SetupLinkId::generate();
    let created_by = tx.ctx().actor.id.map(|z| z.to_string());
    let r: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO setup_links (id, tenant_id, org_id, idp_id, name, allow_sso, allow_scim, token_hash, expires_at, created_by)
         SELECT $1, $2, o.id, $4, $5, $6, $7, $8, $9, $10 FROM orgs o WHERE o.id = $3 AND o.tenant_id = $2
         RETURNING {COLS}"
    )))
    .bind(lid.to_string())
    .bind(tx.ctx().tenant_id.to_string())
    .bind(org_id.to_string())
    .bind(IdpId::generate().to_string())
    .bind(name)
    .bind(sso)
    .bind(scim)
    .bind(&secret.hash[..])
    .bind(expires_at)
    .bind(created_by)
    .fetch_optional(tx.conn())
    .await?
    .ok_or(StoreError::NotFound)?;
    tx.record(Event::new(EventType::SetupLinkCreated).resource(lid).org(org_id).data(json!({
        "name": name, "sso": sso, "scim": scim, "expires_at": expires_at.unix_timestamp(),
    })));
    Ok((link(r)?, secret))
}

pub async fn list(pool: &PgPool, tenant_id: TenantId, org_id: OrgId) -> Result<Vec<SetupLink>> {
    let rows: Vec<Row> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM setup_links WHERE tenant_id = $1 AND org_id = $2 ORDER BY created_at DESC, id")))
            .bind(tenant_id.to_string())
            .bind(org_id.to_string())
            .fetch_all(pool)
            .await?;
    rows.into_iter().map(link).collect()
}

pub async fn get(pool: &PgPool, tenant_id: TenantId, lid: SetupLinkId) -> Result<SetupLink> {
    let r: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM setup_links WHERE id = $1 AND tenant_id = $2")))
        .bind(lid.to_string())
        .bind(tenant_id.to_string())
        .fetch_one(pool)
        .await?;
    link(r)
}

/// Revokes a setup link. What it configured (the identity provider, SCIM
/// tokens) stays.
pub async fn revoke(tx: &mut AuditedTx, lid: SetupLinkId) -> Result<()> {
    let row: Option<(String,)> =
        sqlx::query_as("UPDATE setup_links SET revoked_at = now() WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL RETURNING org_id")
            .bind(lid.to_string())
            .bind(tx.ctx().tenant_id.to_string())
            .fetch_optional(tx.conn())
            .await?;
    let Some((org,)) = row else { return Err(StoreError::NotFound) };
    tx.record(Event::new(EventType::SetupLinkRevoked).resource(lid).org(id(&org)?));
    Ok(())
}

/// Resolves a presented setup token within a tenant: only a link that is
/// neither revoked nor expired.
pub async fn authenticate(pool: &PgPool, tenant_id: TenantId, plaintext: &str) -> Result<Option<SetupLink>> {
    let hash = hash_secret(plaintext);
    let r: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE setup_links SET last_used_at = now()
          WHERE token_hash = $1 AND tenant_id = $2 AND revoked_at IS NULL AND expires_at > now()
          RETURNING {COLS}"
    )))
    .bind(&hash[..])
    .bind(tenant_id.to_string())
    .fetch_optional(pool)
    .await?;
    r.map(link).transpose()
}
