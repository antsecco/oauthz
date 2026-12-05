//! Service accounts and personal access tokens.

use oauthz_domain::token::{
    NewSecret, PersonalAccessToken, SecretKind, generate_secret, hash_secret,
};
use oauthz_domain::{Principal, ServiceAccount};
use oauthz_zid::{OrgId, PatId, ServiceAccountId, TenantId, Zid};
use serde_json::json;
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::audit::{AuditedTx, Event, EventType};
use crate::error::{Result, StoreError, id};

pub async fn create_service_account(
    tx: &mut AuditedTx,
    org_id: Option<OrgId>,
    name: &str,
    description: Option<&str>,
) -> Result<ServiceAccount> {
    if name.trim().is_empty() || name.len() > 200 {
        return Err(StoreError::Invalid("name must be 1-200 characters".into()));
    }
    let tenant_id = tx.ctx().tenant_id;
    let sid = ServiceAccountId::generate();
    let (created_at,): (OffsetDateTime,) = sqlx::query_as(
        "INSERT INTO service_accounts (id, tenant_id, org_id, name, description)
         VALUES ($1, $2, $3, $4, $5) RETURNING created_at",
    )
    .bind(sid.to_string())
    .bind(tenant_id.to_string())
    .bind(org_id.map(|o| o.to_string()))
    .bind(name)
    .bind(description)
    .fetch_one(tx.conn())
    .await?;
    tx.record(
        Event::new(EventType::ServiceAccountCreated)
            .resource(sid)
            .org_opt(org_id)
            .data(json!({"name": name})),
    );
    Ok(ServiceAccount {
        id: sid,
        tenant_id,
        org_id,
        name: name.to_owned(),
        description: description.map(str::to_owned),
        disabled: false,
        created_at,
    })
}

fn principal_parts(p: Principal) -> (&'static str, String) {
    match p {
        Principal::User(u) => ("user", u.to_string()),
        Principal::ServiceAccount(s) => ("sa", s.to_string()),
    }
}

fn principal_from(kind: &str, pid: &str) -> Result<Principal> {
    Ok(match kind {
        "user" => Principal::User(id(pid)?),
        "sa" => Principal::ServiceAccount(id(pid)?),
        other => return Err(StoreError::Corrupt(format!("principal type {other}"))),
    })
}

pub struct NewPat<'a> {
    pub owner: Principal,
    pub name: &'a str,
    pub scopes: Vec<String>,
    pub org_id: Option<OrgId>,
    pub expires_at: Option<OffsetDateTime>,
}

/// Creates a PAT in the context tenant. The plaintext is returned once.
pub async fn create_pat(
    tx: &mut AuditedTx,
    new: NewPat<'_>,
) -> Result<(PersonalAccessToken, NewSecret)> {
    let tenant_id = tx.ctx().tenant_id;
    let (owner_type, owner_id) = principal_parts(new.owner);
    // The owner must exist in this tenant.
    let table = if owner_type == "user" {
        "users"
    } else {
        "service_accounts"
    };
    let exists: Option<(i32,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT 1 FROM {table} WHERE id = $1 AND tenant_id = $2"
    )))
    .bind(&owner_id)
    .bind(tenant_id.to_string())
    .fetch_optional(tx.conn())
    .await?;
    exists
        .ok_or_else(|| StoreError::Invalid("token owner does not exist in this tenant".into()))?;

    let secret = generate_secret(SecretKind::Pat);
    let pid = PatId::generate();
    let created_by = tx.ctx().actor.id.map(|z| z.to_string());
    let (created_at,): (OffsetDateTime,) = sqlx::query_as(
        "INSERT INTO personal_access_tokens
            (id, tenant_id, owner_type, owner_id, name, token_hash, scopes, org_id, expires_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING created_at",
    )
    .bind(pid.to_string())
    .bind(tenant_id.to_string())
    .bind(owner_type)
    .bind(&owner_id)
    .bind(new.name)
    .bind(&secret.hash[..])
    .bind(&new.scopes)
    .bind(new.org_id.map(|o| o.to_string()))
    .bind(new.expires_at)
    .bind(created_by)
    .fetch_one(tx.conn())
    .await?;
    tx.record(
        Event::new(EventType::PatCreated)
            .resource(pid)
            .org_opt(new.org_id)
            .data(json!({"name": new.name, "owner": owner_id, "scopes": new.scopes})),
    );
    let pat = PersonalAccessToken {
        id: pid,
        tenant_id,
        owner: new.owner,
        name: new.name.to_owned(),
        scopes: new.scopes,
        org_id: new.org_id,
        expires_at: new.expires_at,
        last_used_at: None,
        created_at,
    };
    Ok((pat, secret))
}

/// A PAT that successfully authenticated a request.
#[derive(Debug, Clone)]
pub struct PatAuth {
    pub pat_id: PatId,
    pub tenant_id: TenantId,
    pub owner: Principal,
    pub scopes: Vec<String>,
    pub org_id: Option<OrgId>,
}

impl PatAuth {
    pub fn owner_zid(&self) -> Zid {
        match self.owner {
            Principal::User(u) => u.into(),
            Principal::ServiceAccount(s) => s.into(),
        }
    }
}

/// (id, tenant_id, owner_type, owner_id, scopes, org_id)
type PatRow = (String, String, String, String, Vec<String>, Option<String>);

/// Looks up a presented PAT. Returns `None` for unknown, revoked or expired
/// tokens, and for tokens whose owner is disabled.
pub async fn authenticate_pat(pool: &PgPool, plaintext: &str) -> Result<Option<PatAuth>> {
    let hash = hash_secret(plaintext);
    let row: Option<PatRow> = sqlx::query_as(
        "SELECT p.id, p.tenant_id, p.owner_type, p.owner_id, p.scopes, p.org_id
           FROM personal_access_tokens p
           LEFT JOIN service_accounts sa ON p.owner_type = 'sa' AND sa.id = p.owner_id
           LEFT JOIN users u ON p.owner_type = 'user' AND u.id = p.owner_id
          WHERE p.token_hash = $1
            AND p.revoked_at IS NULL
            AND (p.expires_at IS NULL OR p.expires_at > now())
            AND (sa.id IS NOT NULL AND NOT sa.disabled OR u.id IS NOT NULL AND u.state = 'active')",
    )
    .bind(&hash[..])
    .fetch_optional(pool)
    .await?;
    let Some((pid, tid, otype, oid, scopes, org)) = row else {
        return Ok(None);
    };
    // Coarse last-used tracking (at most once a minute per token).
    sqlx::query(
        "UPDATE personal_access_tokens SET last_used_at = now()
          WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')",
    )
    .bind(&pid)
    .execute(pool)
    .await?;
    Ok(Some(PatAuth {
        pat_id: id(&pid)?,
        tenant_id: id(&tid)?,
        owner: principal_from(&otype, &oid)?,
        scopes,
        org_id: org.as_deref().map(id).transpose()?,
    }))
}

pub async fn get_service_account(
    pool: &PgPool,
    tenant_id: TenantId,
    sa_id: ServiceAccountId,
) -> Result<ServiceAccount> {
    let r: (String, Option<String>, String, Option<String>, bool, OffsetDateTime) = sqlx::query_as(
        "SELECT id, org_id, name, description, disabled, created_at FROM service_accounts WHERE id = $1 AND tenant_id = $2",
    )
    .bind(sa_id.to_string())
    .bind(tenant_id.to_string())
    .fetch_one(pool)
    .await?;
    Ok(ServiceAccount {
        id: id(&r.0)?,
        tenant_id,
        org_id: r.1.as_deref().map(id).transpose()?,
        name: r.2,
        description: r.3,
        disabled: r.4,
        created_at: r.5,
    })
}

type SaRow = (String, Option<String>, String, Option<String>, bool, OffsetDateTime);

fn sa_from(tenant_id: TenantId, r: SaRow) -> Result<ServiceAccount> {
    Ok(ServiceAccount {
        id: id(&r.0)?,
        tenant_id,
        org_id: r.1.as_deref().map(id).transpose()?,
        name: r.2,
        description: r.3,
        disabled: r.4,
        created_at: r.5,
    })
}

/// Service accounts of the tenant; `org` = `Some(None)` lists tenant-level
/// ones only, `Some(Some(o))` those of one org, `None` all.
pub async fn list_service_accounts(
    pool: &PgPool,
    tenant_id: TenantId,
    org: Option<Option<OrgId>>,
) -> Result<Vec<ServiceAccount>> {
    let rows: Vec<SaRow> = sqlx::query_as(
        "SELECT id, org_id, name, description, disabled, created_at FROM service_accounts
          WHERE tenant_id = $1
            AND (NOT $2 OR ($3::text IS NULL AND org_id IS NULL) OR org_id = $3)
          ORDER BY name",
    )
    .bind(tenant_id.to_string())
    .bind(org.is_some())
    .bind(org.flatten().map(|o| o.to_string()))
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(|r| sa_from(tenant_id, r)).collect()
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaPatch {
    pub name: Option<String>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub description: Option<Option<String>>,
    pub disabled: Option<bool>,
}

pub async fn update_service_account(tx: &mut AuditedTx, sa_id: ServiceAccountId, p: &SaPatch) -> Result<ServiceAccount> {
    if let Some(n) = &p.name
        && (n.trim().is_empty() || n.len() > 200)
    {
        return Err(StoreError::Invalid("name must be 1-200 characters".into()));
    }
    let tenant_id = tx.ctx().tenant_id;
    let r: SaRow = sqlx::query_as(
        "UPDATE service_accounts SET name = COALESCE($3, name),
                description = CASE WHEN $4 THEN $5 ELSE description END,
                disabled = COALESCE($6, disabled)
          WHERE id = $1 AND tenant_id = $2
          RETURNING id, org_id, name, description, disabled, created_at",
    )
    .bind(sa_id.to_string())
    .bind(tenant_id.to_string())
    .bind(&p.name)
    .bind(p.description.is_some())
    .bind(p.description.clone().flatten())
    .bind(p.disabled)
    .fetch_one(tx.conn())
    .await?;
    let sa = sa_from(tenant_id, r)?;
    tx.record(
        Event::new(EventType::ServiceAccountUpdated)
            .resource(sa.id)
            .org_opt(sa.org_id)
            .data(json!({"name": p.name, "disabled": p.disabled})),
    );
    Ok(sa)
}

pub async fn delete_service_account(tx: &mut AuditedTx, sa_id: ServiceAccountId) -> Result<()> {
    let tenant_id = tx.ctx().tenant_id.to_string();
    let row: Option<(Option<String>,)> =
        sqlx::query_as("DELETE FROM service_accounts WHERE id = $1 AND tenant_id = $2 RETURNING org_id")
            .bind(sa_id.to_string())
            .bind(&tenant_id)
            .fetch_optional(tx.conn())
            .await?;
    let Some((org,)) = row else { return Err(StoreError::NotFound) };
    let sid = sa_id.to_string();
    crate::tuples::delete_object(tx.conn(), &tenant_id, &sid).await?;
    for table in ["memberships WHERE tenant_id = $1 AND principal_id = $2", "personal_access_tokens WHERE tenant_id = $1 AND owner_id = $2"] {
        sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM {table}")))
            .bind(&tenant_id)
            .bind(&sid)
            .execute(tx.conn())
            .await?;
    }
    let org: Option<OrgId> = org.as_deref().map(id).transpose()?;
    tx.record(Event::new(EventType::ServiceAccountDeleted).resource(sa_id).org_opt(org));
    Ok(())
}

/// PATs of an owner (no secret material), newest first, revoked included.
pub async fn list_pats(pool: &PgPool, tenant_id: TenantId, owner: Principal) -> Result<Vec<serde_json::Value>> {
    let (_, owner_id) = principal_parts(owner);
    #[allow(clippy::type_complexity)]
    let rows: Vec<(String, String, Vec<String>, Option<String>, Option<OffsetDateTime>, Option<OffsetDateTime>, Option<OffsetDateTime>, OffsetDateTime)> =
        sqlx::query_as(
            "SELECT id, name, scopes, org_id, expires_at, last_used_at, revoked_at, created_at
               FROM personal_access_tokens WHERE tenant_id = $1 AND owner_id = $2 ORDER BY created_at DESC",
        )
        .bind(tenant_id.to_string())
        .bind(&owner_id)
        .fetch_all(pool)
        .await?;
    let ts = |t: Option<OffsetDateTime>| {
        t.and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok())
    };
    Ok(rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.0, "name": r.1, "scopes": r.2, "org_id": r.3,
                "expires_at": ts(r.4), "last_used_at": ts(r.5), "revoked_at": ts(r.6), "created_at": ts(Some(r.7)),
                "active": r.6.is_none() && r.4.is_none_or(|e| e > OffsetDateTime::now_utc()),
            })
        })
        .collect())
}

/// Revokes one of an owner's PATs.
pub async fn revoke_pat(tx: &mut AuditedTx, owner: Principal, pat_id: PatId) -> Result<()> {
    let (_, owner_id) = principal_parts(owner);
    let row: Option<(Option<String>,)> = sqlx::query_as(
        "UPDATE personal_access_tokens SET revoked_at = now()
          WHERE id = $1 AND tenant_id = $2 AND owner_id = $3 AND revoked_at IS NULL RETURNING org_id",
    )
    .bind(pat_id.to_string())
    .bind(tx.ctx().tenant_id.to_string())
    .bind(&owner_id)
    .fetch_optional(tx.conn())
    .await?;
    let Some((org,)) = row else { return Err(StoreError::NotFound) };
    let org: Option<OrgId> = org.as_deref().map(id).transpose()?;
    tx.record(Event::new(EventType::PatRevoked).resource(pat_id).org_opt(org).data(json!({"owner": owner_id})));
    Ok(())
}
