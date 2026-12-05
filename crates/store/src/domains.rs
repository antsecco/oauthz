use oauthz_domain::{CustomDomain, DomainStatus, normalize_hostname};
use oauthz_zid::{DomainId, OrgId, TenantId};
use serde_json::json;
use sqlx::PgPool;

use crate::audit::{AuditedTx, Event, EventType};
use crate::error::{Result, StoreError, id};

#[derive(sqlx::FromRow)]
struct Row {
    id: String,
    tenant_id: String,
    org_id: Option<String>,
    hostname: String,
    status: String,
    verification_token: String,
    is_primary: bool,
}

impl TryFrom<Row> for CustomDomain {
    type Error = StoreError;
    fn try_from(r: Row) -> Result<Self> {
        Ok(CustomDomain {
            id: id(&r.id)?,
            tenant_id: id(&r.tenant_id)?,
            org_id: r.org_id.as_deref().map(id).transpose()?,
            hostname: r.hostname,
            status: match r.status.as_str() {
                "verified" => DomainStatus::Verified,
                "failed" => DomainStatus::Failed,
                _ => DomainStatus::Pending,
            },
            verification_token: r.verification_token,
            is_primary: r.is_primary,
        })
    }
}

const COLS: &str = "id, tenant_id, org_id, hostname, status, verification_token, is_primary";

fn random_token() -> String {
    let s = oauthz_domain::token::generate_secret(oauthz_domain::token::SecretKind::Cs);
    // Reuse the CSPRNG-backed generator; strip the prefix for a DNS-friendly value.
    format!("oauthz-verify-{}", &s.plaintext["oaz_cs_".len()..])
}

/// Adds a domain to the context tenant, optionally bound to an org.
/// `reserved_suffix` (the deployment base domain) cannot be claimed.
pub async fn add(
    tx: &mut AuditedTx,
    org_id: Option<OrgId>,
    hostname: &str,
    reserved_suffix: &str,
) -> Result<CustomDomain> {
    let host = normalize_hostname(hostname)
        .ok_or_else(|| StoreError::Invalid(format!("invalid hostname {hostname:?}")))?;
    if !host.contains('.') {
        return Err(StoreError::Invalid(
            "hostname must be fully qualified".into(),
        ));
    }
    if host == reserved_suffix || host.ends_with(&format!(".{reserved_suffix}")) {
        return Err(StoreError::Invalid(format!(
            "hostnames under {reserved_suffix} are reserved"
        )));
    }
    let tenant_id = tx.ctx().tenant_id;
    if let Some(o) = org_id {
        let exists: Option<(i32,)> =
            sqlx::query_as("SELECT 1 FROM orgs WHERE id = $1 AND tenant_id = $2")
                .bind(o.to_string())
                .bind(tenant_id.to_string())
                .fetch_optional(tx.conn())
                .await?;
        exists.ok_or(StoreError::NotFound)?;
    }
    let did = DomainId::generate();
    let row: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO domains (id, tenant_id, org_id, hostname, verification_token)
         VALUES ($1, $2, $3, $4, $5) RETURNING {COLS}"
    )))
    .bind(did.to_string())
    .bind(tenant_id.to_string())
    .bind(org_id.map(|o| o.to_string()))
    .bind(&host)
    .bind(random_token())
    .fetch_one(tx.conn())
    .await?;
    let d = CustomDomain::try_from(row)?;
    tx.record(
        Event::new(EventType::DomainAdded)
            .resource(d.id)
            .org_opt(d.org_id)
            .data(json!({"hostname": d.hostname})),
    );
    Ok(d)
}

pub async fn get(pool: &PgPool, tenant_id: TenantId, domain_id: DomainId) -> Result<CustomDomain> {
    sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM domains WHERE id = $1 AND tenant_id = $2"
    )))
    .bind(domain_id.to_string())
    .bind(tenant_id.to_string())
    .fetch_one(pool)
    .await?
    .try_into()
}

pub async fn list(
    pool: &PgPool,
    tenant_id: TenantId,
    org_id: Option<OrgId>,
) -> Result<Vec<CustomDomain>> {
    sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM domains WHERE tenant_id = $1 AND ($2::text IS NULL OR org_id = $2) ORDER BY hostname"
    )))
    .bind(tenant_id.to_string())
    .bind(org_id.map(|o| o.to_string()))
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(CustomDomain::try_from)
    .collect()
}

/// Records the outcome of a verification attempt.
pub async fn set_verification(
    tx: &mut AuditedTx,
    d: &CustomDomain,
    ok: bool,
    detail: &str,
) -> Result<CustomDomain> {
    let row: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE domains SET status = $3, verified_at = CASE WHEN $3 = 'verified' THEN now() ELSE verified_at END
          WHERE id = $1 AND tenant_id = $2 RETURNING {COLS}"
    )))
    .bind(d.id.to_string())
    .bind(d.tenant_id.to_string())
    .bind(if ok { "verified" } else { "failed" })
    .fetch_one(tx.conn())
    .await?;
    let kind = if ok {
        EventType::DomainVerified
    } else {
        EventType::DomainVerifyFailed
    };
    tx.record(
        Event::new(kind)
            .resource(d.id)
            .org_opt(d.org_id)
            .data(json!({"hostname": d.hostname, "detail": detail})),
    );
    row.try_into()
}

pub async fn delete(tx: &mut AuditedTx, d: &CustomDomain) -> Result<()> {
    sqlx::query("DELETE FROM domains WHERE id = $1 AND tenant_id = $2")
        .bind(d.id.to_string())
        .bind(d.tenant_id.to_string())
        .execute(tx.conn())
        .await?;
    tx.record(
        Event::new(EventType::DomainRemoved)
            .resource(d.id)
            .org_opt(d.org_id)
            .data(json!({"hostname": d.hostname})),
    );
    Ok(())
}
