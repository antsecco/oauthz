//! Org membership: a `memberships` row (who is in which org, and how they
//! got there) plus the authorization tuple granting the role.

use oauthz_authz::{ObjectRef, Tuple};
use oauthz_domain::Principal;
use oauthz_zid::{MemberId, OrgId, TenantId, Zid};
use serde::Serialize;
use serde_json::json;
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::audit::{AuditedTx, Event, EventType};
use crate::error::{Result, StoreError};
use crate::tuples::write_tuples;

pub const ROLES: [&str; 3] = ["member", "admin", "owner"];

#[derive(Debug, Clone, Serialize)]
pub struct Membership {
    pub org_id: String,
    pub principal_type: String,
    pub principal_id: String,
    pub roles: Vec<String>,
    pub source: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

fn principal_zid(p: Principal) -> Zid {
    match p {
        Principal::User(u) => u.into(),
        Principal::ServiceAccount(s) => s.into(),
    }
}

fn principal_type(p: Principal) -> &'static str {
    match p {
        Principal::User(_) => "user",
        Principal::ServiceAccount(_) => "sa",
    }
}

/// Adds `principal` to `org` with `role` (idempotent; extra roles add tuples).
pub async fn add(tx: &mut AuditedTx, org_id: OrgId, principal: Principal, role: &str, source: &str) -> Result<()> {
    if !ROLES.contains(&role) {
        return Err(StoreError::Invalid(format!("role must be one of {ROLES:?}")));
    }
    let tenant_id = tx.ctx().tenant_id;
    let pz = principal_zid(principal);
    // The principal must exist in this tenant.
    let table = match principal {
        Principal::User(_) => "users",
        Principal::ServiceAccount(_) => "service_accounts",
    };
    let exists: Option<(i32,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT 1 FROM {table} WHERE id = $1 AND tenant_id = $2")))
        .bind(pz.to_string())
        .bind(tenant_id.to_string())
        .fetch_optional(tx.conn())
        .await?;
    if exists.is_none() {
        return Err(StoreError::Invalid(format!("{pz} does not exist in this tenant")));
    }
    sqlx::query(
        "INSERT INTO memberships (id, tenant_id, org_id, principal_type, principal_id, source)
         SELECT $1, $2, o.id, $4, $5, $6 FROM orgs o WHERE o.id = $3 AND o.tenant_id = $2
         ON CONFLICT (org_id, principal_id) DO NOTHING",
    )
    .bind(MemberId::generate().to_string())
    .bind(tenant_id.to_string())
    .bind(org_id.to_string())
    .bind(principal_type(principal))
    .bind(pz.to_string())
    .bind(source)
    .execute(tx.conn())
    .await?;
    let tuple = Tuple::new(ObjectRef::from_zid(org_id), role, ObjectRef::from_zid(pz).subject());
    write_tuples(tx.conn(), &tenant_id.to_string(), &[tuple], &[]).await?;
    tx.record(Event::new(EventType::MemberAdded).resource(pz).org(org_id).data(json!({"principal": pz, "role": role, "source": source})));
    Ok(())
}

/// Removes `principal` from `org` (all roles held directly on the org).
pub async fn remove(tx: &mut AuditedTx, org_id: OrgId, principal: Principal) -> Result<()> {
    let tenant_id = tx.ctx().tenant_id;
    let pz = principal_zid(principal);
    let r = sqlx::query("DELETE FROM memberships WHERE tenant_id = $1 AND org_id = $2 AND principal_id = $3")
        .bind(tenant_id.to_string())
        .bind(org_id.to_string())
        .bind(pz.to_string())
        .execute(tx.conn())
        .await?;
    if r.rows_affected() == 0 {
        return Err(StoreError::NotFound);
    }
    let deletes: Vec<Tuple> = ROLES.iter().map(|role| Tuple::new(ObjectRef::from_zid(org_id), *role, ObjectRef::from_zid(pz).subject())).collect();
    write_tuples(tx.conn(), &tenant_id.to_string(), &[], &deletes).await?;
    tx.record(Event::new(EventType::MemberRemoved).resource(pz).org(org_id).data(json!({"principal": pz})));
    Ok(())
}

pub async fn list(pool: &PgPool, tenant_id: TenantId, org_id: OrgId, page: crate::Keyset<'_>) -> Result<Vec<Membership>> {
    let rows: Vec<(String, String, String, OffsetDateTime, Vec<String>)> = sqlx::query_as(
        "SELECT m.principal_type, m.principal_id, m.source, m.created_at,
                COALESCE(array_agg(t.relation ORDER BY t.relation) FILTER (WHERE t.relation IS NOT NULL), '{}')
           FROM memberships m
           LEFT JOIN relation_tuples t
             ON t.tenant_id = m.tenant_id AND t.object_type = 'org' AND t.object_id = m.org_id
            AND t.subject_type = m.principal_type AND t.subject_id = m.principal_id AND t.subject_relation = ''
          WHERE m.tenant_id = $1 AND m.org_id = $2 AND ($3::text IS NULL OR m.principal_id COLLATE \"C\" > $3)
          GROUP BY m.principal_type, m.principal_id, m.source, m.created_at
          ORDER BY m.principal_id COLLATE \"C\" LIMIT $4",
    )
    .bind(tenant_id.to_string())
    .bind(org_id.to_string())
    .bind(page.after)
    .bind(page.limit)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(principal_type, principal_id, source, created_at, roles)| Membership {
            org_id: org_id.to_string(),
            principal_type,
            principal_id,
            roles,
            source,
            created_at,
        })
        .collect())
}

/// Every org membership of a principal, with its direct roles.
pub async fn of_principal(pool: &PgPool, tenant_id: TenantId, principal_id: &str) -> Result<Vec<Membership>> {
    let rows: Vec<(String, String, String, String, OffsetDateTime, Vec<String>)> = sqlx::query_as(
        "SELECT m.org_id, m.principal_type, m.principal_id, m.source, m.created_at,
                COALESCE(array_agg(t.relation ORDER BY t.relation) FILTER (WHERE t.relation IS NOT NULL), '{}')
           FROM memberships m
           LEFT JOIN relation_tuples t
             ON t.tenant_id = m.tenant_id AND t.object_type = 'org' AND t.object_id = m.org_id
            AND t.subject_type = m.principal_type AND t.subject_id = m.principal_id AND t.subject_relation = ''
          WHERE m.tenant_id = $1 AND m.principal_id = $2
          GROUP BY m.org_id, m.principal_type, m.principal_id, m.source, m.created_at
          ORDER BY m.created_at",
    )
    .bind(tenant_id.to_string())
    .bind(principal_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(org_id, principal_type, principal_id, source, created_at, roles)| Membership { org_id, principal_type, principal_id, roles, source, created_at })
        .collect())
}

/// Replaces a member's roles on an org.
pub async fn set_roles(tx: &mut AuditedTx, org_id: OrgId, principal: Principal, roles: &[String]) -> Result<()> {
    if roles.is_empty() || roles.iter().any(|r| !ROLES.contains(&r.as_str())) {
        return Err(StoreError::Invalid(format!("roles must be a non-empty subset of {ROLES:?}")));
    }
    let tenant_id = tx.ctx().tenant_id;
    let pz = principal_zid(principal);
    let exists: Option<(i32,)> = sqlx::query_as("SELECT 1 FROM memberships WHERE tenant_id = $1 AND org_id = $2 AND principal_id = $3")
        .bind(tenant_id.to_string())
        .bind(org_id.to_string())
        .bind(pz.to_string())
        .fetch_optional(tx.conn())
        .await?;
    if exists.is_none() {
        return Err(StoreError::NotFound);
    }
    let subject = ObjectRef::from_zid(pz).subject();
    let deletes: Vec<Tuple> =
        ROLES.iter().filter(|r| !roles.iter().any(|x| x == *r)).map(|r| Tuple::new(ObjectRef::from_zid(org_id), *r, subject.clone())).collect();
    let writes: Vec<Tuple> = roles.iter().map(|r| Tuple::new(ObjectRef::from_zid(org_id), r, subject.clone())).collect();
    write_tuples(tx.conn(), &tenant_id.to_string(), &writes, &deletes).await?;
    tx.record(Event::new(EventType::MemberAdded).resource(pz).org(org_id).data(json!({"principal": pz, "roles": roles})));
    Ok(())
}
