//! Custom roles: named bundles of built-in permissions on a scope (the tenant
//! or an org), assignable to users, service accounts and teams.
//!
//! A role is a ReBAC userset. Its permissions are tuples
//! `<scope>#<permission>@role:<id>#assignee` and its assignments are tuples
//! `role:<id>#assignee@<subject>`, so a role "imports" built-in roles such as
//! `impersonator` or `admin` and every check sees them through the normal
//! rewrite rules. Guarding who may create, change and assign roles (one may
//! only delegate what one holds) is the API layer's job.

use oauthz_authz::{ObjectRef, SubjectRef, Tuple};
use oauthz_zid::{Kind, OrgId, RoleId, TenantId, Zid};
use serde::Serialize;
use serde_json::json;
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::audit::{AuditedTx, Event, EventType};
use crate::error::{Result, StoreError, id};
use crate::tenants::validate_slug;
use crate::tuples::write_tuples;

/// A built-in permission a custom role can import.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Permission {
    pub key: &'static str,
    pub name: &'static str,
    pub description: &'static str,
}

/// Permissions a tenant-wide role can import (relations on `tenant`).
pub const TENANT_PERMISSIONS: &[Permission] = &[
    Permission { key: "admin", name: "Tenant administrator", description: "Manage everything in the tenant: settings, orgs, users, apps, keys." },
    Permission { key: "member", name: "Tenant member", description: "Basic membership of the tenant." },
    Permission { key: "auditor", name: "Auditor", description: "Read the tenant's audit log." },
    Permission {
        key: "impersonator",
        name: "Impersonator",
        description: "Sign in as any user of the tenant (except super admins and, unless also an admin, tenant admins). Every action is audited.",
    },
];

/// Permissions an org role can import (relations on `org`, inherited by sub-orgs).
pub const ORG_PERMISSIONS: &[Permission] = &[
    Permission { key: "owner", name: "Owner", description: "Full control of the org and its sub-orgs, including deleting it." },
    Permission { key: "admin", name: "Administrator", description: "Manage the org, its members, teams, projects and apps." },
    Permission { key: "member", name: "Member", description: "Basic membership of the org." },
    Permission { key: "impersonator", name: "Impersonator", description: "Sign in as members of the org and its sub-orgs. Every action is audited." },
];

pub fn permissions_for(org: Option<OrgId>) -> &'static [Permission] {
    if org.is_some() { ORG_PERMISSIONS } else { TENANT_PERMISSIONS }
}

#[derive(Debug, Clone, Serialize)]
pub struct Role {
    pub id: RoleId,
    pub tenant_id: TenantId,
    /// `None`: tenant-wide.
    pub org_id: Option<OrgId>,
    pub key: String,
    pub name: String,
    pub description: Option<String>,
    pub permissions: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl Role {
    /// The object the role's permissions are granted on.
    pub fn scope(&self) -> ObjectRef {
        match self.org_id {
            Some(o) => ObjectRef::from_zid(o),
            None => ObjectRef::from_zid(self.tenant_id),
        }
    }

    fn assignees(&self) -> SubjectRef {
        ObjectRef::from_zid(self.id).userset("assignee")
    }

    fn grant(&self, permission: &str) -> Tuple {
        Tuple { object: self.scope(), relation: permission.into(), subject: self.assignees() }
    }
}

type Row = (String, String, Option<String>, String, String, Option<String>, Vec<String>, OffsetDateTime, OffsetDateTime);
const COLS: &str = "id, tenant_id, org_id, key, name, description, permissions, created_at, updated_at";

fn role(r: Row) -> Result<Role> {
    Ok(Role {
        id: id(&r.0)?,
        tenant_id: id(&r.1)?,
        org_id: r.2.as_deref().map(id).transpose()?,
        key: r.3,
        name: r.4,
        description: r.5,
        permissions: r.6,
        created_at: r.7,
        updated_at: r.8,
    })
}

fn check_name(name: &str) -> Result<()> {
    if name.trim().is_empty() || name.len() > 200 {
        return Err(StoreError::Invalid("name must be 1-200 characters".into()));
    }
    Ok(())
}

/// Validates and normalizes (sorts, dedups) a permission list for a scope.
pub fn normalize_permissions(org: Option<OrgId>, perms: &[String]) -> Result<Vec<String>> {
    let allowed = permissions_for(org);
    let mut out: Vec<String> = Vec::new();
    for p in perms {
        if !allowed.iter().any(|a| a.key == p) {
            let keys: Vec<&str> = allowed.iter().map(|a| a.key).collect();
            return Err(StoreError::Invalid(format!("unknown permission {p:?} for this scope; use one of {keys:?}")));
        }
        if !out.contains(p) {
            out.push(p.clone());
        }
    }
    out.sort();
    Ok(out)
}

pub struct NewRole<'a> {
    pub org_id: Option<OrgId>,
    pub key: &'a str,
    pub name: &'a str,
    pub description: Option<&'a str>,
    pub permissions: &'a [String],
}

pub async fn create(tx: &mut AuditedTx, n: NewRole<'_>) -> Result<Role> {
    validate_slug(n.key)?;
    check_name(n.name)?;
    let perms = normalize_permissions(n.org_id, n.permissions)?;
    let tenant_id = tx.ctx().tenant_id;
    if let Some(o) = n.org_id {
        let ok: Option<(i32,)> = sqlx::query_as("SELECT 1 FROM orgs WHERE id = $1 AND tenant_id = $2")
            .bind(o.to_string())
            .bind(tenant_id.to_string())
            .fetch_optional(tx.conn())
            .await?;
        if ok.is_none() {
            return Err(StoreError::NotFound);
        }
    }
    let r: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO roles (id, tenant_id, org_id, key, name, description, permissions) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING {COLS}"
    )))
    .bind(RoleId::generate().to_string())
    .bind(tenant_id.to_string())
    .bind(n.org_id.map(|o| o.to_string()))
    .bind(n.key)
    .bind(n.name)
    .bind(n.description)
    .bind(&perms)
    .fetch_one(tx.conn())
    .await
    .map_err(|e| match &e {
        sqlx::Error::Database(d) if d.is_unique_violation() => StoreError::Conflict(format!("a role with key {:?} already exists here", n.key)),
        _ => e.into(),
    })?;
    let role = role(r)?;
    let link = match role.org_id {
        Some(o) => Tuple::new(ObjectRef::from_zid(role.id), "org", ObjectRef::from_zid(o).subject()),
        None => Tuple::new(ObjectRef::from_zid(role.id), "tenant", ObjectRef::from_zid(tenant_id).subject()),
    };
    let mut writes = vec![link];
    writes.extend(perms.iter().map(|p| role.grant(p)));
    write_tuples(tx.conn(), &tenant_id.to_string(), &writes, &[]).await?;
    tx.record(
        Event::new(EventType::RoleCreated)
            .resource(role.id)
            .org_opt(role.org_id)
            .data(json!({"key": role.key, "name": role.name, "permissions": role.permissions})),
    );
    Ok(role)
}

pub async fn get(pool: &PgPool, tenant_id: TenantId, role_id: RoleId) -> Result<Role> {
    let r: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM roles WHERE id = $1 AND tenant_id = $2")))
        .bind(role_id.to_string())
        .bind(tenant_id.to_string())
        .fetch_one(pool)
        .await?;
    role(r)
}

/// Roles of the tenant: tenant-wide ones and, with `org`, that org's; with
/// `all`, every role of the tenant.
pub async fn list(pool: &PgPool, tenant_id: TenantId, org: Option<OrgId>, all: bool) -> Result<Vec<Role>> {
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM roles WHERE tenant_id = $1 AND ($3 OR ($2::text IS NULL AND org_id IS NULL) OR org_id = $2) ORDER BY org_id NULLS FIRST, name"
    )))
    .bind(tenant_id.to_string())
    .bind(org.map(|o| o.to_string()))
    .bind(all)
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(role).collect()
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolePatch {
    pub name: Option<String>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub description: Option<Option<String>>,
    pub permissions: Option<Vec<String>>,
}

pub async fn update(tx: &mut AuditedTx, current: &Role, p: &RolePatch) -> Result<Role> {
    if let Some(n) = &p.name {
        check_name(n)?;
    }
    let perms = p.permissions.as_deref().map(|ps| normalize_permissions(current.org_id, ps)).transpose()?;
    let tenant_id = tx.ctx().tenant_id;
    let r: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE roles SET name = COALESCE($3, name),
                description = CASE WHEN $4 THEN $5 ELSE description END,
                permissions = COALESCE($6, permissions),
                updated_at = now()
          WHERE id = $1 AND tenant_id = $2 RETURNING {COLS}"
    )))
    .bind(current.id.to_string())
    .bind(tenant_id.to_string())
    .bind(&p.name)
    .bind(p.description.is_some())
    .bind(p.description.clone().flatten())
    .bind(&perms)
    .fetch_one(tx.conn())
    .await?;
    let updated = role(r)?;
    let added: Vec<Tuple> = updated.permissions.iter().filter(|x| !current.permissions.contains(x)).map(|x| updated.grant(x)).collect();
    let removed: Vec<Tuple> = current.permissions.iter().filter(|x| !updated.permissions.contains(x)).map(|x| updated.grant(x)).collect();
    write_tuples(tx.conn(), &tenant_id.to_string(), &added, &removed).await?;
    tx.record(Event::new(EventType::RoleUpdated).resource(updated.id).org_opt(updated.org_id).data(json!({
        "name": p.name,
        "permissions_added": added.iter().map(|t| t.relation.clone()).collect::<Vec<_>>(),
        "permissions_removed": removed.iter().map(|t| t.relation.clone()).collect::<Vec<_>>(),
    })));
    Ok(updated)
}

pub async fn delete(tx: &mut AuditedTx, r: &Role) -> Result<()> {
    let tenant_id = tx.ctx().tenant_id.to_string();
    let n = sqlx::query("DELETE FROM roles WHERE id = $1 AND tenant_id = $2").bind(r.id.to_string()).bind(&tenant_id).execute(tx.conn()).await?.rows_affected();
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    // Removes the grants (subject role#assignee) and the assignments (object role).
    crate::tuples::delete_object(tx.conn(), &tenant_id, &r.id.to_string()).await?;
    tx.record(Event::new(EventType::RoleDeleted).resource(r.id).org_opt(r.org_id).data(json!({"key": r.key})));
    Ok(())
}

/// The ReBAC subject for an assignee id: users and service accounts
/// directly, teams through their members.
pub fn assignee_subject(z: Zid) -> Result<SubjectRef> {
    match z.kind() {
        Kind::User | Kind::ServiceAccount => Ok(ObjectRef::from_zid(z).subject()),
        Kind::Team => Ok(ObjectRef::from_zid(z).userset("member")),
        _ => Err(StoreError::Invalid("roles are assigned to users, service accounts or teams".into())),
    }
}

pub async fn assign(tx: &mut AuditedTx, r: &Role, assignee: Zid) -> Result<()> {
    let subject = assignee_subject(assignee)?;
    let tenant_id = tx.ctx().tenant_id.to_string();
    let table = match assignee.kind() {
        Kind::User => "users",
        Kind::ServiceAccount => "service_accounts",
        _ => "teams",
    };
    let exists: Option<(i32,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT 1 FROM {table} WHERE id = $1 AND tenant_id = $2")))
        .bind(assignee.to_string())
        .bind(&tenant_id)
        .fetch_optional(tx.conn())
        .await?;
    if exists.is_none() {
        return Err(StoreError::Invalid(format!("{assignee} does not exist in this tenant")));
    }
    let t = Tuple { object: ObjectRef::from_zid(r.id), relation: "assignee".into(), subject };
    write_tuples(tx.conn(), &tenant_id, &[t], &[]).await?;
    tx.record(Event::new(EventType::RoleAssigned).resource(r.id).org_opt(r.org_id).data(json!({"assignee": assignee, "role": r.key})));
    Ok(())
}

pub async fn unassign(tx: &mut AuditedTx, r: &Role, assignee: Zid) -> Result<()> {
    let subject = assignee_subject(assignee)?;
    let tenant_id = tx.ctx().tenant_id.to_string();
    let n = sqlx::query(
        "DELETE FROM relation_tuples WHERE tenant_id = $1 AND object_type = 'role' AND object_id = $2 AND relation = 'assignee'
            AND subject_type = $3 AND subject_id = $4 AND subject_relation = $5",
    )
    .bind(&tenant_id)
    .bind(r.id.to_string())
    .bind(&subject.object.object_type)
    .bind(&subject.object.id)
    .bind(subject.relation.clone().unwrap_or_default())
    .execute(tx.conn())
    .await?
    .rows_affected();
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    tx.record(Event::new(EventType::RoleUnassigned).resource(r.id).org_opt(r.org_id).data(json!({"assignee": assignee, "role": r.key})));
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct Assignee {
    /// `user`, `sa` or `team`.
    pub assignee_type: String,
    pub assignee_id: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

pub async fn assignees(pool: &PgPool, tenant_id: TenantId, role_id: RoleId) -> Result<Vec<Assignee>> {
    let rows: Vec<(String, String, OffsetDateTime)> = sqlx::query_as(
        "SELECT subject_type, subject_id, created_at FROM relation_tuples
          WHERE tenant_id = $1 AND object_type = 'role' AND object_id = $2 AND relation = 'assignee' ORDER BY created_at",
    )
    .bind(tenant_id.to_string())
    .bind(role_id.to_string())
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(assignee_type, assignee_id, created_at)| Assignee { assignee_type, assignee_id, created_at }).collect())
}

/// Roles directly assigned to `principal` (not through teams).
pub async fn of_principal(pool: &PgPool, tenant_id: TenantId, principal: Zid) -> Result<Vec<Role>> {
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM roles r WHERE r.tenant_id = $1 AND EXISTS (
            SELECT 1 FROM relation_tuples t WHERE t.tenant_id = r.tenant_id AND t.object_type = 'role' AND t.object_id = r.id
               AND t.relation = 'assignee' AND t.subject_id = $2 AND t.subject_relation = '')
          ORDER BY r.name"
    )))
    .bind(tenant_id.to_string())
    .bind(principal.to_string())
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(role).collect()
}
