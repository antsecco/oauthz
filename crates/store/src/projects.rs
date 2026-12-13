//! Projects group applications under an org.

use oauthz_authz::{ObjectRef, Tuple};
use oauthz_zid::{OrgId, ProjectId, TenantId, UserId};
use serde::Serialize;
use serde_json::json;
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::audit::{AuditedTx, Event, EventType};
use crate::error::{Result, StoreError, id};
use crate::tenants::validate_slug;
use crate::tuples::write_tuples;

const USER_ROLES: [&str; 3] = ["owner", "editor", "viewer"];

#[derive(Serialize, sqlx::FromRow)]
pub struct UserGrant {
    pub user_id: String,
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Project {
    pub id: ProjectId,
    pub tenant_id: TenantId,
    pub org_id: OrgId,
    pub slug: String,
    pub name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(sqlx::FromRow)]
struct Row {
    id: String,
    tenant_id: String,
    org_id: String,
    slug: String,
    name: String,
    created_at: OffsetDateTime,
}

impl TryFrom<Row> for Project {
    type Error = StoreError;
    fn try_from(r: Row) -> Result<Self> {
        Ok(Project { id: id(&r.id)?, tenant_id: id(&r.tenant_id)?, org_id: id(&r.org_id)?, slug: r.slug, name: r.name, created_at: r.created_at })
    }
}

const COLS: &str = "id, tenant_id, org_id, slug, name, created_at";

pub async fn user_grants(pool: &PgPool, tenant_id: TenantId, project_id: ProjectId, page: crate::Keyset<'_>) -> Result<Vec<UserGrant>> {
    Ok(sqlx::query_as(
        "SELECT subject_id AS user_id, array_agg(relation ORDER BY relation) AS roles FROM relation_tuples
         WHERE tenant_id = $1 AND object_type = 'project' AND object_id = $2
           AND subject_type = 'user' AND subject_relation = '' AND relation = ANY($3)
           AND ($4::text IS NULL OR subject_id COLLATE \"C\" > $4)
         GROUP BY subject_id ORDER BY subject_id COLLATE \"C\" LIMIT $5",
    )
    .bind(tenant_id.to_string())
    .bind(project_id.to_string())
    .bind(USER_ROLES.as_slice())
    .bind(page.after)
    .bind(page.limit)
    .fetch_all(pool)
    .await?)
}

/// Replaces the user's direct grant and leaves inherited access intact.
pub async fn set_user_grant(tx: &mut AuditedTx, project_id: ProjectId, user_id: UserId, role: Option<&str>) -> Result<()> {
    if role.is_some_and(|role| !USER_ROLES.contains(&role)) {
        return Err(StoreError::Invalid("project role must be owner, editor or viewer".into()));
    }
    let tenant = tx.ctx().tenant_id.to_string();
    let org: String = sqlx::query_scalar("SELECT org_id FROM projects WHERE id = $1 AND tenant_id = $2 FOR UPDATE")
        .bind(project_id.to_string())
        .bind(&tenant)
        .fetch_optional(tx.conn())
        .await?
        .ok_or(StoreError::NotFound)?;
    if role.is_some() {
        sqlx::query_scalar::<_, i32>("SELECT 1 FROM users WHERE id = $1 AND tenant_id = $2 FOR KEY SHARE")
            .bind(user_id.to_string())
            .bind(&tenant)
            .fetch_optional(tx.conn())
            .await?
            .ok_or(StoreError::NotFound)?;
    }
    let object = ObjectRef::from_zid(project_id);
    let subject = ObjectRef::from_zid(user_id).subject();
    let writes: Vec<_> = role.into_iter().map(|role| Tuple::new(object.clone(), role, subject.clone())).collect();
    let deletes: Vec<_> = USER_ROLES.iter().filter(|&&r| Some(r) != role).map(|&r| Tuple::new(object.clone(), r, subject.clone())).collect();
    write_tuples(tx.conn(), &tenant, &writes, &deletes).await?;
    tx.record(Event::new(EventType::AuthzTuplesWritten).resource(project_id).org(id::<OrgId>(&org)?).data(json!({"writes": writes, "deletes": deletes})));
    Ok(())
}

pub async fn create(tx: &mut AuditedTx, org_id: OrgId, slug: &str, name: &str) -> Result<Project> {
    validate_slug(slug)?;
    let tenant_id = tx.ctx().tenant_id;
    let pid = ProjectId::generate();
    let row: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO projects (id, tenant_id, org_id, slug, name)
         SELECT $1, $2, o.id, $4, $5 FROM orgs o WHERE o.id = $3 AND o.tenant_id = $2
         RETURNING {COLS}"
    )))
    .bind(pid.to_string())
    .bind(tenant_id.to_string())
    .bind(org_id.to_string())
    .bind(slug)
    .bind(name)
    .fetch_optional(tx.conn())
    .await?
    .ok_or(StoreError::NotFound)?;
    let p = Project::try_from(row)?;
    let link = Tuple::new(ObjectRef::from_zid(p.id), "org", ObjectRef::from_zid(org_id));
    write_tuples(tx.conn(), &tenant_id.to_string(), &[link], &[]).await?;
    tx.record(Event::new(EventType::ProjectCreated).resource(p.id).org(org_id).data(json!({"slug": slug, "name": name})));
    Ok(p)
}

pub async fn get(pool: &PgPool, tenant_id: TenantId, project_id: ProjectId) -> Result<Project> {
    sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM projects WHERE id = $1 AND tenant_id = $2")))
        .bind(project_id.to_string())
        .bind(tenant_id.to_string())
        .fetch_one(pool)
        .await?
        .try_into()
}

pub async fn list(pool: &PgPool, tenant_id: TenantId, org_id: Option<OrgId>, page: crate::Keyset<'_>) -> Result<Vec<Project>> {
    sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM projects WHERE tenant_id = $1 AND ($2::text IS NULL OR org_id = $2) AND ($3::text IS NULL OR id COLLATE \"C\" > $3)
          ORDER BY id COLLATE \"C\" LIMIT $4"
    )))
    .bind(tenant_id.to_string())
    .bind(org_id.map(|o| o.to_string()))
    .bind(page.after)
    .bind(page.limit)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(Project::try_from)
    .collect()
}

pub async fn update(tx: &mut AuditedTx, project_id: ProjectId, name: &str) -> Result<Project> {
    if name.trim().is_empty() || name.len() > 200 {
        return Err(StoreError::Invalid("name must be 1-200 characters".into()));
    }
    let tenant_id = tx.ctx().tenant_id;
    let row: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!("UPDATE projects SET name = $3 WHERE id = $1 AND tenant_id = $2 RETURNING {COLS}")))
        .bind(project_id.to_string())
        .bind(tenant_id.to_string())
        .bind(name)
        .fetch_one(tx.conn())
        .await?;
    let p = Project::try_from(row)?;
    tx.record(Event::new(EventType::ProjectUpdated).resource(p.id).org(p.org_id).data(json!({"name": name})));
    Ok(p)
}

/// Deletes a project and its apps; tuples naming any of them are removed.
pub async fn delete(tx: &mut AuditedTx, project_id: ProjectId) -> Result<()> {
    let tenant_id = tx.ctx().tenant_id.to_string();
    let apps: Vec<(String,)> = sqlx::query_as("SELECT id FROM apps WHERE project_id = $1 AND tenant_id = $2")
        .bind(project_id.to_string())
        .bind(&tenant_id)
        .fetch_all(tx.conn())
        .await?;
    let row: Option<(String,)> = sqlx::query_as("DELETE FROM projects WHERE id = $1 AND tenant_id = $2 RETURNING org_id")
        .bind(project_id.to_string())
        .bind(&tenant_id)
        .fetch_optional(tx.conn())
        .await?;
    let Some((org,)) = row else { return Err(StoreError::NotFound) };
    crate::tuples::delete_object(tx.conn(), &tenant_id, &project_id.to_string()).await?;
    for (a,) in &apps {
        crate::tuples::delete_object(tx.conn(), &tenant_id, a).await?;
    }
    let org: OrgId = id(&org)?;
    tx.record(Event::new(EventType::ProjectDeleted).resource(project_id).org(org).data(json!({"apps": apps.len()})));
    Ok(())
}
