use oauthz_authz::{ObjectRef, Tuple};
use oauthz_domain::{Branding, MembershipPolicy, Org};
use oauthz_zid::{OrgId, TenantId};
use serde_json::json;
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::audit::{AuditedTx, Event, EventType};
use crate::error::{Result, StoreError, id};
use crate::tenants::validate_slug;
use crate::tuples::write_tuples;

#[derive(sqlx::FromRow)]
struct Row {
    id: String,
    tenant_id: String,
    parent_id: Option<String>,
    slug: String,
    name: String,
    ancestors: Vec<String>,
    branding: sqlx::types::Json<Branding>,
    policy: sqlx::types::Json<MembershipPolicy>,
    created_at: OffsetDateTime,
}

impl TryFrom<Row> for Org {
    type Error = StoreError;
    fn try_from(r: Row) -> Result<Self> {
        Ok(Org {
            id: id(&r.id)?,
            tenant_id: id(&r.tenant_id)?,
            parent_id: r.parent_id.as_deref().map(id).transpose()?,
            slug: r.slug,
            name: r.name,
            ancestors: r.ancestors.iter().map(|a| id(a)).collect::<Result<_>>()?,
            branding: r.branding.0,
            policy: r.policy.0,
            created_at: r.created_at,
        })
    }
}

const COLS: &str = "id, tenant_id, parent_id, slug, name, ancestors, branding, policy, created_at";

pub struct NewOrg<'a> {
    pub parent_id: Option<OrgId>,
    pub slug: &'a str,
    pub name: &'a str,
    pub branding: Branding,
    pub policy: MembershipPolicy,
}

/// Creates an org in the context tenant, wiring its authorization
/// relationships (`org#tenant` for roots, `org#parent` for children).
pub async fn create(tx: &mut AuditedTx, new: NewOrg<'_>) -> Result<Org> {
    validate_slug(new.slug)?;
    let tenant_id = tx.ctx().tenant_id;
    let ancestors: Vec<String> = match new.parent_id {
        Some(p) => {
            let parent = get_conn(tx, tenant_id, p).await?;
            parent
                .ancestors
                .iter()
                .map(|a| a.to_string())
                .chain([p.to_string()])
                .collect()
        }
        None => Vec::new(),
    };
    let oid = OrgId::generate();
    let row: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO orgs (id, tenant_id, parent_id, slug, name, ancestors, branding, policy)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {COLS}"
    )))
    .bind(oid.to_string())
    .bind(tenant_id.to_string())
    .bind(new.parent_id.map(|p| p.to_string()))
    .bind(new.slug)
    .bind(new.name)
    .bind(&ancestors)
    .bind(sqlx::types::Json(&new.branding))
    .bind(sqlx::types::Json(&new.policy))
    .fetch_one(tx.conn())
    .await?;
    let org = Org::try_from(row)?;

    let obj = ObjectRef::from_zid(org.id);
    let link = match org.parent_id {
        Some(p) => Tuple::new(obj, "parent", ObjectRef::from_zid(p)),
        None => Tuple::new(obj, "tenant", ObjectRef::from_zid(tenant_id)),
    };
    write_tuples(tx.conn(), &tenant_id.to_string(), &[link], &[]).await?;

    tx.record(
        Event::new(EventType::OrgCreated)
            .resource(org.id)
            .org(org.id)
            .data(json!({"slug": org.slug, "name": org.name, "parent_id": org.parent_id})),
    );
    Ok(org)
}

async fn get_conn(tx: &mut AuditedTx, tenant_id: TenantId, org_id: OrgId) -> Result<Org> {
    sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM orgs WHERE id = $1 AND tenant_id = $2"
    )))
    .bind(org_id.to_string())
    .bind(tenant_id.to_string())
    .fetch_one(tx.conn())
    .await?
    .try_into()
}

pub async fn get(pool: &PgPool, tenant_id: TenantId, org_id: OrgId) -> Result<Org> {
    sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM orgs WHERE id = $1 AND tenant_id = $2"
    )))
    .bind(org_id.to_string())
    .bind(tenant_id.to_string())
    .fetch_one(pool)
    .await?
    .try_into()
}

/// Lists orgs of a tenant; with `parent`, only its direct children; with
/// `root_only`, only top-level orgs.
pub async fn list(pool: &PgPool, tenant_id: TenantId, parent: Option<OrgId>) -> Result<Vec<Org>> {
    sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM orgs
          WHERE tenant_id = $1 AND ($2::text IS NULL OR parent_id = $2)
          ORDER BY cardinality(ancestors), created_at"
    )))
    .bind(tenant_id.to_string())
    .bind(parent.map(|p| p.to_string()))
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(Org::try_from)
    .collect()
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgPatch {
    pub name: Option<String>,
    pub branding: Option<Branding>,
    pub policy: Option<MembershipPolicy>,
}

pub async fn update(tx: &mut AuditedTx, org_id: OrgId, p: &OrgPatch) -> Result<Org> {
    if let Some(n) = &p.name
        && (n.trim().is_empty() || n.len() > 200)
    {
        return Err(StoreError::Invalid("name must be 1-200 characters".into()));
    }
    let tenant_id = tx.ctx().tenant_id;
    let row: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE orgs SET name = COALESCE($3, name), branding = COALESCE($4, branding), policy = COALESCE($5, policy), updated_at = now()
          WHERE id = $1 AND tenant_id = $2 RETURNING {COLS}"
    )))
    .bind(org_id.to_string())
    .bind(tenant_id.to_string())
    .bind(&p.name)
    .bind(p.branding.as_ref().map(sqlx::types::Json))
    .bind(p.policy.as_ref().map(sqlx::types::Json))
    .fetch_one(tx.conn())
    .await?;
    let org = Org::try_from(row)?;
    tx.record(
        Event::new(EventType::OrgUpdated)
            .resource(org.id)
            .org(org.id)
            .data(json!({"name": p.name, "branding": p.branding.is_some(), "policy": p.policy})),
    );
    Ok(org)
}

/// Deletes an org and its whole subtree (children, teams, projects, apps,
/// memberships cascade); relationships naming any of them are removed.
pub async fn delete(tx: &mut AuditedTx, org_id: OrgId) -> Result<u64> {
    let tenant_id = tx.ctx().tenant_id;
    let subtree: Vec<(String,)> = sqlx::query_as("SELECT id FROM orgs WHERE tenant_id = $1 AND (id = $2 OR $2 = ANY(ancestors))")
        .bind(tenant_id.to_string())
        .bind(org_id.to_string())
        .fetch_all(tx.conn())
        .await?;
    if subtree.is_empty() {
        return Err(StoreError::NotFound);
    }
    let ids: Vec<String> = subtree.into_iter().map(|(i,)| i).collect();
    // Objects owned by the subtree, whose tuples must go too.
    let owned: Vec<(String,)> = sqlx::query_as(
        "SELECT id FROM teams WHERE org_id = ANY($1)
         UNION ALL SELECT id FROM projects WHERE org_id = ANY($1)
         UNION ALL SELECT a.id FROM apps a JOIN projects p ON p.id = a.project_id WHERE p.org_id = ANY($1)
         UNION ALL SELECT id FROM service_accounts WHERE org_id = ANY($1)",
    )
    .bind(&ids)
    .fetch_all(tx.conn())
    .await?;
    let mut all = ids.clone();
    all.extend(owned.into_iter().map(|(i,)| i));
    sqlx::query("DELETE FROM relation_tuples WHERE tenant_id = $1 AND (object_id = ANY($2) OR subject_id = ANY($2))")
        .bind(tenant_id.to_string())
        .bind(&all)
        .execute(tx.conn())
        .await?;
    sqlx::query("DELETE FROM personal_access_tokens WHERE tenant_id = $1 AND (org_id = ANY($2) OR owner_id = ANY($3))")
        .bind(tenant_id.to_string())
        .bind(&ids)
        .bind(&all)
        .execute(tx.conn())
        .await?;
    sqlx::query("DELETE FROM orgs WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id.to_string())
        .bind(org_id.to_string())
        .execute(tx.conn())
        .await?;
    tx.record(Event::new(EventType::OrgDeleted).resource(org_id).org(org_id).data(json!({"deleted_orgs": ids.len()})));
    Ok(ids.len() as u64)
}
