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
