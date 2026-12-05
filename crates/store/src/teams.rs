//! Teams: groups of users inside an org. A team is a ReBAC userset
//! (`team:<id>#member`) that can be granted roles on orgs, projects and apps.

use oauthz_authz::{ObjectRef, SubjectRef, Tuple};
use oauthz_domain::Principal;
use oauthz_zid::{OrgId, TeamId, TenantId, Zid};
use serde::Serialize;
use serde_json::json;
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::audit::{AuditedTx, Event, EventType};
use crate::error::{Result, StoreError, id};
use crate::tenants::validate_slug;
use crate::tuples::write_tuples;

#[derive(Debug, Clone, Serialize)]
pub struct Team {
    pub id: TeamId,
    pub tenant_id: TenantId,
    pub org_id: OrgId,
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub external_id: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

type Row = (String, String, String, String, String, Option<String>, Option<String>, OffsetDateTime);
const COLS: &str = "id, tenant_id, org_id, slug, name, description, external_id, created_at";

fn team(r: Row) -> Result<Team> {
    Ok(Team {
        id: id(&r.0)?,
        tenant_id: id(&r.1)?,
        org_id: id(&r.2)?,
        slug: r.3,
        name: r.4,
        description: r.5,
        external_id: r.6,
        created_at: r.7,
    })
}

fn check_name(name: &str) -> Result<()> {
    if name.trim().is_empty() || name.len() > 200 {
        return Err(StoreError::Invalid("name must be 1-200 characters".into()));
    }
    Ok(())
}

pub struct NewTeam<'a> {
    pub org_id: OrgId,
    pub slug: &'a str,
    pub name: &'a str,
    pub description: Option<&'a str>,
    pub external_id: Option<&'a str>,
}

pub async fn create(tx: &mut AuditedTx, n: NewTeam<'_>) -> Result<Team> {
    validate_slug(n.slug)?;
    check_name(n.name)?;
    let tenant_id = tx.ctx().tenant_id;
    let tid = TeamId::generate();
    let r: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO teams (id, tenant_id, org_id, slug, name, description, external_id)
         SELECT $1, $2, o.id, $4, $5, $6, $7 FROM orgs o WHERE o.id = $3 AND o.tenant_id = $2
         RETURNING {COLS}"
    )))
    .bind(tid.to_string())
    .bind(tenant_id.to_string())
    .bind(n.org_id.to_string())
    .bind(n.slug)
    .bind(n.name)
    .bind(n.description)
    .bind(n.external_id)
    .fetch_optional(tx.conn())
    .await?
    .ok_or(StoreError::NotFound)?;
    let t = team(r)?;
    let link = Tuple::new(ObjectRef::from_zid(t.id), "org", ObjectRef::from_zid(n.org_id));
    write_tuples(tx.conn(), &tenant_id.to_string(), &[link], &[]).await?;
    tx.record(Event::new(EventType::TeamCreated).resource(t.id).org(t.org_id).data(json!({"slug": n.slug, "name": n.name})));
    Ok(t)
}

pub async fn get(pool: &PgPool, tenant_id: TenantId, team_id: TeamId) -> Result<Team> {
    let r: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM teams WHERE id = $1 AND tenant_id = $2")))
        .bind(team_id.to_string())
        .bind(tenant_id.to_string())
        .fetch_one(pool)
        .await?;
    team(r)
}

pub async fn by_external_id(pool: &PgPool, tenant_id: TenantId, external_id: &str) -> Result<Option<Team>> {
    let r: Option<Row> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM teams WHERE tenant_id = $1 AND external_id = $2")))
            .bind(tenant_id.to_string())
            .bind(external_id)
            .fetch_optional(pool)
            .await?;
    r.map(team).transpose()
}

/// Teams of an org (or of the whole tenant), optionally filtered by a
/// case-insensitive name prefix.
pub async fn list(pool: &PgPool, tenant_id: TenantId, org_id: Option<OrgId>, name_prefix: Option<&str>) -> Result<Vec<Team>> {
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM teams WHERE tenant_id = $1 AND ($2::text IS NULL OR org_id = $2)
           AND ($3::text IS NULL OR lower(name) LIKE lower($3) || '%') ORDER BY name"
    )))
    .bind(tenant_id.to_string())
    .bind(org_id.map(|o| o.to_string()))
    .bind(name_prefix.map(|p| p.replace(['%', '_'], "")))
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(team).collect()
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamPatch {
    pub name: Option<String>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub description: Option<Option<String>>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub external_id: Option<Option<String>>,
}

pub async fn update(tx: &mut AuditedTx, team_id: TeamId, p: &TeamPatch) -> Result<Team> {
    if let Some(n) = &p.name {
        check_name(n)?;
    }
    let tenant_id = tx.ctx().tenant_id;
    let r: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE teams SET name = COALESCE($3, name),
                description = CASE WHEN $4 THEN $5 ELSE description END,
                external_id = CASE WHEN $6 THEN $7 ELSE external_id END
          WHERE id = $1 AND tenant_id = $2 RETURNING {COLS}"
    )))
    .bind(team_id.to_string())
    .bind(tenant_id.to_string())
    .bind(&p.name)
    .bind(p.description.is_some())
    .bind(p.description.clone().flatten())
    .bind(p.external_id.is_some())
    .bind(p.external_id.clone().flatten())
    .fetch_one(tx.conn())
    .await?;
    let t = team(r)?;
    tx.record(Event::new(EventType::TeamUpdated).resource(t.id).org(t.org_id).data(json!({"name": p.name})));
    Ok(t)
}

pub async fn delete(tx: &mut AuditedTx, team_id: TeamId) -> Result<()> {
    let tenant_id = tx.ctx().tenant_id.to_string();
    let row: Option<(String,)> = sqlx::query_as("DELETE FROM teams WHERE id = $1 AND tenant_id = $2 RETURNING org_id")
        .bind(team_id.to_string())
        .bind(&tenant_id)
        .fetch_optional(tx.conn())
        .await?;
    let Some((org,)) = row else { return Err(StoreError::NotFound) };
    crate::tuples::delete_object(tx.conn(), &tenant_id, &team_id.to_string()).await?;
    let org: OrgId = id(&org)?;
    tx.record(Event::new(EventType::TeamDeleted).resource(team_id).org(org));
    Ok(())
}

fn subject(p: Principal) -> SubjectRef {
    match p {
        Principal::User(u) => ObjectRef::from_zid(u).subject(),
        Principal::ServiceAccount(s) => ObjectRef::from_zid(s).subject(),
    }
}

/// Team roles: `member` or `maintainer`.
pub const ROLES: [&str; 2] = ["member", "maintainer"];

pub async fn add_member(tx: &mut AuditedTx, team: &Team, p: Principal, role: &str) -> Result<()> {
    if !ROLES.contains(&role) {
        return Err(StoreError::Invalid(format!("team role must be one of {ROLES:?}")));
    }
    let tenant_id = tx.ctx().tenant_id.to_string();
    let obj = ObjectRef::from_zid(team.id);
    let others: Vec<Tuple> = ROLES
        .iter()
        .filter(|r| **r != role)
        .map(|r| Tuple { object: obj.clone(), relation: (*r).into(), subject: subject(p) })
        .collect();
    let t = Tuple { object: obj, relation: role.into(), subject: subject(p) };
    write_tuples(tx.conn(), &tenant_id, &[t], &others).await?;
    let pid: Zid = match p {
        Principal::User(u) => u.into(),
        Principal::ServiceAccount(s) => s.into(),
    };
    tx.record(
        Event::new(EventType::TeamMemberAdded)
            .resource(team.id)
            .org(team.org_id)
            .data(json!({"principal": pid, "role": role})),
    );
    Ok(())
}

pub async fn remove_member(tx: &mut AuditedTx, team: &Team, p: Principal) -> Result<()> {
    let tenant_id = tx.ctx().tenant_id.to_string();
    let obj = ObjectRef::from_zid(team.id);
    let del: Vec<Tuple> =
        ROLES.iter().map(|r| Tuple { object: obj.clone(), relation: (*r).into(), subject: subject(p) }).collect();
    write_tuples(tx.conn(), &tenant_id, &[], &del).await?;
    let pid: Zid = match p {
        Principal::User(u) => u.into(),
        Principal::ServiceAccount(s) => s.into(),
    };
    tx.record(Event::new(EventType::TeamMemberRemoved).resource(team.id).org(team.org_id).data(json!({"principal": pid})));
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct TeamMember {
    pub principal_id: String,
    pub principal_type: String,
    pub role: String,
}

/// Direct members of a team (not nested teams' members).
pub async fn members(pool: &PgPool, tenant_id: TenantId, team_id: TeamId) -> Result<Vec<TeamMember>> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT subject_id, subject_type, relation FROM relation_tuples
          WHERE tenant_id = $1 AND object_type = 'team' AND object_id = $2 AND relation IN ('member', 'maintainer')
            AND subject_relation = '' ORDER BY subject_id",
    )
    .bind(tenant_id.to_string())
    .bind(team_id.to_string())
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(principal_id, principal_type, role)| TeamMember { principal_id, principal_type, role }).collect())
}

/// Replaces a team's user membership with exactly `users` (SCIM group PUT).
pub async fn set_members(tx: &mut AuditedTx, team: &Team, users: &[Principal]) -> Result<()> {
    let current = members_in_tx(tx, team.id).await?;
    let wanted: std::collections::HashSet<String> = users
        .iter()
        .map(|p| match p {
            Principal::User(u) => u.to_string(),
            Principal::ServiceAccount(s) => s.to_string(),
        })
        .collect();
    for (pid, kind) in &current {
        if !wanted.contains(pid) {
            let p = if kind == "user" { Principal::User(id(pid)?) } else { Principal::ServiceAccount(id(pid)?) };
            remove_member(tx, team, p).await?;
        }
    }
    let have: std::collections::HashSet<&String> = current.iter().map(|(p, _)| p).collect();
    for p in users {
        let s = match p {
            Principal::User(u) => u.to_string(),
            Principal::ServiceAccount(s) => s.to_string(),
        };
        if !have.contains(&s) {
            add_member(tx, team, *p, "member").await?;
        }
    }
    Ok(())
}

async fn members_in_tx(tx: &mut AuditedTx, team_id: TeamId) -> Result<Vec<(String, String)>> {
    Ok(sqlx::query_as(
        "SELECT DISTINCT subject_id, subject_type FROM relation_tuples
          WHERE tenant_id = $1 AND object_type = 'team' AND object_id = $2 AND relation IN ('member', 'maintainer')
            AND subject_relation = ''",
    )
    .bind(tx.ctx().tenant_id.to_string())
    .bind(team_id.to_string())
    .fetch_all(tx.conn())
    .await?)
}
