//! Is a principal confined to one org subtree?
//!
//! Org administrators may manage accounts (profile, email, linking external
//! identities) only for principals whose every relationship lies inside
//! their org's subtree. Otherwise an org admin could, for example, change
//! the email of a tenant administrator who happens to be a member of their
//! org and take the account over.
//!
//! The check follows the principal's relationships transitively: direct
//! tuples, then the usersets they make the principal part of (team members,
//! role assignees, org members used as subjects, …). Every object reached
//! must be owned by the subtree. Tenant-level, platform-level and unknown
//! objects are never inside an org (fail closed).

use std::collections::{HashSet, VecDeque};

use oauthz_authz::ObjectRef;
use oauthz_zid::{OrgId, TenantId};

use crate::error::ApiError;
use crate::state::AppState;

/// The org owning `object`, if it is owned by an org. `None` for tenant,
/// system, tenant-level roles and objects of unknown type.
pub async fn owner_org(s: &AppState, tenant_id: TenantId, object: &ObjectRef) -> Result<Option<OrgId>, ApiError> {
    let sql = match object.object_type.as_str() {
        "org" => "SELECT id FROM orgs WHERE id = $1 AND tenant_id = $2",
        "team" => "SELECT org_id FROM teams WHERE id = $1 AND tenant_id = $2",
        "project" => "SELECT org_id FROM projects WHERE id = $1 AND tenant_id = $2",
        "app" => "SELECT COALESCE(a.org_id, p.org_id) FROM apps a LEFT JOIN projects p ON p.id = a.project_id WHERE a.id = $1 AND a.tenant_id = $2",
        "sa" => "SELECT org_id FROM service_accounts WHERE id = $1 AND tenant_id = $2 AND org_id IS NOT NULL",
        "role" => "SELECT org_id FROM roles WHERE id = $1 AND tenant_id = $2 AND org_id IS NOT NULL",
        _ => return Ok(None),
    };
    let row: Option<(Option<String>,)> = sqlx::query_as(sql).bind(&object.id).bind(tenant_id.to_string()).fetch_optional(&s.db).await?;
    Ok(row.and_then(|(o,)| o).and_then(|o| o.parse().ok()))
}

/// Is `org` equal to `scope` or one of its descendants?
pub async fn in_subtree(s: &AppState, tenant_id: TenantId, org: OrgId, scope: OrgId) -> Result<bool, ApiError> {
    if org == scope {
        return Ok(true);
    }
    Ok(oauthz_store::orgs::get(&s.db, tenant_id, org).await.is_ok_and(|o| o.is_descendant_of(scope)))
}

/// Bound on the relationships followed (a principal with more is treated
/// as not confined).
const MAX_EDGES: usize = 2_000;

/// Does every relationship of `principal` (a `user:…` / `sa:…` object)
/// lie inside `scope`'s subtree?
pub async fn principal_confined_to_org(s: &AppState, tenant_id: TenantId, principal: &ObjectRef, scope: OrgId) -> Result<bool, ApiError> {
    // Memberships (also mirrored as tuples, but checked on their own).
    for m in oauthz_store::members::of_principal(&s.db, tenant_id, &principal.id).await? {
        let Ok(o) = m.org_id.parse::<OrgId>() else { return Ok(false) };
        if !in_subtree(s, tenant_id, o, scope).await? {
            return Ok(false);
        }
    }
    // Relationship graph, breadth first over subject keys (type, id, relation).
    let mut seen: HashSet<(String, String, String)> = HashSet::new();
    let mut queue: VecDeque<(String, String, String)> = VecDeque::new();
    queue.push_back((principal.object_type.clone(), principal.id.clone(), String::new()));
    let mut edges = 0usize;
    let mut checked: HashSet<(String, String)> = HashSet::new();
    while let Some(key) = queue.pop_front() {
        if !seen.insert(key.clone()) {
            continue;
        }
        let rows: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT object_type, object_id, relation FROM relation_tuples
              WHERE tenant_id = $1 AND subject_type = $2 AND subject_id = $3 AND subject_relation = $4",
        )
        .bind(tenant_id.to_string())
        .bind(&key.0)
        .bind(&key.1)
        .bind(&key.2)
        .fetch_all(&s.db)
        .await?;
        for (ot, oid, rel) in rows {
            edges += 1;
            if edges > MAX_EDGES {
                return Ok(false);
            }
            if checked.insert((ot.clone(), oid.clone())) {
                let obj = ObjectRef { object_type: ot.clone(), id: oid.clone() };
                match owner_org(s, tenant_id, &obj).await? {
                    Some(o) if in_subtree(s, tenant_id, o, scope).await? => {}
                    _ => return Ok(false),
                }
            }
            // Being related to an object makes the principal part of the
            // userset `object#relation`, which may itself be granted things.
            queue.push_back((ot, oid, rel));
        }
    }
    Ok(true)
}

/// Super admins and platform impersonators: principals of the default
/// tenant with rights on `system:platform`. Only super admins may manage
/// their accounts (tenant administrators of the default tenant may not).
pub async fn is_platform_principal(s: &AppState, tenant_id: TenantId, principal: &ObjectRef) -> Result<bool, ApiError> {
    let default = oauthz_store::tenants::default_tenant(&s.db).await?;
    if default.id != tenant_id {
        return Ok(false);
    }
    let system: ObjectRef = crate::auth::SYSTEM_OBJECT.parse().expect("valid");
    let engine = s.authz(tenant_id);
    let subject = principal.clone().subject();
    Ok(engine.check(&system, "super_admin", &subject).await? || engine.check(&system, "can_impersonate", &subject).await?)
}
