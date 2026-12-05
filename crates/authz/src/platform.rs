//! The built-in platform schema governing access to oauthz's own resources.
//! Tenants may extend it (see [`crate::Schema::extend`]) with types for
//! their own products.

use crate::schema::Schema;

pub const PLATFORM_SCHEMA: &str = r#"
type user
type sa

# The deployment itself (one object: system:platform). Its tuples live in the
# default tenant. Super admins manage tenants through the system API; they
# do not implicitly gain access inside other tenants.
type system
  relation super_admin: [user, sa]

type tenant
  relation admin: [user, sa]
  relation member: [user, sa] or admin
  relation can_manage: admin
  relation can_view_audit: admin

type org
  relation tenant: [tenant]
  relation parent: [org]
  # Ownership and administration flow down the org tree.
  relation owner: [user, sa] or owner from parent
  relation admin: [user, sa, team#member] or owner or admin from parent or admin from tenant
  relation member: [user, sa, team#member] or admin
  relation can_manage: admin
  relation can_manage_members: admin
  relation can_view: member

type team
  relation org: [org]
  relation maintainer: [user, sa] or admin from org
  relation member: [user, sa, team#member] or maintainer
  relation can_manage: maintainer

type project
  relation org: [org]
  relation owner: [user, sa, team#member] or admin from org
  relation editor: [user, sa, team#member] or owner
  relation viewer: [user, sa, team#member] or editor
  relation can_manage: owner
  relation can_edit: editor
  relation can_view: viewer

type app
  relation project: [project]
  relation admin: [user, sa, team#member] or editor from project
  relation viewer: [user, sa, team#member] or admin or viewer from project
"#;

/// Parses the built-in schema. Panics only if the constant is broken, which
/// is covered by tests.
pub fn platform_schema() -> Schema {
    Schema::parse(PLATFORM_SCHEMA).expect("platform schema is valid")
}
