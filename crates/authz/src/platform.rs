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
  # Platform-wide impersonation (support staff). Super admins always have it.
  relation impersonator: [user, sa] or super_admin
  relation can_impersonate: impersonator

# A custom role: a named bundle of built-in permissions on its scope (a tenant
# or an org). Granting a permission to a role is a tuple
# `<scope>#<permission>@role:<id>#assignee`; assigning the role is
# `role:<id>#assignee@user:<id>`.
type role
  relation tenant: [tenant]
  relation org: [org]
  relation assignee: [user, sa, team#member]

type tenant
  relation admin: [user, sa, role#assignee]
  relation member: [user, sa, role#assignee] or admin
  relation auditor: [user, sa, team#member, role#assignee] or admin
  # Impersonation is a separate permission: admins do not hold it implicitly.
  relation impersonator: [user, sa, team#member, role#assignee]
  relation can_manage: admin
  relation can_view_audit: auditor
  relation can_impersonate: impersonator

type org
  relation tenant: [tenant]
  relation parent: [org]
  # Ownership and administration flow down the org tree.
  relation owner: [user, sa, role#assignee] or owner from parent
  relation admin: [user, sa, team#member, role#assignee] or owner or admin from parent or admin from tenant
  relation member: [user, sa, team#member, role#assignee] or admin
  relation impersonator: [user, sa, team#member, role#assignee] or impersonator from parent or impersonator from tenant
  relation can_manage: admin
  relation can_manage_members: admin
  # Impersonators see the org (to find the members they help).
  relation can_view: member or impersonator
  relation can_impersonate: impersonator

type team
  relation org: [org]
  relation maintainer: [user, sa] or admin from org
  relation member: [user, sa, team#member] or maintainer
  relation can_manage: maintainer

type project
  relation org: [org]
  relation owner: [user, sa, team#member, role#assignee] or admin from org
  relation editor: [user, sa, team#member, role#assignee] or owner
  relation viewer: [user, sa, team#member, role#assignee] or editor
  relation can_manage: owner
  relation can_edit: editor
  relation can_view: viewer

type app
  relation project: [project]
  relation org: [org]
  relation tenant: [tenant]
  relation admin: [user, sa, team#member] or editor from project or admin from org or admin from tenant
  relation viewer: [user, sa, team#member] or admin or viewer from project
"#;

/// Parses the built-in schema. Panics only if the constant is broken, which
/// is covered by tests.
pub fn platform_schema() -> Schema {
    Schema::parse(PLATFORM_SCHEMA).expect("platform schema is valid")
}
