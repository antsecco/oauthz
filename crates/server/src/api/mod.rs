//! Management API (`/api/v1`).

mod actions;
mod audit;
mod authz;
mod domains;
mod idps;
mod keys;
pub(crate) mod me;
mod members;
mod orgs;
mod principals;
mod projects;
mod roles;
mod scim_tokens;
mod system;
mod teams;
mod tenant;
mod users;

use axum::Router;

use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .nest("/system", system::router())
        .merge(orgs::router())
        .merge(domains::router())
        .merge(principals::router())
        .merge(authz::router())
        .merge(audit::router())
        .merge(actions::router())
        .merge(users::router())
        .merge(projects::router())
        .merge(members::router())
        .merge(keys::router())
        .merge(me::router())
        .merge(tenant::router())
        .merge(teams::router())
        .merge(idps::router())
        .merge(scim_tokens::router())
        .merge(roles::router())
        .merge(crate::impersonation::api_router())
}

/// A principal (user or service account) from a zid.
pub(crate) fn principal_of(z: oauthz_zid::Zid) -> Result<oauthz_domain::Principal, crate::error::ApiError> {
    members::principal(z)
}
