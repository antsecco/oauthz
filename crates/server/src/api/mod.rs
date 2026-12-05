//! Management API (`/api/v1`).

mod actions;
mod audit;
mod authz;
mod domains;
mod keys;
mod members;
mod orgs;
mod principals;
mod projects;
mod system;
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
}
