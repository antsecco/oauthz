//! Postgres persistence for oauthz.
//!
//! Reads take a `&PgPool`. Every write takes an [`AuditedTx`], which records
//! audit events in the same transaction and enqueues webhook deliveries.

pub mod actions;
pub mod apps;
pub mod audit;
pub mod domains;
pub mod error;
pub mod keys;
pub mod members;
pub mod oauth;
pub mod orgs;
pub mod principals;
pub mod projects;
pub mod tenants;
pub mod tuples;
pub mod users;

pub use audit::{Actor, ActorKind, AuditCtx, AuditedTx, Event, EventType, RequestMeta};
pub use error::{Result, StoreError};
pub use tuples::PgTupleStore;
