//! Postgres persistence for oauthz.
//!
//! Reads take a `&PgPool`. Every write takes an [`AuditedTx`], which records
//! audit events in the same transaction and enqueues webhook deliveries.

pub mod actions;
pub mod audit;
pub mod domains;
pub mod error;
pub mod orgs;
pub mod principals;
pub mod tenants;
pub mod tuples;

pub use audit::{Actor, ActorKind, AuditCtx, AuditedTx, Event, EventType, RequestMeta};
pub use error::{Result, StoreError};
pub use tuples::PgTupleStore;
