//! Postgres persistence for oauthz.
//!
//! Reads take a `&PgPool`. Every write takes an [`AuditedTx`], which records
//! audit events in the same transaction and enqueues webhook deliveries.

pub mod actions;
pub mod analytics;
pub mod apps;
pub mod audit;
pub mod ciba;
pub mod credentials;
pub mod deployment;
pub mod device;
pub mod domains;
pub mod error;
pub mod impersonation;
pub mod invitations;
pub mod keys;
pub mod known_devices;
pub mod members;
pub mod oauth;
pub mod orgs;
pub mod otp;
pub mod principals;
pub mod projects;
pub mod providers;
pub mod registration;
pub mod roles;
pub mod scim;
pub mod setup;
pub mod teams;
pub mod tenants;
pub mod tuples;
pub mod users;

/// Keyset pagination by id: rows after `after` in id order (byte order, so
/// ids sort by creation time), at most `limit`.
#[derive(Debug, Clone, Copy)]
pub struct Keyset<'a> {
    pub after: Option<&'a str>,
    pub limit: i64,
}

impl Keyset<'_> {
    /// Every row.
    pub const ALL: Keyset<'static> = Keyset { after: None, limit: i64::MAX };
}

pub use audit::{Actor, ActorKind, AuditCtx, AuditedTx, Event, EventType, RequestMeta};
pub use error::{Result, StoreError};
pub use tuples::PgTupleStore;

/// Deserializes a field that may be absent (outer `None`), explicitly
/// `null` (`Some(None)`) or set (`Some(Some(v))`), for PATCH bodies.
pub fn double_option<'de, D, T>(d: D) -> std::result::Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    <Option<T> as serde::Deserialize>::deserialize(d).map(Some)
}
