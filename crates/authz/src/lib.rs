//! Relationship-based access control (Zanzibar-style) for oauthz.
//!
//! * [`Schema`] — object types and relation rewrite rules, parsed from a DSL.
//! * [`Tuple`] — a stored relationship `object#relation@subject`.
//! * [`TupleStore`] — storage abstraction ([`MemoryStore`] included).
//! * [`Engine`] — `check`, `list_objects` (reverse expansion), validated writes.

pub mod engine;
pub mod model;
pub mod platform;
pub mod schema;
pub mod store;

pub use engine::{AuthzError, Engine};
pub use model::{ObjectRef, SubjectRef, Tuple};
pub use platform::platform_schema;
pub use schema::{Rewrite, Schema, SchemaError};
pub use store::{MemoryStore, StoreError, TupleStore};
