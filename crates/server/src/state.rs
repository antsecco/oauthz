use std::sync::Arc;

use oauthz_authz::{Engine, Schema};
use oauthz_domain::crypto::Sealer;
use oauthz_store::PgTupleStore;
use oauthz_zid::TenantId;
use sqlx::PgPool;

use crate::config::Config;
use crate::dns::TxtResolver;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: PgPool,
    pub sealer: Sealer,
    pub http: reqwest::Client,
    pub schema: Arc<Schema>,
    pub dns: Arc<dyn TxtResolver>,
    /// Messages "sent" through the `log` email/SMS provider (development
    /// and tests): the newest 100, also written to the log.
    pub outbox: Arc<std::sync::Mutex<std::collections::VecDeque<Outgoing>>>,
    pub limiter: Arc<crate::hardening::Limiter>,
    pub metrics: Arc<crate::hardening::Metrics>,
}

/// A message delivered by the `log` provider.
#[derive(Debug, Clone)]
pub struct Outgoing {
    pub to: String,
    pub subject: Option<String>,
    pub text: String,
}

impl AppState {
    /// Authorization engine over a tenant's tuples.
    pub fn authz(&self, tenant_id: TenantId) -> Engine<PgTupleStore> {
        Engine::new(
            self.schema.clone(),
            PgTupleStore::new(self.db.clone(), tenant_id),
        )
    }
}
