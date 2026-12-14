use std::sync::Arc;

use oauthz_authz::{Engine, Schema};
use oauthz_domain::crypto::Sealer;
use oauthz_store::PgTupleStore;
use oauthz_zid::TenantId;
use sqlx::PgPool;

use crate::config::Config;
use crate::dns::TxtResolver;
use crate::error::Internal as _;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: PgPool,
    pub sealer: Sealer,
    pub http: reqwest::Client,
    /// Outbound TLS material (`OAUTHZ_CLIENT_TLS_*`) for connections that
    /// do not go through `http`: SMTP, LDAP, audit sinks.
    pub client_tls: Arc<crate::client_tls::ClientTls>,
    /// RFC 8705 `tls_client_auth`: the chain check for OAuth clients'
    /// certificates (`OAUTHZ_CLIENT_CERT_CA_FILE`); `None` without CAs.
    pub client_cert_verifier: Option<Arc<dyn oauthz_tls::rustls::server::danger::ClientCertVerifier>>,
    /// The TLS relay `db` connects through, when the database is reached
    /// over TLS; it stops when the last clone of the state drops.
    pub db_relay: Option<Arc<oauthz_tls::postgres::Relay>>,
    pub schema: Arc<Schema>,
    pub dns: Arc<dyn TxtResolver>,
    /// Messages "sent" through the `log` email/SMS provider (development
    /// and tests): the newest 100, also written to the log.
    pub outbox: Arc<std::sync::Mutex<std::collections::VecDeque<Outgoing>>>,
    pub limiter: Arc<crate::hardening::Limiter>,
    pub metrics: Arc<crate::hardening::Metrics>,
    pub caches: Arc<crate::cache::Caches>,
    /// Bounds concurrent password hashing (Argon2 is CPU- and memory-heavy;
    /// unbounded, a burst of sign-ins could exhaust the blocking pool).
    pub hash_permits: Arc<tokio::sync::Semaphore>,
}

/// A message delivered by the `log` provider.
#[derive(Debug, Clone)]
pub struct Outgoing {
    pub to: String,
    pub subject: Option<String>,
    pub text: String,
}

impl AppState {
    /// Hashes a password on the blocking pool, within the hashing budget.
    pub async fn hash_password(&self, password: String) -> Result<String, crate::error::ApiError> {
        let _permit = self.hash_permits.acquire().await.internal()?;
        tokio::task::spawn_blocking(move || oauthz_authn::password::hash(&password)).await.internal()
    }

    /// Verifies a password (or does the same work against a dummy hash when
    /// `phc` is `None`), within the hashing budget.
    pub async fn verify_password(&self, password: String, phc: Option<String>) -> bool {
        let Ok(_permit) = self.hash_permits.acquire().await else { return false };
        tokio::task::spawn_blocking(move || oauthz_authn::password::verify(&password, phc.as_deref())).await.unwrap_or(false)
    }

    /// Authorization engine over a tenant's tuples.
    pub fn authz(&self, tenant_id: TenantId) -> Engine<PgTupleStore> {
        Engine::new(self.schema.clone(), PgTupleStore::new(self.db.clone(), tenant_id))
    }
}
