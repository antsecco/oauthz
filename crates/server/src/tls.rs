//! Built-in HTTPS with certificates from an ACME CA (Let's Encrypt by
//! default), so no TLS-terminating proxy is needed.
//!
//! - Certificates are issued **on demand** for every host the server
//!   answers for (`tenancy::serves_host`: the canonical host, tenant and
//!   root-org subdomains that exist, verified custom domains) on the first
//!   TLS connection that names it, and renewed 30 days before expiry by a
//!   background worker. A host the server does not serve never triggers an
//!   order.
//! - Validation uses TLS-ALPN-01 (RFC 8737) on the TLS listener itself, so
//!   only port 443 has to be reachable.
//! - The account key, certificates and keys live in Postgres (keys sealed
//!   with the master key), shared by every instance: one instance orders,
//!   the others load the result. Challenge certificates are stored too, so
//!   whichever instance the CA's validation connection reaches can answer.
//!   A lease per host serializes orders and backs off after failures.
//! - Alternatively a fixed certificate (`OAUTHZ_TLS_CERT_FILE`/`_KEY_FILE`)
//!   is served for every host.
//!
//! Client certificates ([`ClientCerts`], `OAUTHZ_MTLS`): `Required` (the
//! default) makes every connection present one issued by the configured
//! CA; `Optional` asks for one and accepts any whose key the client holds,
//! for OAuth clients that authenticate with it (RFC 8705, see
//! `client_cert`). Either way the certificate the client presented goes
//! with each of its requests. The TLS-ALPN-01 challenge handshake is
//! exempt: the CA's validator has no client certificate, and that
//! connection is closed after the handshake.
//!
//! Requests whose `Host` names a different host than the TLS server name
//! are refused with 421 (no fronting one host's connection to another).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, Response, StatusCode};
use instant_acme::{Account, AuthorizationStatus, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy};
use oauthz_tls::{rustls, tokio_rustls};
use rustls::pki_types::pem::PemObject as _;
use rustls::server::danger::ClientCertVerifier;
use rustls::server::{Acceptor, ClientHello};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, pki_types::CertificateDer, pki_types::PrivateKeyDer};
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio_rustls::LazyConfigAcceptor;

use crate::state::AppState;

pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";
/// Renew this long before expiry.
const RENEW_BEFORE: time::Duration = time::Duration::days(30);
/// A cached certificate is checked against the database this often.
const RECHECK: Duration = Duration::from_secs(600);
/// How long "this host is not served" is remembered.
const NEGATIVE_TTL: Duration = Duration::from_secs(60);
/// At most this many hosts are remembered as not served.
const NOT_SERVED_MAX: usize = 10_000;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long open connections may take to finish after the listener stops.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the first connection to a new host waits for its certificate.
const ISSUE_WAIT: Duration = Duration::from_secs(90);
const LEASE: time::Duration = time::Duration::minutes(5);
const CHALLENGE_TTL: time::Duration = time::Duration::minutes(15);

/// Built-in TLS settings.
#[derive(Debug, Clone)]
pub struct TlsSettings {
    /// Address of the HTTPS listener.
    pub listen: SocketAddr,
    pub source: CertSource,
    /// Which client certificates connections present.
    pub client_certs: ClientCerts,
}

/// Which client certificates the HTTPS listener asks for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ClientCerts {
    /// None (`OAUTHZ_MTLS=disabled`).
    #[default]
    None,
    /// Every connection must present one that chains to a CA in this PEM
    /// bundle (`OAUTHZ_MTLS=required`); the ACME challenge handshake is the
    /// only exception.
    Required(PathBuf),
    /// Asked for, not required; any certificate whose key the client holds
    /// is accepted, and its use is decided per request (`OAUTHZ_MTLS=optional`).
    Optional,
}

#[derive(Debug, Clone)]
pub enum CertSource {
    Acme {
        /// ACME directory URL.
        directory: String,
        /// Contact email for the account (optional).
        contact: Option<String>,
        /// Extra root certificate (PEM file) for the directory's HTTPS, for
        /// private ACME CAs.
        ca_file: Option<PathBuf>,
    },
    /// One certificate chain and key (PEM files) for every host.
    Files { cert: PathBuf, key: PathBuf },
}

/// ACME settings, borrowed from `CertSource::Acme`.
#[derive(Clone, Copy)]
struct Acme<'a> {
    directory: &'a str,
    contact: Option<&'a str>,
    ca_file: Option<&'a std::path::Path>,
}

#[derive(Clone)]
struct Cached {
    key: Arc<CertifiedKey>,
    not_after: OffsetDateTime,
    checked: Instant,
}

/// Certificates and ACME state of one instance.
pub struct Tls {
    state: AppState,
    settings: TlsSettings,
    fixed: Option<Arc<CertifiedKey>>,
    client_verifier: Option<Arc<dyn ClientCertVerifier>>,
    certs: RwLock<HashMap<String, Cached>>,
    not_served: RwLock<HashMap<String, Instant>>,
    account: tokio::sync::Mutex<Option<Account>>,
    /// Limits concurrent orders from this instance.
    orders: tokio::sync::Semaphore,
    /// How long a connection waits for a new certificate, in milliseconds.
    issue_wait_ms: std::sync::atomic::AtomicU64,
    handshake_timeout_ms: std::sync::atomic::AtomicU64,
    /// How long open connections may take to finish once serving stops.
    drain_timeout_ms: std::sync::atomic::AtomicU64,
}

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("{0}")]
    Refused(String),
    #[error("ACME: {0}")]
    Acme(String),
    #[error("certificate: {0}")]
    Cert(String),
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

fn acme_err(e: impl std::fmt::Display) -> TlsError {
    TlsError::Acme(e.to_string())
}

fn cert_err(e: impl std::fmt::Display) -> TlsError {
    TlsError::Cert(e.to_string())
}

fn key_context(host: &str) -> String {
    format!("tls_key:{host}")
}

fn certified_key(chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> Result<Arc<CertifiedKey>, TlsError> {
    let signer = oauthz_tls::signing_key(&key).map_err(cert_err)?;
    Ok(Arc::new(CertifiedKey::new(chain, signer)))
}

fn parse_chain(pem: &str) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let chain: Vec<_> = CertificateDer::pem_slice_iter(pem.as_bytes()).collect::<Result<_, _>>().map_err(cert_err)?;
    if chain.is_empty() {
        return Err(TlsError::Cert("no certificate in the chain".into()));
    }
    Ok(chain)
}

fn not_after(leaf: &[u8]) -> Result<OffsetDateTime, TlsError> {
    let (_, cert) = x509_parser::parse_x509_certificate(leaf).map_err(cert_err)?;
    OffsetDateTime::from_unix_timestamp(cert.validity().not_after.timestamp()).map_err(cert_err)
}

/// A configuration for one handshake, under the TLS policy (TLS 1.3, its
/// key exchange groups and ciphers).
fn server_config(
    policy: &oauthz_tls::Policy,
    key: Arc<CertifiedKey>,
    alpn: Vec<Vec<u8>>,
    client_verifier: Option<Arc<dyn ClientCertVerifier>>,
) -> Arc<ServerConfig> {
    let builder = policy.server_config();
    let builder = match client_verifier {
        Some(v) => builder.with_client_cert_verifier(v),
        None => builder.with_no_client_auth(),
    };
    let mut cfg = builder.with_cert_resolver(Arc::new(Fixed(key)));
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl rustls::server::ResolvesServerCert for Fixed {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// A verifier that requires a client certificate chaining to a CA in the
/// PEM bundle at `path`.
pub fn client_verifier(policy: &oauthz_tls::Policy, path: &std::path::Path) -> Result<Arc<dyn ClientCertVerifier>, TlsError> {
    let pem = std::fs::read(path).map_err(|e| TlsError::Cert(format!("{}: {e}", path.display())))?;
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(&pem) {
        roots.add(c.map_err(|e| TlsError::Cert(format!("{}: {e}", path.display())))?).map_err(|e| TlsError::Cert(format!("{}: {e}", path.display())))?;
    }
    // An empty bundle is refused by the builder (no root trust anchors).
    policy.client_verifier(roots).map_err(|e| TlsError::Cert(format!("{}: {e}", path.display())))
}

/// The TLS server name of a ClientHello, normalized; `None` without SNI.
fn server_name(hello: &ClientHello<'_>) -> Option<String> {
    hello.server_name().and_then(oauthz_domain::normalize_hostname)
}

impl Tls {
    pub fn new(state: AppState, settings: TlsSettings) -> Result<Arc<Self>, TlsError> {
        // The ACME client's HTTPS uses the process-wide provider.
        let policy = state.config.tls_policy;
        policy.install().map_err(|e| TlsError::Cert(e.to_string()))?;
        let fixed = match &settings.source {
            CertSource::Files { cert, key } => {
                let pem = std::fs::read_to_string(cert).map_err(|e| TlsError::Cert(format!("{}: {e}", cert.display())))?;
                let key_pem = std::fs::read(key).map_err(|e| TlsError::Cert(format!("{}: {e}", key.display())))?;
                let key = PrivateKeyDer::from_pem_slice(&key_pem).map_err(|e| TlsError::Cert(format!("{}: {e}", key.display())))?;
                Some(certified_key(parse_chain(&pem)?, key)?)
            }
            CertSource::Acme { .. } => None,
        };
        let client_verifier = match &settings.client_certs {
            ClientCerts::Required(path) => Some(client_verifier(&policy, path)?),
            ClientCerts::Optional => Some(policy.optional_client_verifier()),
            ClientCerts::None => None,
        };
        Ok(Arc::new(Self {
            state,
            settings,
            fixed,
            client_verifier,
            certs: RwLock::default(),
            not_served: RwLock::default(),
            account: tokio::sync::Mutex::new(None),
            orders: tokio::sync::Semaphore::new(2),
            issue_wait_ms: std::sync::atomic::AtomicU64::new(ISSUE_WAIT.as_millis() as u64),
            handshake_timeout_ms: std::sync::atomic::AtomicU64::new(HANDSHAKE_TIMEOUT.as_millis() as u64),
            drain_timeout_ms: std::sync::atomic::AtomicU64::new(DRAIN_TIMEOUT.as_millis() as u64),
        }))
    }

    /// Changes how long the first connection to a new host waits for its
    /// certificate (90 seconds by default).
    #[doc(hidden)]
    pub fn set_issue_wait(&self, wait: Duration) {
        self.issue_wait_ms.store(wait.as_millis() as u64, std::sync::atomic::Ordering::Relaxed);
    }

    fn issue_wait(&self) -> Duration {
        Duration::from_millis(self.issue_wait_ms.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Changes how long a TLS handshake may take (10 seconds by default).
    #[doc(hidden)]
    pub fn set_handshake_timeout(&self, timeout: Duration) {
        self.handshake_timeout_ms.store(timeout.as_millis() as u64, std::sync::atomic::Ordering::Relaxed);
    }

    /// Changes how long open connections may take to finish once serving
    /// stops (10 seconds by default).
    #[doc(hidden)]
    pub fn set_drain_timeout(&self, timeout: Duration) {
        self.drain_timeout_ms.store(timeout.as_millis() as u64, std::sync::atomic::Ordering::Relaxed);
    }

    fn handshake_timeout(&self) -> Duration {
        Duration::from_millis(self.handshake_timeout_ms.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// The ACME settings; `None` with a fixed certificate.
    fn acme(&self) -> Option<Acme<'_>> {
        match &self.settings.source {
            CertSource::Acme { directory, contact, ca_file } => Some(Acme { directory, contact: contact.as_deref(), ca_file: ca_file.as_deref() }),
            CertSource::Files { .. } => None,
        }
    }

    /// The certificate for `host` (the canonical host without SNI),
    /// ordering one if needed.
    pub async fn certificate(&self, host: Option<&str>) -> Result<Arc<CertifiedKey>, TlsError> {
        if let Some(k) = &self.fixed {
            return Ok(k.clone());
        }
        let host = match host {
            Some(h) => h.to_owned(),
            None => self.state.config.base_domain(),
        };
        if let Some(c) = self.certs.read().expect("lock").get(&host)
            && c.checked.elapsed() < RECHECK
            && c.not_after > OffsetDateTime::now_utc()
        {
            return Ok(c.key.clone());
        }
        if let Some(c) = self.load(&host).await? {
            return Ok(c.key);
        }
        if self.not_served.read().expect("lock").get(&host).is_some_and(|t| t.elapsed() < NEGATIVE_TTL) {
            return Err(TlsError::Refused(format!("{host} is not served here")));
        }
        let served = crate::tenancy::serves_host(&self.state, &host).await.map_err(|e| TlsError::Refused(e.detail))?;
        if !served {
            remember(&mut self.not_served.write().expect("lock"), &host, NOT_SERVED_MAX);
            return Err(TlsError::Refused(format!("{host} is not served here")));
        }
        // Order now; if another instance holds the lease, wait for its result.
        let wait = self.issue_wait();
        let deadline = Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(left, self.issue(&host)).await {
                Ok(Ok(true)) => {}
                Ok(Ok(false)) => {
                    // Held elsewhere: a running order, or backing off after a failure.
                    let failed: Option<(Option<String>,)> =
                        sqlx::query_as("SELECT last_error FROM acme_leases WHERE host = $1 AND failures > 0 AND until > now()")
                            .bind(&host)
                            .fetch_optional(&self.state.db)
                            .await?;
                    if let Some((why,)) = failed {
                        return Err(TlsError::Acme(format!("ordering a certificate for {host} failed recently: {}", why.unwrap_or_default())));
                    }
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(TlsError::Acme(format!("ordering a certificate for {host} timed out"))),
            }
            if let Some(c) = self.load(&host).await? {
                return Ok(c.key);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            tokio::time::sleep(left.min(Duration::from_secs(2))).await;
            // Budget spent: a last look rather than an order with no time left.
            if Instant::now() >= deadline {
                return Ok(self.load(&host).await?.ok_or_else(|| TlsError::Acme(format!("no certificate for {host} yet")))?.key);
            }
        }
    }

    /// Loads `host`'s stored certificate into the cache; `None` if there is
    /// none, or it has expired.
    async fn load(&self, host: &str) -> Result<Option<Cached>, TlsError> {
        let row: Option<(String, Vec<u8>, OffsetDateTime)> =
            sqlx::query_as("SELECT chain_pem, key_sealed, not_after FROM tls_certificates WHERE host = $1").bind(host).fetch_optional(&self.state.db).await?;
        let Some((chain, sealed, not_after)) = row.filter(|r| r.2 > OffsetDateTime::now_utc()) else {
            self.certs.write().expect("lock").remove(host);
            return Ok(None);
        };
        let key = self.state.sealer.open(&key_context(host), &sealed).map_err(cert_err)?;
        let key = certified_key(parse_chain(&chain)?, PrivateKeyDer::Pkcs8(key.into()))?;
        let c = Cached { key, not_after, checked: Instant::now() };
        self.certs.write().expect("lock").insert(host.to_owned(), c.clone());
        Ok(Some(c))
    }

    /// The TLS-ALPN-01 challenge certificate for `host`, if an order is
    /// pending.
    async fn challenge(&self, host: &str) -> Result<Arc<CertifiedKey>, TlsError> {
        let row: Option<(Vec<u8>, Vec<u8>)> = sqlx::query_as("SELECT cert_der, key_sealed FROM acme_challenges WHERE host = $1 AND expires_at > now()")
            .bind(host)
            .fetch_optional(&self.state.db)
            .await?;
        let (der, sealed) = row.ok_or_else(|| TlsError::Refused(format!("no pending challenge for {host}")))?;
        let key = self.state.sealer.open(&format!("acme_challenge:{host}"), &sealed).map_err(cert_err)?;
        certified_key(vec![CertificateDer::from(der)], PrivateKeyDer::Pkcs8(key.into()))
    }

    async fn account(&self, acme: Acme<'_>) -> Result<Account, TlsError> {
        let Acme { directory, contact, ca_file } = acme;
        let mut slot = self.account.lock().await;
        if let Some(a) = slot.as_ref() {
            return Ok(a.clone());
        }
        let builder = || match ca_file {
            Some(f) => Account::builder_with_root(f).map_err(acme_err),
            None => Account::builder().map_err(acme_err),
        };
        let ctx = format!("acme_account:{directory}");
        let stored: Option<(Vec<u8>,)> =
            sqlx::query_as("SELECT credentials_sealed FROM acme_accounts WHERE directory = $1").bind(directory).fetch_optional(&self.state.db).await?;
        let account = match stored {
            Some((sealed,)) => {
                let json = self.state.sealer.open(&ctx, &sealed).map_err(acme_err)?;
                let creds: instant_acme::AccountCredentials = serde_json::from_slice(&json).map_err(acme_err)?;
                builder()?.from_credentials(creds).await.map_err(acme_err)?
            }
            None => {
                let mailto = contact.map(|c| format!("mailto:{c}"));
                let contacts: Vec<&str> = mailto.iter().map(String::as_str).collect();
                let (account, creds) = builder()?
                    .create(&NewAccount { contact: &contacts, terms_of_service_agreed: true, only_return_existing: false }, directory.to_owned(), None)
                    .await
                    .map_err(acme_err)?;
                let sealed = self.state.sealer.seal(&ctx, &serde_json::to_vec(&creds).map_err(acme_err)?);
                // Two instances may race to create the account; the first stored one wins.
                let won = sqlx::query("INSERT INTO acme_accounts (directory, credentials_sealed) VALUES ($1, $2) ON CONFLICT DO NOTHING")
                    .bind(directory)
                    .bind(&sealed)
                    .execute(&self.state.db)
                    .await?
                    .rows_affected()
                    == 1;
                if won {
                    account
                } else {
                    drop(slot);
                    return Box::pin(self.account(acme)).await;
                }
            }
        };
        *slot = Some(account.clone());
        Ok(account)
    }

    /// Orders a certificate for `host` under its lease. `Ok(false)`: the
    /// lease is held elsewhere (another order is running, or backing off).
    pub async fn issue(&self, host: &str) -> Result<bool, TlsError> {
        let Some(acme) = self.acme() else {
            return Ok(false);
        };
        let _permit = self.orders.acquire().await.map_err(acme_err)?;
        let now = OffsetDateTime::now_utc();
        let leased = sqlx::query(
            "INSERT INTO acme_leases (host, until) VALUES ($1, $2)
             ON CONFLICT (host) DO UPDATE SET until = EXCLUDED.until WHERE acme_leases.until <= now()",
        )
        .bind(host)
        .bind(now + LEASE)
        .execute(&self.state.db)
        .await?
        .rows_affected()
            == 1;
        if !leased {
            return Ok(false);
        }
        // Another instance may have finished just before the lease was taken.
        let fresh: Option<(OffsetDateTime,)> = sqlx::query_as("SELECT not_after FROM tls_certificates WHERE host = $1 AND not_after > $2")
            .bind(host)
            .bind(now + RENEW_BEFORE)
            .fetch_optional(&self.state.db)
            .await?;
        let result = if fresh.is_some() { Ok(()) } else { self.order(host, acme).await };
        let _ = sqlx::query("DELETE FROM acme_challenges WHERE host = $1").bind(host).execute(&self.state.db).await;
        match &result {
            Ok(()) => {
                sqlx::query("UPDATE acme_leases SET until = now(), failures = 0, last_error = NULL WHERE host = $1").bind(host).execute(&self.state.db).await?;
            }
            Err(e) => {
                tracing::warn!(%host, error = %e, "certificate order failed");
                // Back off: 1, 2, 4 … minutes, at most six hours.
                sqlx::query(
                    "UPDATE acme_leases SET failures = failures + 1, last_error = $2,
                            until = now() + LEAST(interval '6 hours', interval '1 minute' * power(2, LEAST(failures, 12)))
                      WHERE host = $1",
                )
                .bind(host)
                .bind(e.to_string().chars().take(1000).collect::<String>())
                .execute(&self.state.db)
                .await?;
            }
        }
        result.map(|()| true)
    }

    async fn order(&self, host: &str, acme: Acme<'_>) -> Result<(), TlsError> {
        let account = self.account(acme).await?;
        let ids = [Identifier::Dns(host.to_owned())];
        let mut order = account.new_order(&NewOrder::new(&ids)).await.map_err(acme_err)?;
        let mut authzs = order.authorizations();
        while let Some(a) = authzs.next().await {
            let mut a = a.map_err(acme_err)?;
            match a.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                s => return Err(TlsError::Acme(format!("authorization is {s:?}"))),
            }
            let mut ch = a.challenge(ChallengeType::TlsAlpn01).ok_or_else(|| TlsError::Acme("the CA offers no tls-alpn-01 challenge".into()))?;
            let digest = ch.key_authorization().digest();
            let key = rcgen::KeyPair::generate().map_err(cert_err)?;
            let mut params = rcgen::CertificateParams::new(vec![host.to_owned()]).map_err(cert_err)?;
            params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(digest.as_ref())];
            let cert = params.self_signed(&key).map_err(cert_err)?;
            sqlx::query(
                "INSERT INTO acme_challenges (host, cert_der, key_sealed, expires_at) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (host) DO UPDATE SET cert_der = EXCLUDED.cert_der, key_sealed = EXCLUDED.key_sealed, expires_at = EXCLUDED.expires_at",
            )
            .bind(host)
            .bind(cert.der().as_ref())
            .bind(self.state.sealer.seal(&format!("acme_challenge:{host}"), &key.serialize_der()))
            .bind(OffsetDateTime::now_utc() + CHALLENGE_TTL)
            .execute(&self.state.db)
            .await?;
            ch.set_ready().await.map_err(acme_err)?;
        }
        let retry = RetryPolicy::new().timeout(Duration::from_secs(60));
        let status = order.poll_ready(&retry).await.map_err(acme_err)?;
        if status != OrderStatus::Ready {
            // An order carrying the CA's error is already an Err from
            // poll_ready, with the CA's detail.
            return Err(TlsError::Acme(format!("order is {status:?}")));
        }
        let key = rcgen::KeyPair::generate().map_err(cert_err)?;
        let mut params = rcgen::CertificateParams::new(vec![host.to_owned()]).map_err(cert_err)?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        let csr = params.serialize_request(&key).map_err(cert_err)?;
        order.finalize_csr(csr.der()).await.map_err(acme_err)?;
        let chain = order.poll_certificate(&retry).await.map_err(acme_err)?;
        let parsed = parse_chain(&chain)?;
        let expires = not_after(&parsed[0])?;
        sqlx::query(
            "INSERT INTO tls_certificates (host, chain_pem, key_sealed, not_after) VALUES ($1, $2, $3, $4)
             ON CONFLICT (host) DO UPDATE SET chain_pem = EXCLUDED.chain_pem, key_sealed = EXCLUDED.key_sealed,
                                              not_after = EXCLUDED.not_after, issued_at = now()",
        )
        .bind(host)
        .bind(&chain)
        .bind(self.state.sealer.seal(&key_context(host), &key.serialize_der()))
        .bind(expires)
        .execute(&self.state.db)
        .await?;
        self.certs.write().expect("lock").remove(host);
        tracing::info!(%host, not_after = %expires, "certificate issued");
        Ok(())
    }

    /// Renews certificates that expire within 30 days, and drops those of
    /// hosts no longer served. Returns (renewed, dropped).
    pub async fn renew_due(&self) -> Result<(usize, usize), TlsError> {
        if self.acme().is_none() {
            return Ok((0, 0));
        }
        let rows: Vec<(String,)> = sqlx::query_as("SELECT host FROM tls_certificates WHERE not_after < $1 ORDER BY not_after")
            .bind(OffsetDateTime::now_utc() + RENEW_BEFORE)
            .fetch_all(&self.state.db)
            .await?;
        let (mut renewed, mut dropped) = (0, 0);
        for (host,) in rows {
            let served = crate::tenancy::serves_host(&self.state, &host).await.map_err(|e| TlsError::Refused(e.detail));
            if let Ok(false) = served {
                sqlx::query("DELETE FROM tls_certificates WHERE host = $1").bind(&host).execute(&self.state.db).await?;
                self.certs.write().expect("lock").remove(&host);
                dropped += 1;
                continue;
            }
            // A failed check skips the host like a failed order.
            let r = async {
                served?;
                self.issue(&host).await
            };
            match r.await {
                Ok(true) => renewed += 1,
                Ok(false) => {}
                Err(e) => tracing::warn!(%host, error = %e, "renewal failed"),
            }
        }
        Ok((renewed, dropped))
    }

    /// Accepts TLS connections on `listener` until `shutdown` fires, then
    /// lets open connections finish (bounded).
    pub async fn serve(self: Arc<Self>, listener: TcpListener, app: axum::Router, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        let graceful = hyper_util::server::graceful::GracefulShutdown::new();
        loop {
            let r = tokio::select! {
                r = listener.accept() => r,
                _ = shutdown.changed() => break,
            };
            let Some((sock, peer)) = accepted(r).await else { continue };
            let tls = self.clone();
            let app = app.clone();
            let watcher = graceful.watcher();
            tokio::spawn(async move {
                if let Err(e) = tls.connection(sock, peer, app, watcher).await {
                    tracing::debug!(%peer, error = %e, "TLS connection ended");
                }
            });
        }
        let limit = Duration::from_millis(self.drain_timeout_ms.load(std::sync::atomic::Ordering::Relaxed));
        if tokio::time::timeout(limit, graceful.shutdown()).await.is_err() {
            tracing::warn!("open TLS connections did not finish in time");
        }
    }

    async fn connection(
        &self,
        sock: tokio::net::TcpStream,
        peer: SocketAddr,
        app: axum::Router,
        watcher: hyper_util::server::graceful::Watcher,
    ) -> Result<(), TlsError> {
        let start = tokio::time::timeout(self.handshake_timeout(), LazyConfigAcceptor::new(Acceptor::default(), sock))
            .await
            .map_err(|_| TlsError::Refused("handshake timed out".into()))?
            .map_err(cert_err)?;
        let hello = start.client_hello();
        let sni = server_name(&hello);
        let acme = hello.alpn().is_some_and(|mut a| a.any(|p| p == ACME_TLS_ALPN));
        if acme {
            // RFC 8737: answer with the challenge certificate, then close.
            let host = sni.ok_or_else(|| TlsError::Refused("tls-alpn-01 without SNI".into()))?;
            let cfg = server_config(&self.state.config.tls_policy, self.challenge(&host).await?, vec![ACME_TLS_ALPN.to_vec()], None);
            let _ = tokio::time::timeout(self.handshake_timeout(), start.into_stream(cfg)).await;
            return Ok(());
        }
        let key = self.certificate(sni.as_deref()).await?;
        let cfg = server_config(&self.state.config.tls_policy, key, vec![b"h2".to_vec(), b"http/1.1".to_vec()], self.client_verifier.clone());
        let stream = tokio::time::timeout(self.handshake_timeout(), start.into_stream(cfg))
            .await
            .map_err(|_| TlsError::Refused("handshake timed out".into()))?
            .map_err(cert_err)?;
        let presented =
            stream.get_ref().1.peer_certificates().and_then(|c| crate::client_cert::ClientCert::new(c.iter().map(|c| c.clone().into_owned()).collect()));
        let trust_proxy_headers = self.state.config.trust_proxy_headers;
        let svc = tower::service_fn(move |mut req: Request<hyper::body::Incoming>| {
            let app = app.clone();
            let sni = sni.clone();
            let presented = presented.clone();
            async move {
                let forwarded_host = if trust_proxy_headers {
                    req.headers()
                        .get("x-forwarded-host")
                        .and_then(|h| h.to_str().ok())
                        .filter(|h| oauthz_domain::normalize_hostname(h).is_some())
                        .and_then(|h| axum::http::HeaderValue::from_str(h).ok())
                } else {
                    None
                };
                if let Some(forwarded_host) = forwarded_host {
                    // The trusted proxy's public authority is independent of
                    // the backend SNI used for this TLS connection.
                    req.headers_mut().insert(axum::http::header::HOST, forwarded_host);
                } else if let Some(sni) = &sni {
                    let host = req.headers().get(axum::http::header::HOST).and_then(|h| h.to_str().ok()).or_else(|| req.uri().host());
                    match host {
                        Some(h) if host_matches_sni(h, sni) => {}
                        Some(_) => {
                            let mut r = Response::new(Body::from("misdirected request"));
                            *r.status_mut() = StatusCode::MISDIRECTED_REQUEST;
                            return Ok::<_, std::convert::Infallible>(r);
                        }
                        // Without a Host the request is for the name the
                        // client asked for in the handshake: route it to
                        // that tenant, not to the default one.
                        None => {
                            // `insert` replaces a Host that isn't usable text. An SNI
                            // name has passed `normalize_hostname`: ASCII letters, digits, `-`, `.`.
                            let v = axum::http::HeaderValue::from_str(sni).expect("an SNI name is a valid header value");
                            req.headers_mut().insert(axum::http::header::HOST, v);
                        }
                    }
                }
                req.extensions_mut().insert(ConnectInfo(peer));
                if let Some(c) = presented {
                    req.extensions_mut().insert(c);
                }
                tower::ServiceExt::oneshot(app, req.map(Body::new)).await
            }
        });
        let builder = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
        let conn = builder.serve_connection_with_upgrades(hyper_util::rt::TokioIo::new(stream), hyper_util::service::TowerToHyperService::new(svc));
        watcher.watch(conn.into_owned()).await.map_err(|e| TlsError::Refused(e.to_string()))
    }
}

fn host_matches_sni(host: &str, sni: &str) -> bool {
    let host = host.trim();
    let host = host.rsplit_once(':').filter(|(_, p)| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())).map_or(host, |(h, _)| h);
    host.eq_ignore_ascii_case(sni)
}

/// Renews certificates `first` after start, then twice a day, until
/// shutdown.
pub fn spawn_renewals(tls: Arc<Tls>, mut shutdown: tokio::sync::watch::Receiver<bool>, first: Duration) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut delay = first;
        loop {
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                _ = shutdown.changed() => {}
            }
            if *shutdown.borrow() {
                break;
            }
            log_renewals(tls.renew_due().await);
            delay = Duration::from_secs(12 * 3600);
        }
    })
}

fn log_renewals(r: Result<(usize, usize), TlsError>) {
    match r {
        Ok((0, 0)) => {}
        Ok((renewed, dropped)) => tracing::info!(renewed, dropped, "certificates renewed"),
        Err(e) => tracing::warn!(error = %e, "certificate renewal failed"),
    }
}

/// Remembers that `host` is not served, forgetting everything once `max`
/// hosts are remembered (a flood of names must not grow it without bound).
fn remember(not_served: &mut HashMap<String, Instant>, host: &str, max: usize) {
    if not_served.len() >= max {
        not_served.clear();
    }
    not_served.insert(host.to_owned(), Instant::now());
}

/// The plain-HTTP listener's answer when built-in TLS is on: health and
/// metrics stay reachable, everything else is redirected to HTTPS.
pub async fn redirect_to_https(
    tls_port: u16,
    routes: std::sync::Arc<crate::paths::Routes>,
    req: Request<Body>,
    next: axum::middleware::Next,
) -> Response<Body> {
    let path = req.uri().path();
    if ["healthz", "readyz", "metrics"].iter().any(|n| routes.is_under(path, n)) {
        return next.run(req).await;
    }
    let host = req.headers().get(axum::http::header::HOST).and_then(|h| h.to_str().ok()).and_then(|h| {
        let bare = h.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map_or(h, |(h, _)| h);
        oauthz_domain::normalize_hostname(bare)
    });
    let Some(host) = host else {
        let mut r = Response::new(Body::from("Host header required"));
        *r.status_mut() = StatusCode::BAD_REQUEST;
        return r;
    };
    let port = if tls_port == 443 { String::new() } else { format!(":{tls_port}") };
    let pq = req.uri().path_and_query().map_or("/", |p| p.as_str());
    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::PERMANENT_REDIRECT;
    r.headers_mut().extend(format!("https://{host}{port}{pq}").parse().ok().map(|v| (axum::http::header::LOCATION, v)));
    r
}

/// An accepted connection; after a failed accept (out of file descriptors,
/// say), a short pause and `None`, so the loop tries again without spinning.
async fn accepted<T>(r: std::io::Result<T>) -> Option<T> {
    match r {
        Ok(x) => Some(x),
        Err(e) => {
            tracing::debug!(error = %e, "accept failed");
            tokio::time::sleep(Duration::from_millis(50)).await;
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn failed_accepts_pause_and_retry() {
        assert_eq!(accepted::<u8>(Ok(7)).await, Some(7));
        let started = std::time::Instant::now();
        assert_eq!(accepted::<u8>(Err(std::io::Error::other("too many open files"))).await, None);
        assert!(started.elapsed() >= Duration::from_millis(50));
    }

    #[test]
    fn challenge_certificate_carries_the_acme_identifier() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["a.example.com".to_owned()]).unwrap();
        params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(&[7u8; 32])];
        let cert = params.self_signed(&key).unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(cert.der()).unwrap();
        // id-pe-acmeIdentifier, critical, OCTET STRING of the digest.
        let ext = parsed.extensions().iter().find(|e| e.oid.to_id_string() == "1.3.6.1.5.5.7.1.31").expect("acmeIdentifier");
        assert!(ext.critical);
        assert_eq!(&ext.value[2..], &[7u8; 32]);
        assert!(certified_key(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(key.serialize_der().into())).is_ok());
    }

    #[test]
    fn refusals_of_files_and_bounds() {
        assert!(parse_chain("").unwrap_err().to_string().contains("no certificate"));
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["a.example.com".to_owned()]).unwrap().self_signed(&key).unwrap();
        assert_eq!(parse_chain(&cert.pem()).unwrap().len(), 1);
        let empty = std::env::temp_dir().join(format!("oauthz-empty-ca-{}.pem", std::process::id()));
        std::fs::write(&empty, "").unwrap();
        let e = client_verifier(&oauthz_tls::Policy::default(), &empty).err().unwrap().to_string();
        assert!(e.contains("oauthz-empty-ca") && e.contains("root trust anchors"), "{e}");
        std::fs::remove_file(&empty).unwrap();
        // The not-served memory is bounded.
        let mut ns = HashMap::new();
        remember(&mut ns, "a.example", 2);
        remember(&mut ns, "b.example", 2);
        remember(&mut ns, "c.example", 2);
        assert_eq!(ns.keys().collect::<Vec<_>>(), vec!["c.example"]);
        log_renewals(Ok((0, 0)));
        log_renewals(Ok((1, 2)));
        log_renewals(Err(TlsError::Acme("down".into())));
    }
}
