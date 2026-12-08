//! Postgres over TLS from the [`Policy`](crate::Policy).
//!
//! sqlx builds its own TLS configuration (TLS 1.2 allowed, classical key
//! exchange) and takes none from the caller, so oauthz builds sqlx without
//! TLS. When the database is reached over TLS, sqlx talks plain Postgres to
//! a Unix socket in a private directory (mode 0700, this process only), and
//! a relay opens each connection to the server with Postgres's `SSLRequest`
//! and a TLS 1.3 handshake under the policy.
//!
//! `sslmode` in `DATABASE_URL` keeps libpq's meaning: `require` encrypts
//! without checking the certificate, `verify-ca` checks the chain,
//! `verify-full` the chain and the host name. `sslrootcert` (a PEM file)
//! replaces the public roots; `sslcert` and `sslkey` present a client
//! certificate. In strict mode a database off this host must use TLS:
//! `disable`, `allow` and `prefer` (sqlx's default) are refused for it. On
//! loopback and Unix sockets, which leave no host, they connect in plain.

use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr as _;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::Policy;

/// Postgres's `SSLRequest`: length 8, code 80877103.
pub const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

const ACCEPT_BACKOFF: std::time::Duration = std::time::Duration::from_millis(100);

#[derive(Debug, thiserror::Error)]
pub enum DbTlsError {
    #[error("DATABASE_URL: {0}")]
    Url(String),
    #[error(
        "the post-quantum strict TLS policy requires TLS to the database at {0}: set sslmode=verify-full (or verify-ca, require) in DATABASE_URL, or OAUTHZ_PQC_MODE=loose"
    )]
    PlainRefused(String),
    #[error("{0}: {1}")]
    File(String, String),
    #[error("database TLS: {0}")]
    Tls(String),
    #[error("database TLS to {0}: {1}")]
    Connect(String, io::Error),
}

/// How the server certificate is checked (libpq's `sslmode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// `require`: encrypted, any certificate.
    Nothing,
    /// `verify-ca`: the chain, not the name.
    Chain,
    /// `verify-full`: the chain and the name.
    Full,
}

/// How sqlx reaches the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// Directly, in plain: a Unix socket, loopback, or `sslmode=disable`
    /// (or `allow`, `prefer` in loose mode) without TLS available.
    Plain,
    /// Through the relay. `fallback`: plain if the server refuses TLS
    /// (`allow`, `prefer`, loose mode only).
    Relay { host: String, port: u16, check: Check, fallback: bool },
}

fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// What `opts` asks for, under `policy`.
pub fn plan(opts: &PgConnectOptions, policy: &Policy) -> Result<Plan, DbTlsError> {
    let host = opts.get_host().to_owned();
    let port = opts.get_port();
    let relay = |check, fallback| Plan::Relay { host: host.clone(), port, check, fallback };
    // A Unix socket never leaves the host; libpq ignores sslmode for it too.
    if opts.get_socket().is_some() {
        return Ok(Plan::Plain);
    }
    Ok(match opts.get_ssl_mode() {
        PgSslMode::Require => relay(Check::Nothing, false),
        PgSslMode::VerifyCa => relay(Check::Chain, false),
        PgSslMode::VerifyFull => relay(Check::Full, false),
        _ if is_loopback(&host) => Plan::Plain,
        _ if policy.strict() => return Err(DbTlsError::PlainRefused(host)),
        PgSslMode::Disable => Plan::Plain,
        PgSslMode::Allow | PgSslMode::Prefer => relay(Check::Nothing, true),
    })
}

/// The URL's `sslrootcert`, `sslcert` and `sslkey` (or sqlx's dashed
/// spellings).
/// The URL already parsed as connection options, so it parses here too.
fn files(url: &str) -> [Option<PathBuf>; 3] {
    let url = url::Url::parse(url).ok();
    let get = |names: [&str; 2]| url.iter().flat_map(|u| u.query_pairs()).find(|(k, _)| names.contains(&k.as_ref())).map(|(_, v)| PathBuf::from(v.as_ref()));
    [get(["sslrootcert", "ssl-root-cert"]), get(["sslcert", "ssl-cert"]), get(["sslkey", "ssl-key"])]
}

fn read(path: &Path) -> Result<Vec<u8>, DbTlsError> {
    std::fs::read(path).map_err(|e| DbTlsError::File(path.display().to_string(), e.to_string()))
}

fn certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, DbTlsError> {
    let certs: Vec<_> =
        CertificateDer::pem_slice_iter(&read(path)?).collect::<Result<_, _>>().map_err(|e| DbTlsError::File(path.display().to_string(), e.to_string()))?;
    if certs.is_empty() {
        return Err(DbTlsError::File(path.display().to_string(), "no certificate".into()));
    }
    Ok(certs)
}

/// The client configuration for `check`, trusting `root_cert` (or the
/// public roots) and presenting `identity`.
pub fn client_config(policy: &Policy, check: Check, root_cert: Option<&Path>, identity: Option<(&Path, &Path)>) -> Result<ClientConfig, DbTlsError> {
    let mut roots = RootCertStore::empty();
    match root_cert {
        Some(path) => {
            for c in certs(path)? {
                roots.add(c).map_err(|e| DbTlsError::File(path.display().to_string(), e.to_string()))?;
            }
        }
        None => roots = crate::public_roots(),
    }
    let builder = policy.client_config().dangerous().with_custom_certificate_verifier(verifier(policy, check, roots)?);
    match identity {
        Some((cert, key)) => {
            let key = PrivateKeyDer::from_pem_slice(&read(key)?).map_err(|e| DbTlsError::File(key.display().to_string(), e.to_string()))?;
            builder.with_client_auth_cert(certs(cert)?, key).map_err(|e| DbTlsError::Tls(e.to_string()))
        }
        None => Ok(builder.with_no_client_auth()),
    }
}

/// A server certificate verifier for `check`, trusting `roots`.
pub fn verifier(policy: &Policy, check: Check, roots: RootCertStore) -> Result<Arc<dyn ServerCertVerifier>, DbTlsError> {
    let inner = policy.server_verifier(roots).map_err(|e| DbTlsError::Tls(e.to_string()))?;
    Ok(Arc::new(Verifier { inner, check }))
}

/// webpki, relaxed as `sslmode` asks. The handshake signature is always
/// checked: the server must hold the certificate's key.
#[derive(Debug)]
struct Verifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    check: Check,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if self.check == Check::Nothing {
            return Ok(ServerCertVerified::assertion());
        }
        let checked = self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp, now);
        let wrong_name =
            matches!(checked, Err(rustls::Error::InvalidCertificate(CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. })));
        if wrong_name && self.check == Check::Chain {
            return Ok(ServerCertVerified::assertion());
        }
        checked
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

trait Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream for T {}

/// Opens connections to one database server under one configuration.
#[derive(Clone)]
pub struct Upstream {
    host: String,
    port: u16,
    name: ServerName<'static>,
    connector: tokio_rustls::TlsConnector,
    fallback: bool,
}

impl Upstream {
    pub fn new(host: &str, port: u16, config: ClientConfig, fallback: bool) -> Result<Self, DbTlsError> {
        let name = ServerName::try_from(host.trim_matches(['[', ']']).to_owned()).map_err(|e| DbTlsError::Url(format!("host {host:?}: {e}")))?;
        Ok(Self { host: host.to_owned(), port, name, connector: tokio_rustls::TlsConnector::from(Arc::new(config)), fallback })
    }

    fn at(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// A connection to the server, after `SSLRequest` and the handshake (or
    /// in plain, if the server refuses TLS and `fallback` allows it).
    async fn open(&self) -> io::Result<Box<dyn Stream>> {
        let mut tcp = tokio::net::TcpStream::connect((self.host.trim_matches(['[', ']']), self.port)).await?;
        tcp.write_all(&SSL_REQUEST).await?;
        let mut answer = [0u8; 1];
        tcp.read_exact(&mut answer).await?;
        match answer[0] {
            b'S' => Ok(Box::new(self.connector.connect(self.name.clone(), tcp).await?)),
            b'N' if self.fallback => Ok(Box::new(tcp)),
            b'N' => Err(io::Error::other("the server does not accept TLS")),
            other => Err(io::Error::other(format!("unexpected answer {other:#04x} to SSLRequest"))),
        }
    }

    /// Opens one connection and closes it, so a bad configuration fails at
    /// start-up rather than on the first query.
    pub async fn probe(&self) -> Result<(), DbTlsError> {
        let mut s = self.open().await.map_err(|e| DbTlsError::Connect(self.at(), e))?;
        let _ = s.shutdown().await;
        Ok(())
    }

    async fn relay(self, mut local: tokio::net::UnixStream) {
        match self.open().await {
            Ok(mut remote) => {
                let _ = tokio::io::copy_bidirectional(&mut local, &mut remote).await;
            }
            Err(e) => tracing::warn!(database = %self.at(), error = %e, "database TLS connection failed"),
        }
    }
}

/// The relay's socket directory and accept loop; both end when it drops.
#[derive(Debug)]
pub struct Relay {
    dir: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl Relay {
    /// Listens in a new private directory under `parent`, at the socket
    /// name sqlx derives from `port`.
    pub fn start(upstream: Upstream, parent: &Path) -> io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt as _;
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = parent.join(format!("oauthz-db-{}-{n}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let listener = match tokio::net::UnixListener::bind(dir.join(format!(".s.PGSQL.{}", upstream.port))) {
            Ok(l) => l,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(e);
            }
        };
        let task = tokio::spawn(async move {
            loop {
                let accepted = listener.accept().await;
                // Errors such as EMFILE persist for a while: pause, do not spin.
                let pause = if accepted.is_err() { ACCEPT_BACKOFF } else { std::time::Duration::ZERO };
                accepted.into_iter().for_each(|(local, _)| drop(tokio::spawn(upstream.clone().relay(local))));
                tokio::time::sleep(pause).await;
            }
        });
        Ok(Self { dir, task })
    }

    /// The directory to give sqlx as its socket.
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// sqlx options for `url` under `policy`, and the relay they connect
/// through, if any: keep it as long as the pool. sqlx itself never
/// negotiates TLS.
pub async fn connect_options(url: &str, policy: &Policy) -> Result<(PgConnectOptions, Option<Relay>), DbTlsError> {
    connect_options_in(url, policy, &std::env::temp_dir()).await
}

/// [`connect_options`], with the relay's socket directory under `parent`.
pub async fn connect_options_in(url: &str, policy: &Policy, parent: &Path) -> Result<(PgConnectOptions, Option<Relay>), DbTlsError> {
    let opts = PgConnectOptions::from_str(url).map_err(|e| DbTlsError::Url(e.to_string()))?;
    let Plan::Relay { host, port, check, fallback } = plan(&opts, policy)? else {
        return Ok((opts.ssl_mode(PgSslMode::Disable), None));
    };
    let [root, cert, key] = files(url);
    let identity = match (&cert, &key) {
        (Some(c), Some(k)) => Some((c.as_path(), k.as_path())),
        (None, None) => None,
        _ => return Err(DbTlsError::Url("sslcert and sslkey go together".into())),
    };
    let upstream = Upstream::new(&host, port, client_config(policy, check, root.as_deref(), identity)?, fallback)?;
    upstream.probe().await?;
    let relay = Relay::start(upstream, parent).map_err(|e| DbTlsError::Tls(format!("relay socket: {e}")))?;
    let opts = opts.socket(relay.dir()).ssl_mode(PgSslMode::Disable);
    Ok((opts, Some(relay)))
}
