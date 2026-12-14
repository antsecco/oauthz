use std::sync::Arc;

use oauthz_tls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// A CA and a leaf it signed for `names`.
pub struct Pki {
    pub ca_pem: String,
    pub ca_der: CertificateDer<'static>,
    pub leaf: Vec<CertificateDer<'static>>,
    pub leaf_pem: String,
    pub key_pem: String,
}

impl Pki {
    pub fn new(names: &[&str]) -> Self {
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.distinguished_name.push(rcgen::DnType::CommonName, "test CA");
        p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::DigitalSignature];
        let ca = rcgen::CertifiedIssuer::self_signed(p, rcgen::KeyPair::generate().unwrap()).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>()).unwrap().signed_by(&key, &ca).unwrap();
        Self { ca_pem: ca.pem(), ca_der: ca.der().clone(), leaf: vec![leaf.der().clone()], leaf_pem: leaf.pem(), key_pem: key.serialize_pem() }
    }

    pub fn key(&self) -> PrivateKeyDer<'static> {
        use oauthz_tls::rustls::pki_types::pem::PemObject as _;
        PrivateKeyDer::from_pem_slice(self.key_pem.as_bytes()).unwrap()
    }

    pub fn roots(&self) -> oauthz_tls::rustls::RootCertStore {
        let mut r = oauthz_tls::rustls::RootCertStore::empty();
        r.add(self.ca_der.clone()).unwrap();
        r
    }
}

/// A Postgres stand-in on 127.0.0.1: answers each `SSLRequest` with
/// `answer`, then (after a TLS handshake under `server`, for `S`) echoes
/// what it reads. Returns its port.
pub async fn fake_postgres(answer: u8, server: Option<Arc<oauthz_tls::rustls::ServerConfig>>) -> u16 {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let server = server.clone();
            tokio::spawn(async move {
                let mut req = [0u8; 8];
                if sock.read_exact(&mut req).await.is_err() || req != oauthz_tls::postgres::SSL_REQUEST {
                    return;
                }
                sock.write_all(&[answer]).await.unwrap();
                match (answer, server) {
                    (b'S', Some(cfg)) => {
                        if let Ok(tls) = tokio_rustls::TlsAcceptor::from(cfg).accept(sock).await {
                            let (mut r, mut w) = tokio::io::split(tls);
                            let _ = tokio::io::copy(&mut r, &mut w).await;
                        }
                    }
                    _ => {
                        let (mut r, mut w) = sock.split();
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                    }
                }
            });
        }
    });
    port
}

use std::path::{Path, PathBuf};

use oauthz_tls::postgres::{self, Check, DbTlsError, Plan, Relay, Upstream};
use oauthz_tls::rustls::crypto::CryptoProvider;
use oauthz_tls::rustls::crypto::aws_lc_rs::{self as aws, kx_group};
use oauthz_tls::rustls::pki_types::{ServerName, UnixTime};
use oauthz_tls::rustls::{self, CipherSuite, ClientConfig, NamedGroup, ProtocolVersion, ServerConfig};
use oauthz_tls::{Mode, Policy, PolicyError};
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const STRICT: Policy = Policy { pqc: true, mode: Mode::Strict };
const LOOSE: Policy = Policy { pqc: true, mode: Mode::Loose };
const CLASSICAL: Policy = Policy { pqc: false, mode: Mode::Strict };

fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let pairs: Vec<(String, String)> = pairs.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect();
    move |k| pairs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
}

#[test]
fn policy_comes_from_the_environment() {
    assert_eq!(Policy::from_vars(vars(&[])).unwrap(), STRICT);
    assert_eq!(Policy::default(), STRICT);
    assert_eq!(Policy::from_vars(vars(&[("OAUTHZ_PQC_ENABLED", ""), ("OAUTHZ_PQC_MODE", "")])).unwrap(), STRICT);
    assert_eq!(Policy::from_vars(vars(&[("OAUTHZ_PQC_ENABLED", "true"), ("OAUTHZ_PQC_MODE", "strict")])).unwrap(), STRICT);
    assert_eq!(Policy::from_vars(vars(&[("OAUTHZ_PQC_ENABLED", "1"), ("OAUTHZ_PQC_MODE", "loose")])).unwrap(), LOOSE);
    assert_eq!(Policy::from_vars(vars(&[("OAUTHZ_PQC_ENABLED", "false")])).unwrap(), CLASSICAL);
    assert_eq!(Policy::from_vars(vars(&[("OAUTHZ_PQC_ENABLED", "0"), ("OAUTHZ_PQC_MODE", "loose")])).unwrap(), Policy { pqc: false, mode: Mode::Loose });
    let e = Policy::from_vars(vars(&[("OAUTHZ_PQC_ENABLED", "yes")])).unwrap_err();
    assert_eq!(e.to_string(), "OAUTHZ_PQC_ENABLED must be true or false, not \"yes\"");
    let e = Policy::from_vars(vars(&[("OAUTHZ_PQC_MODE", "lenient")])).unwrap_err();
    assert_eq!(e.to_string(), "OAUTHZ_PQC_MODE must be strict or loose, not \"lenient\"");
    assert!(matches!(e, PolicyError::Config(_)));
}

#[test]
fn strict_mode_offers_only_ml_kem_and_256_bit_ciphers() {
    assert!(STRICT.strict() && !LOOSE.strict() && !CLASSICAL.strict() && !Policy { pqc: false, mode: Mode::Loose }.strict());
    let names = |p: &Policy| p.kx_groups().iter().map(|g| g.name()).collect::<Vec<_>>();
    let suites = |p: &Policy| p.cipher_suites().iter().map(|s| s.suite()).collect::<Vec<_>>();
    let pq = [NamedGroup::X25519MLKEM768, NamedGroup::secp256r1MLKEM768, NamedGroup::MLKEM1024, NamedGroup::MLKEM768];
    assert_eq!(names(&STRICT), pq);
    assert_eq!(names(&LOOSE), [&pq[..], &[NamedGroup::X25519, NamedGroup::secp256r1, NamedGroup::secp384r1]].concat());
    assert_eq!(names(&CLASSICAL), aws::DEFAULT_KX_GROUPS.iter().map(|g| g.name()).collect::<Vec<_>>());
    assert_eq!(suites(&STRICT), [CipherSuite::TLS13_AES_256_GCM_SHA384, CipherSuite::TLS13_CHACHA20_POLY1305_SHA256]);
    let all = [CipherSuite::TLS13_AES_256_GCM_SHA384, CipherSuite::TLS13_CHACHA20_POLY1305_SHA256, CipherSuite::TLS13_AES_128_GCM_SHA256];
    assert_eq!(suites(&LOOSE), all);
    assert_eq!(suites(&CLASSICAL), all);
    for p in [STRICT, LOOSE, CLASSICAL] {
        let provider = p.provider();
        assert!(provider.cipher_suites.iter().all(|s| s.version() == &rustls::version::TLS13), "{p}: TLS 1.3 suites only");
        assert_eq!(provider.kx_groups.len(), p.kx_groups().len());
    }
    assert_eq!(oauthz_tls::VERSIONS, &[&rustls::version::TLS13]);
}

#[test]
fn the_policy_describes_itself() {
    assert_eq!(STRICT.to_string(), "post-quantum strict");
    assert_eq!(LOOSE.to_string(), "post-quantum loose");
    assert_eq!(CLASSICAL.to_string(), "classical");
    assert_eq!(
        STRICT.describe(),
        "post-quantum strict: TLS 1.3; key exchange X25519MLKEM768, secp256r1MLKEM768, MLKEM1024, MLKEM768; ciphers TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256"
    );
    assert!(LOOSE.describe().contains("X25519, secp256r1, secp384r1; ciphers") && LOOSE.describe().ends_with("TLS13_AES_128_GCM_SHA256"));
}

/// The only test that installs a process-wide provider.
#[test]
fn install_makes_the_policy_the_process_default_once() {
    STRICT.install().unwrap();
    STRICT.install().unwrap();
    let names: Vec<_> = CryptoProvider::get_default().unwrap().kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(names, [NamedGroup::X25519MLKEM768, NamedGroup::secp256r1MLKEM768, NamedGroup::MLKEM1024, NamedGroup::MLKEM768]);
    let e = LOOSE.install().unwrap_err();
    assert!(matches!(e, PolicyError::Installed(LOOSE)));
    assert_eq!(e.to_string(), "this process already uses a different TLS crypto provider than the post-quantum loose policy");
    // A library building its own configuration from the default gets no TLS 1.2 suite.
    let cfg = ClientConfig::builder().with_root_certificates(rustls::RootCertStore::empty()).with_no_client_auth();
    assert!(cfg.crypto_provider().cipher_suites.iter().all(|s| s.version() == &rustls::version::TLS13));
}

type Negotiated = (NamedGroup, CipherSuite, ProtocolVersion);

/// A handshake over an in-memory pipe; what the client negotiated.
async fn handshake(server: ServerConfig, client: ClientConfig, name: &str) -> Result<Negotiated, String> {
    let (c, s) = tokio::io::duplex(1 << 16);
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
    let name = ServerName::try_from(name.to_owned()).unwrap();
    let (srv, cli) = tokio::join!(async move { acceptor.accept(s).await.map(|mut t| tokio::spawn(async move { t.read(&mut [0; 1]).await })) }, async move {
        let mut t = connector.connect(name, c).await?;
        t.write_all(b"x").await?;
        Ok::<_, std::io::Error>(t)
    });
    let cli = cli.map_err(|e| e.to_string())?;
    srv.map_err(|e| e.to_string())?;
    let conn = cli.get_ref().1;
    Ok((conn.negotiated_key_exchange_group().unwrap().name(), conn.negotiated_cipher_suite().unwrap().suite(), conn.protocol_version().unwrap()))
}

fn server(p: &Policy, pki: &Pki) -> ServerConfig {
    p.server_config().with_no_client_auth().with_single_cert(pki.leaf.clone(), pki.key()).unwrap()
}

fn client(p: &Policy, pki: &Pki) -> ClientConfig {
    p.client_config().with_root_certificates(pki.roots()).with_no_client_auth()
}

/// A peer as most of today's software is configured: TLS 1.2 and 1.3,
/// classical key exchange only.
fn classical_client(pki: &Pki) -> ClientConfig {
    let provider = CryptoProvider { kx_groups: vec![kx_group::X25519, kx_group::SECP256R1], ..aws::default_provider() };
    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(pki.roots())
        .with_no_client_auth()
}

fn tls12_client(pki: &Pki) -> ClientConfig {
    ClientConfig::builder_with_provider(Arc::new(aws::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(pki.roots())
        .with_no_client_auth()
}

fn tls12_server(pki: &Pki) -> ServerConfig {
    ServerConfig::builder_with_provider(Arc::new(aws::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(pki.leaf.clone(), pki.key())
        .unwrap()
}

#[tokio::test]
async fn strict_peers_agree_on_ml_kem_and_refuse_classical_and_tls12() {
    let pki = Pki::new(&["db.test"]);
    let n = handshake(server(&STRICT, &pki), client(&STRICT, &pki), "db.test").await.unwrap();
    assert_eq!(n, (NamedGroup::X25519MLKEM768, CipherSuite::TLS13_AES_256_GCM_SHA384, ProtocolVersion::TLSv1_3));
    // A loose or classical-policy client still lands on ML-KEM with a strict server.
    assert_eq!(handshake(server(&STRICT, &pki), client(&LOOSE, &pki), "db.test").await.unwrap().0, NamedGroup::X25519MLKEM768);
    assert_eq!(handshake(server(&STRICT, &pki), client(&CLASSICAL, &pki), "db.test").await.unwrap().0, NamedGroup::X25519MLKEM768);
    // Classical-only key exchange, TLS 1.2 and AES-128-only peers are refused.
    assert!(handshake(server(&STRICT, &pki), classical_client(&pki), "db.test").await.is_err());
    assert!(handshake(server(&STRICT, &pki), tls12_client(&pki), "db.test").await.is_err());
    let aes128 = CryptoProvider { cipher_suites: vec![aws::cipher_suite::TLS13_AES_128_GCM_SHA256], ..aws::default_provider() };
    let aes128 = ClientConfig::builder_with_provider(Arc::new(aes128))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(pki.roots())
        .with_no_client_auth();
    assert!(handshake(server(&STRICT, &pki), aes128, "db.test").await.is_err());
    // As a client: TLS 1.2 servers are refused under every policy.
    for p in [STRICT, LOOSE, CLASSICAL] {
        assert!(handshake(tls12_server(&pki), client(&p, &pki), "db.test").await.is_err(), "{p}");
    }
}

#[tokio::test]
async fn loose_and_classical_policies_fall_back_but_stay_on_tls13() {
    let pki = Pki::new(&["db.test"]);
    for p in [LOOSE, CLASSICAL] {
        let n = handshake(server(&p, &pki), classical_client(&pki), "db.test").await.unwrap();
        assert_eq!(n, (NamedGroup::X25519, CipherSuite::TLS13_AES_256_GCM_SHA384, ProtocolVersion::TLSv1_3), "{p}");
        assert!(handshake(server(&p, &pki), tls12_client(&pki), "db.test").await.is_err(), "{p}");
    }
    assert_eq!(handshake(server(&LOOSE, &pki), client(&LOOSE, &pki), "db.test").await.unwrap().0, NamedGroup::X25519MLKEM768);
}

#[tokio::test]
async fn client_certificates_are_verified_under_the_policy() {
    let pki = Pki::new(&["db.test"]);
    let caller = Pki::new(&["caller"]);
    assert!(STRICT.client_verifier(rustls::RootCertStore::empty()).is_err());
    assert!(STRICT.server_verifier(rustls::RootCertStore::empty()).is_err());
    let srv = STRICT
        .server_config()
        .with_client_cert_verifier(STRICT.client_verifier(caller.roots()).unwrap())
        .with_single_cert(pki.leaf.clone(), pki.key())
        .unwrap();
    let with_cert = STRICT.client_config().with_root_certificates(pki.roots()).with_client_auth_cert(caller.leaf.clone(), caller.key()).unwrap();
    assert!(handshake(srv.clone(), with_cert, "db.test").await.is_ok());
    assert!(handshake(srv, client(&STRICT, &pki), "db.test").await.is_err());
    let verifier = STRICT.server_verifier(pki.roots()).unwrap();
    assert!(STRICT.client_config().dangerous().with_custom_certificate_verifier(verifier).with_no_client_auth().crypto_provider().cipher_suites.len() == 2);
}

/// The client certificates a server under `verifier` saw, after a handshake
/// with `client`; an error if the handshake failed.
async fn peer_certificates(verifier: Arc<dyn rustls::server::danger::ClientCertVerifier>, client: ClientConfig, pki: &Pki) -> Result<Option<usize>, String> {
    let srv = STRICT.server_config().with_client_cert_verifier(verifier).with_single_cert(pki.leaf.clone(), pki.key()).unwrap();
    let (c, s) = tokio::io::duplex(1 << 16);
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv));
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
    let name = ServerName::try_from("db.test").unwrap();
    let (srv, cli) = tokio::join!(acceptor.accept(s), async move {
        let mut t = connector.connect(name, c).await?;
        t.write_all(b"x").await?;
        Ok::<_, std::io::Error>(t)
    });
    cli.map_err(|e| e.to_string())?;
    let srv = srv.map_err(|e| e.to_string())?;
    Ok(srv.get_ref().1.peer_certificates().map(<[_]>::len))
}

#[tokio::test]
async fn optional_client_certificates_need_only_proof_of_possession() {
    let pki = Pki::new(&["db.test"]);
    // A certificate no CA here vouches for, and a self-signed one.
    let caller = Pki::new(&["caller"]);
    let key = rcgen::KeyPair::generate().unwrap();
    let own = rcgen::CertificateParams::new(vec!["self".to_owned()]).unwrap().self_signed(&key).unwrap();
    let own_key = {
        use oauthz_tls::rustls::pki_types::pem::PemObject as _;
        PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).unwrap()
    };
    let v = STRICT.optional_client_verifier();
    assert!(!v.client_auth_mandatory() && v.offer_client_auth() && v.root_hint_subjects().is_empty());
    assert!(!v.supported_verify_schemes().is_empty());
    let with = |chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>| {
        STRICT.client_config().with_root_certificates(pki.roots()).with_client_auth_cert(chain, key).unwrap()
    };
    assert_eq!(peer_certificates(v.clone(), with(caller.leaf.clone(), caller.key()), &pki).await, Ok(Some(1)));
    assert_eq!(peer_certificates(v.clone(), with(vec![own.der().clone()], own_key), &pki).await, Ok(Some(1)));
    assert_eq!(peer_certificates(v.clone(), client(&STRICT, &pki), &pki).await, Ok(None));
    // (A client cannot even be configured with a certificate whose key it
    // does not hold: rustls checks that the two belong together.)
    // The policy never negotiates TLS 1.2, but the verifier itself checks
    // TLS 1.2 signatures as well (a server built without the policy).
    let srv = ServerConfig::builder_with_provider(Arc::new(aws::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_client_cert_verifier(v)
        .with_single_cert(pki.leaf.clone(), pki.key())
        .unwrap();
    let tls12 = |chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>| {
        ClientConfig::builder_with_provider(Arc::new(aws::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(pki.roots())
            .with_client_auth_cert(chain, key)
            .unwrap()
    };
    assert!(handshake(srv, tls12(caller.leaf.clone(), caller.key()), "db.test").await.is_ok());
}

#[test]
fn signing_keys_and_public_roots() {
    let pki = Pki::new(&["x"]);
    assert!(oauthz_tls::signing_key(&pki.key()).is_ok());
    let junk = rustls::pki_types::PrivateKeyDer::Pkcs8(vec![1, 2, 3].into());
    assert!(oauthz_tls::signing_key(&junk).is_err());
    assert!(oauthz_tls::public_roots().roots.len() > 50);
}

fn opts(url: &str) -> PgConnectOptions {
    url.parse().unwrap()
}

#[test]
fn database_connections_are_planned_by_sslmode_and_policy() {
    let relay = |host: &str, check, fallback| Plan::Relay { host: host.into(), port: 5432, check, fallback };
    for p in [STRICT, LOOSE, CLASSICAL] {
        assert_eq!(postgres::plan(&opts("postgres://u@db.example/x?sslmode=require"), &p).unwrap(), relay("db.example", Check::Nothing, false));
        assert_eq!(postgres::plan(&opts("postgres://u@db.example/x?sslmode=verify-ca"), &p).unwrap(), relay("db.example", Check::Chain, false));
        assert_eq!(postgres::plan(&opts("postgres://u@db.example/x?sslmode=verify-full"), &p).unwrap(), relay("db.example", Check::Full, false));
        // Unix sockets and loopback never leave the host.
        assert_eq!(postgres::plan(&opts("postgres://u@db.example/x?host=/run/postgresql&sslmode=require"), &p).unwrap(), Plan::Plain);
        for url in ["postgres://u@localhost/x", "postgres://u@127.0.0.1/x?sslmode=disable", "postgres://u@[::1]/x?sslmode=allow", "postgres://u@LOCALHOST/x"] {
            assert_eq!(postgres::plan(&opts(url), &p).unwrap(), Plan::Plain, "{url}");
        }
    }
    for url in ["postgres://u@db.example/x", "postgres://u@db.example/x?sslmode=disable", "postgres://u@10.0.0.5/x?sslmode=allow"] {
        let e = postgres::plan(&opts(url), &STRICT).unwrap_err();
        assert!(matches!(e, DbTlsError::PlainRefused(_)) && e.to_string().contains("set sslmode=verify-full"), "{url}: {e}");
    }
    for p in [LOOSE, CLASSICAL] {
        assert_eq!(postgres::plan(&opts("postgres://u@db.example/x?sslmode=disable"), &p).unwrap(), Plan::Plain);
        assert_eq!(postgres::plan(&opts("postgres://u@db.example/x?sslmode=prefer"), &p).unwrap(), relay("db.example", Check::Nothing, true));
        assert_eq!(postgres::plan(&opts("postgres://u@db.example/x?sslmode=allow"), &p).unwrap(), relay("db.example", Check::Nothing, true));
    }
}

fn write(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    p
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("oauthz-tls-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn database_client_configuration_reports_bad_files() {
    let d = scratch("files");
    let pki = Pki::new(&["db.test"]);
    let other = Pki::new(&["db.test"]);
    let ca = write(&d, "ca.pem", &pki.ca_pem);
    let cert = write(&d, "cert.pem", &pki.leaf_pem);
    let key = write(&d, "key.pem", &pki.key_pem);
    let other_key = write(&d, "other.pem", &other.key_pem);
    let empty = write(&d, "empty.pem", "nothing here\n");
    let bad_pem = write(&d, "bad.pem", "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n");
    let bad_der = write(&d, "der.pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
    let missing = d.join("missing.pem");
    let cfg = |root: Option<&Path>, id: Option<(&Path, &Path)>| postgres::client_config(&STRICT, Check::Full, root, id);
    assert!(cfg(None, None).is_ok());
    assert!(cfg(Some(&ca), Some((&cert, &key))).is_ok());
    for (root, want) in [(&missing, "missing.pem"), (&empty, "no certificate"), (&bad_pem, "bad.pem"), (&bad_der, "der.pem")] {
        let e = cfg(Some(root), None).unwrap_err().to_string();
        assert!(matches!(cfg(Some(root), None), Err(DbTlsError::File(..))) && e.contains(want), "{e}");
    }
    assert!(matches!(cfg(None, Some((&cert, &missing))), Err(DbTlsError::File(..))));
    assert!(matches!(cfg(None, Some((&cert, &empty))), Err(DbTlsError::File(..))));
    assert!(matches!(cfg(None, Some((&missing, &key))), Err(DbTlsError::File(..))));
    assert!(matches!(cfg(None, Some((&cert, &other_key))), Err(DbTlsError::Tls(_))));
    std::fs::remove_dir_all(&d).unwrap();
}

#[tokio::test]
async fn database_certificate_checks_follow_sslmode() {
    let pki = Pki::new(&["db.test"]);
    let now = UnixTime::now();
    let right = ServerName::try_from("db.test").unwrap();
    let wrong = ServerName::try_from("other.test").unwrap();
    let junk = rustls::pki_types::CertificateDer::from(vec![1, 2, 3]);
    let v = |c| postgres::verifier(&STRICT, c, pki.roots()).unwrap();
    assert!(v(Check::Nothing).verify_server_cert(&junk, &[], &wrong, &[], now).is_ok());
    assert!(v(Check::Chain).verify_server_cert(&pki.leaf[0], &[], &wrong, &[], now).is_ok());
    assert!(v(Check::Chain).verify_server_cert(&junk, &[], &right, &[], now).is_err());
    assert!(v(Check::Full).verify_server_cert(&pki.leaf[0], &[], &right, &[], now).is_ok());
    assert!(v(Check::Full).verify_server_cert(&pki.leaf[0], &[], &wrong, &[], now).is_err());
    assert!(!v(Check::Full).supported_verify_schemes().is_empty());
    assert!(matches!(postgres::verifier(&STRICT, Check::Full, rustls::RootCertStore::empty()), Err(DbTlsError::Tls(_))));
    // The handshake signature is checked whatever sslmode says: here with a
    // TLS 1.2 server (only reachable outside the policy) and a TLS 1.3 one.
    let tls12 = ClientConfig::builder_with_provider(Arc::new(aws::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(v(Check::Nothing))
        .with_no_client_auth();
    assert_eq!(handshake(tls12_server(&pki), tls12, "other.test").await.unwrap().2, ProtocolVersion::TLSv1_2);
    let tls13 = STRICT.client_config().dangerous().with_custom_certificate_verifier(v(Check::Chain)).with_no_client_auth();
    assert!(handshake(server(&STRICT, &pki), tls13, "other.test").await.is_ok());
}

fn pg_server(pki: &Pki) -> Option<Arc<ServerConfig>> {
    Some(Arc::new(server(&STRICT, pki)))
}

async fn echo(dir: &Path, port: u16) -> Vec<u8> {
    let mut s = tokio::net::UnixStream::connect(dir.join(format!(".s.PGSQL.{port}"))).await.unwrap();
    s.write_all(b"startup").await.unwrap();
    let mut buf = vec![0; 7];
    match s.read_exact(&mut buf).await {
        Ok(_) => buf,
        Err(_) => Vec::new(),
    }
}

#[tokio::test]
async fn database_connections_go_through_the_policy_relay() {
    let d = scratch("relay");
    let pki = Pki::new(&["127.0.0.1"]);
    let ca = write(&d, "ca.pem", &pki.ca_pem);
    let port = fake_postgres(b'S', pg_server(&pki)).await;
    let url = format!("postgres://u:p@127.0.0.1:{port}/db?sslmode=verify-full&sslrootcert={}", ca.display());
    let (o, relay) = postgres::connect_options(&url, &STRICT).await.unwrap();
    let relay = relay.unwrap();
    assert!(matches!(o.get_ssl_mode(), PgSslMode::Disable));
    assert_eq!(o.get_socket().unwrap(), relay.dir());
    assert_eq!(o.get_port(), port);
    use std::os::unix::fs::PermissionsExt as _;
    assert_eq!(std::fs::metadata(relay.dir()).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(echo(relay.dir(), port).await, b"startup");
    let dir = relay.dir().to_owned();
    drop(relay);
    assert!(!dir.exists());

    // sqlx's dashed spelling, and verify-full against the public roots fails.
    let url = format!("postgres://u@127.0.0.1:{port}/db?ssl-mode=verify-ca&ssl-root-cert={}", ca.display());
    assert!(postgres::connect_options(&url, &STRICT).await.unwrap().1.is_some());
    let e = postgres::connect_options(&format!("postgres://u@127.0.0.1:{port}/db?sslmode=verify-full"), &STRICT).await.unwrap_err();
    assert!(matches!(e, DbTlsError::Connect(..)) && e.to_string().starts_with(&format!("database TLS to 127.0.0.1:{port}: ")), "{e}");
    assert!(postgres::connect_options(&format!("postgres://u@127.0.0.1:{port}/db?sslmode=require"), &STRICT).await.unwrap().1.is_some());
    std::fs::remove_dir_all(&d).unwrap();
}

#[tokio::test]
async fn database_client_certificates_and_url_errors() {
    let d = scratch("identity");
    let pki = Pki::new(&["127.0.0.1"]);
    let caller = Pki::new(&["oauthz"]);
    let ca = write(&d, "ca.pem", &pki.ca_pem);
    let cert = write(&d, "cert.pem", &caller.leaf_pem);
    let key = write(&d, "key.pem", &caller.key_pem);
    let srv = STRICT
        .server_config()
        .with_client_cert_verifier(STRICT.client_verifier(caller.roots()).unwrap())
        .with_single_cert(pki.leaf.clone(), pki.key())
        .unwrap();
    let port = fake_postgres(b'S', Some(Arc::new(srv))).await;
    let base = format!("postgres://u@127.0.0.1:{port}/db?sslmode=verify-full&sslrootcert={}", ca.display());
    let (_, relay) = postgres::connect_options(&format!("{base}&sslcert={}&sslkey={}", cert.display(), key.display()), &STRICT).await.unwrap();
    assert_eq!(echo(relay.as_ref().unwrap().dir(), port).await, b"startup");
    let (_, relay) = postgres::connect_options(&format!("{base}&ssl-cert={}&ssl-key={}", cert.display(), key.display()), &STRICT).await.unwrap();
    assert!(relay.is_some());
    // Without the client certificate the server refuses it.
    let (_, relay) = postgres::connect_options(&base, &STRICT).await.unwrap();
    assert_eq!(echo(relay.as_ref().unwrap().dir(), port).await, b"");
    let e = postgres::connect_options(&format!("{base}&sslcert={}", cert.display()), &STRICT).await.unwrap_err();
    assert_eq!(e.to_string(), "DATABASE_URL: sslcert and sslkey go together");
    assert!(matches!(postgres::connect_options("not a url", &STRICT).await, Err(DbTlsError::Url(_))));
    // The relay's socket cannot be created: reported, not a panic.
    let e = postgres::connect_options_in(&base, &STRICT, Path::new("/nonexistent/parent")).await.unwrap_err();
    assert!(e.to_string().contains("relay socket"), "{e}");
    assert!(matches!(postgres::connect_options("postgres://u@db.example/x", &STRICT).await, Err(DbTlsError::PlainRefused(_))));
    assert!(matches!(
        postgres::connect_options(&format!("postgres://u@127.0.0.1:{port}/db?sslmode=require&sslrootcert=/nonexistent"), &STRICT).await,
        Err(DbTlsError::File(..))
    ));
    let (o, relay) = postgres::connect_options("postgres://u@localhost:5432/x?sslmode=prefer", &STRICT).await.unwrap();
    assert!(relay.is_none() && matches!(o.get_ssl_mode(), PgSslMode::Disable) && o.get_socket().is_none());
    std::fs::remove_dir_all(&d).unwrap();
}

#[tokio::test]
async fn servers_without_tls_are_refused_unless_fallback_is_allowed() {
    let cfg = || postgres::client_config(&LOOSE, Check::Nothing, None, None).unwrap();
    let plain = fake_postgres(b'N', None).await;
    Upstream::new("127.0.0.1", plain, cfg(), true).unwrap().probe().await.unwrap();
    let e = Upstream::new("127.0.0.1", plain, cfg(), false).unwrap().probe().await.unwrap_err();
    assert_eq!(e.to_string(), format!("database TLS to 127.0.0.1:{plain}: the server does not accept TLS"));
    let odd = fake_postgres(b'E', None).await;
    let e = Upstream::new("127.0.0.1", odd, cfg(), true).unwrap().probe().await.unwrap_err();
    assert!(e.to_string().ends_with("unexpected answer 0x45 to SSLRequest"), "{e}");
    // A fallback relay passes plain bytes through.
    let d = scratch("fallback");
    let relay = Relay::start(Upstream::new("127.0.0.1", plain, cfg(), true).unwrap(), &d).unwrap();
    assert_eq!(echo(relay.dir(), plain).await, b"startup");
    // The upstream is gone: the relay closes the local connection.
    let gone = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gone_port = gone.local_addr().unwrap().port();
    drop(gone);
    assert!(matches!(Upstream::new("127.0.0.1", gone_port, cfg(), false).unwrap().probe().await, Err(DbTlsError::Connect(..))));
    let relay = Relay::start(Upstream::new("127.0.0.1", gone_port, cfg(), false).unwrap(), &d).unwrap();
    assert_eq!(echo(relay.dir(), gone_port).await, b"");
    assert!(matches!(Upstream::new("not a host name!", 1, cfg(), false), Err(DbTlsError::Url(_))));
    assert!(Upstream::new("[::1]", 5432, cfg(), false).is_ok());
    std::fs::remove_dir_all(&d).unwrap();
}

#[tokio::test]
async fn the_relay_socket_needs_a_usable_directory() {
    let cfg = || postgres::client_config(&STRICT, Check::Nothing, None, None).unwrap();
    let up = || Upstream::new("127.0.0.1", 5432, cfg(), false).unwrap();
    assert!(Relay::start(up(), Path::new("/nonexistent/parent")).is_err());
    // Longer than a Unix socket path may be: the directory is removed again.
    let d = scratch("long");
    let long = d.join("x".repeat(100));
    std::fs::create_dir(&long).unwrap();
    assert!(Relay::start(up(), &long).is_err());
    assert_eq!(std::fs::read_dir(&long).unwrap().count(), 0);
    std::fs::remove_dir_all(&d).unwrap();
}
