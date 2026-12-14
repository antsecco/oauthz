//! Built-in TLS with certificates from an ACME CA: a small in-process CA
//! (directory, account, order, TLS-ALPN-01 validation against the server's
//! own listener, finalization) drives `tls::Tls` through issuance, reuse
//! by another instance, renewal and the CA's refusals.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::http::{HeaderValue, Method, Response, StatusCode, Uri};
use data_encoding::BASE64URL_NOPAD;
use oauthz_server::tls::{CertSource, Tls, TlsSettings};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::{Value, json};

/// How the mock CA answers.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    /// Validates the challenge on the server's TLS listener, then issues.
    Issue,
    /// The authorization is already valid: no challenge.
    Authorized,
    /// The authorization is invalid.
    AuthzInvalid,
    /// Only an http-01 challenge is offered.
    NoTlsAlpn,
    /// The order turns invalid after the challenge.
    OrderInvalid,
    /// The order turns invalid after the challenge, with the CA's reason.
    OrderRejected,
    /// New orders are answered after three seconds.
    Slow,
}

struct Ca {
    base: String,
    issuer: rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
    mode: Mode,
    /// The server's TLS listener, where challenges are validated.
    listener: Option<SocketAddr>,
    host: String,
    status: &'static str,
    chain: Option<String>,
    accounts: usize,
    orders: usize,
    /// Whether the last challenge handshake presented an acmeIdentifier.
    validated: bool,
    /// Stored as if by another instance while an account is being created.
    race: Option<(sqlx::PgPool, String, Vec<u8>)>,
}

type Shared = Arc<Mutex<Ca>>;

fn ca_issuer() -> rcgen::CertifiedIssuer<'static, rcgen::KeyPair> {
    let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    p.distinguished_name.push(rcgen::DnType::CommonName, "mock ACME CA");
    p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::DigitalSignature];
    rcgen::CertifiedIssuer::self_signed(p, rcgen::KeyPair::generate().unwrap()).unwrap()
}

/// The public key of a CSR (P-384, rcgen's default), for signing it: rcgen
/// parses CSRs only with a feature this crate does not need.
struct CsrKey(Vec<u8>);

impl rcgen::PublicKeyData for CsrKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P384_SHA384
    }
}

/// Starts the CA over HTTPS; returns it, its directory URL and the PEM file
/// of its root (the ACME client's `ca_file`).
async fn start_ca(dir: &std::path::Path) -> (Shared, String, std::path::PathBuf) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("https://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let issuer = ca_issuer();
    let root = dir.join("acme-root.pem");
    std::fs::write(&root, issuer.pem()).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap().signed_by(&key, &issuer).unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()))
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let ca = Arc::new(Mutex::new(Ca {
        base: base.clone(),
        issuer,
        mode: Mode::Issue,
        listener: None,
        host: String::new(),
        status: "pending",
        chain: None,
        accounts: 0,
        orders: 0,
        validated: false,
        race: None,
    }));
    let app = axum::Router::new().fallback(handle).with_state(ca.clone());
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else { continue };
            let (acceptor, app) = (acceptor.clone(), app.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(sock).await else { return };
                let svc = hyper_util::service::TowerToHyperService::new(app);
                let _ = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    (ca, format!("{base}/dir"), root)
}

/// The payload of a JWS request body (`None` for POST-as-GET).
fn payload(body: &[u8]) -> Option<Value> {
    let jws: Value = serde_json::from_slice(body).ok()?;
    let p = BASE64URL_NOPAD.decode(jws["payload"].as_str()?.as_bytes()).ok()?;
    serde_json::from_slice(&p).ok()
}

fn reply(status: StatusCode, body: Value, location: Option<String>) -> Response<Body> {
    let mut r = Response::new(Body::from(body.to_string()));
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert("content-type", HeaderValue::from_static("application/json"));
    h.insert("replay-nonce", HeaderValue::from_static("bm9uY2U"));
    if let Some(l) = location {
        h.insert("location", l.parse().unwrap());
    }
    r
}

fn order_json(ca: &Ca) -> Value {
    let mut o = json!({
        "status": ca.status,
        "identifiers": [{"type": "dns", "value": ca.host}],
        "authorizations": [format!("{}/authz", ca.base)],
        "finalize": format!("{}/finalize", ca.base),
    });
    if ca.status == "invalid" && ca.mode == Mode::OrderRejected {
        o["error"] = json!({"type": "urn:ietf:params:acme:error:rejectedIdentifier", "detail": "policy forbids this name"});
    }
    if ca.chain.is_some() {
        o["certificate"] = json!(format!("{}/cert", ca.base));
    }
    o
}

async fn handle(axum::extract::State(ca): axum::extract::State<Shared>, method: Method, uri: Uri, body: Bytes) -> Response<Body> {
    let base = ca.lock().unwrap().base.clone();
    match (method, uri.path()) {
        (Method::GET, "/dir") => reply(
            StatusCode::OK,
            json!({"newNonce": format!("{base}/nonce"), "newAccount": format!("{base}/account"), "newOrder": format!("{base}/order")}),
            None,
        ),
        (_, "/nonce") => reply(StatusCode::OK, json!({}), None),
        (Method::POST, "/account") => {
            let race = {
                let mut ca = ca.lock().unwrap();
                ca.accounts += 1;
                ca.race.take()
            };
            if let Some((db, directory, sealed)) = race {
                sqlx::query("INSERT INTO acme_accounts (directory, credentials_sealed) VALUES ($1, $2)")
                    .bind(directory)
                    .bind(sealed)
                    .execute(&db)
                    .await
                    .unwrap();
            }
            reply(StatusCode::CREATED, json!({"status": "valid"}), Some(format!("{base}/acct/1")))
        }
        (Method::POST, "/order") => {
            if ca.lock().unwrap().mode == Mode::Slow {
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            }
            let host = payload(&body).and_then(|p| p["identifiers"][0]["value"].as_str().map(str::to_owned)).unwrap_or_default();
            let mut ca = ca.lock().unwrap();
            ca.host = host;
            ca.chain = None;
            ca.orders += 1;
            ca.status = if ca.mode == Mode::Authorized { "ready" } else { "pending" };
            reply(StatusCode::CREATED, order_json(&ca), Some(format!("{base}/order/1")))
        }
        (Method::POST, "/order/1") => reply(StatusCode::OK, order_json(&ca.lock().unwrap()), None),
        (Method::POST, "/authz") => {
            let ca = ca.lock().unwrap();
            let status = match ca.mode {
                Mode::Authorized => "valid",
                Mode::AuthzInvalid => "invalid",
                _ => "pending",
            };
            let kind = if ca.mode == Mode::NoTlsAlpn { "http-01" } else { "tls-alpn-01" };
            let ch = json!({"type": kind, "url": format!("{base}/challenge"), "token": "dG9rZW4", "status": "pending"});
            reply(StatusCode::OK, json!({"identifier": {"type": "dns", "value": ca.host}, "status": status, "challenges": [ch]}), None)
        }
        (Method::POST, "/challenge") => {
            let (listener, host, mode) = {
                let ca = ca.lock().unwrap();
                (ca.listener, ca.host.clone(), ca.mode)
            };
            // Validate the way a CA does: a TLS handshake naming the host
            // with the acme-tls/1 protocol.
            let validated = match listener {
                Some(addr) => challenge_has_identifier(addr, &host).await,
                None => false,
            };
            let mut ca = ca.lock().unwrap();
            ca.validated = validated;
            ca.status = if matches!(mode, Mode::OrderInvalid | Mode::OrderRejected) || !validated { "invalid" } else { "ready" };
            reply(StatusCode::OK, json!({"type": "tls-alpn-01", "url": format!("{base}/challenge"), "token": "dG9rZW4", "status": "processing"}), None)
        }
        (Method::POST, "/finalize") => {
            let csr = payload(&body).and_then(|p| p["csr"].as_str().and_then(|c| BASE64URL_NOPAD.decode(c.as_bytes()).ok())).unwrap_or_default();
            let (_, req) = <x509_parser::certification_request::X509CertificationRequest as x509_parser::prelude::FromDer<_>>::from_der(&csr).unwrap();
            let spki = req.certification_request_info.subject_pki.subject_public_key.data.to_vec();
            let mut ca = ca.lock().unwrap();
            let leaf = rcgen::CertificateParams::new(vec![ca.host.clone()]).unwrap().signed_by(&CsrKey(spki), &ca.issuer).unwrap();
            ca.chain = Some(format!("{}{}", leaf.pem(), ca.issuer.pem()));
            ca.status = "valid";
            reply(StatusCode::OK, order_json(&ca), None)
        }
        (Method::POST, "/cert") => {
            let chain = ca.lock().unwrap().chain.clone().unwrap_or_default();
            let mut r = reply(StatusCode::OK, json!({}), None);
            *r.body_mut() = Body::from(chain);
            r.headers_mut().insert("content-type", HeaderValue::from_static("application/pem-certificate-chain"));
            r
        }
        _ => reply(StatusCode::NOT_FOUND, json!({"type": "urn:ietf:params:acme:error:malformed", "detail": "no such resource"}), None),
    }
}

/// Accepts any server certificate and keeps the leaf: the challenge
/// certificate is self-signed by design (RFC 8737).
#[derive(Debug)]
struct Keep(Mutex<Option<Vec<u8>>>);

impl rustls::client::danger::ServerCertVerifier for Keep {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        *self.0.lock().unwrap() = Some(end_entity.to_vec());
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

async fn challenge_has_identifier(addr: SocketAddr, host: &str) -> bool {
    let keep = Arc::new(Keep(Mutex::new(None)));
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(keep.clone())
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let Ok(tcp) = tokio::net::TcpStream::connect(addr).await else { return false };
    let name = ServerName::try_from(host.to_owned()).unwrap();
    if tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.is_err() {
        return false;
    }
    let leaf = keep.0.lock().unwrap().clone().unwrap_or_default();
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(&leaf) else { return false };
    cert.extensions().iter().any(|e| e.oid.to_id_string() == "1.3.6.1.5.5.7.1.31" && e.critical)
}

/// `GET /healthz` over TLS to `name` (no SNI for an IP address), trusting
/// any certificate; the status and the leaf presented.
async fn any_cert_status(addr: SocketAddr, name: &str) -> Result<(u16, Vec<u8>), String> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let keep = Arc::new(Keep(Mutex::new(None)));
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(keep.clone())
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let server = ServerName::try_from(name.to_owned()).map_err(|e| e.to_string())?;
    let mut s = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(server, tcp).await.map_err(|e| e.to_string())?;
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
    let status = String::from_utf8_lossy(&buf).get(9..12).and_then(|c| c.parse().ok()).ok_or_else(|| "no HTTP response".to_owned())?;
    let leaf = keep.0.lock().unwrap().clone().unwrap_or_default();
    Ok((status, leaf))
}

/// `GET path` over TLS with server name `name` and no Host header: the
/// status and body.
async fn no_host_get(addr: SocketAddr, name: &str, path: &str) -> Result<(u16, String), String> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Keep(Mutex::new(None))))
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let server = ServerName::try_from(name.to_owned()).map_err(|e| e.to_string())?;
    let mut s = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(server, tcp).await.map_err(|e| e.to_string())?;
    s.write_all(format!("GET {path} HTTP/1.1\r\nConnection: close\r\n\r\n").as_bytes()).await.map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text.get(9..12).and_then(|c| c.parse().ok()).ok_or_else(|| "no HTTP response".to_owned())?;
    Ok((status, text.split_once("\r\n\r\n").map(|(_, b)| b.to_owned()).unwrap_or_default()))
}

/// The status of `GET /healthz` over TLS with SNI `name` and no Host
/// header, trusting any certificate.
async fn no_host_status(addr: SocketAddr, name: &str) -> Result<u16, String> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Keep(Mutex::new(None))))
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let server = ServerName::try_from(name.to_owned()).map_err(|e| e.to_string())?;
    let mut s = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(server, tcp).await.map_err(|e| e.to_string())?;
    s.write_all(b"GET /healthz HTTP/1.1\r\nConnection: close\r\n\r\n").await.map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
    String::from_utf8_lossy(&buf).get(9..12).and_then(|c| c.parse().ok()).ok_or_else(|| "no HTTP response".to_owned())
}

/// The status of `GET /healthz` over TLS, trusting `root`.
async fn https_status(addr: SocketAddr, sni: &str, root: &str) -> Result<u16, String> {
    use rustls::pki_types::pem::PemObject as _;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(root.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let name = ServerName::try_from(sni.to_owned()).map_err(|e| e.to_string())?;
    let mut s = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.map_err(|e| e.to_string())?;
    s.write_all(format!("GET /healthz HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n").as_bytes()).await.map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
    String::from_utf8_lossy(&buf).get(9..12).and_then(|c| c.parse().ok()).ok_or_else(|| "no HTTP response".to_owned())
}

async fn start_tls(state: &oauthz_server::AppState, source: CertSource) -> (SocketAddr, Arc<Tls>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let tls = Tls::new(state.clone(), TlsSettings { listen: addr, source, client_certs: Default::default() }).unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    std::mem::forget(stop);
    tokio::spawn(tls.clone().serve(listener, oauthz_server::app(state.clone()), stopped));
    (addr, tls)
}

async fn reset(state: &oauthz_server::AppState) {
    sqlx::query("DELETE FROM acme_leases").execute(&state.db).await.unwrap();
    sqlx::query("DELETE FROM tls_certificates").execute(&state.db).await.unwrap();
}

#[tokio::test]
async fn acme_issuance_reuse_and_renewal() {
    let Ctx { app, state, super_token, _guard, .. } = skip_without_db!();
    let (ca, directory, root) = start_ca(&_guard.dir).await;
    let ca_pem = ca.lock().unwrap().issuer.pem();
    let source = CertSource::Acme { directory, contact: Some("ops@example.com".into()), ca_file: Some(root) };
    let (addr, tls) = start_tls(&state, source.clone()).await;
    ca.lock().unwrap().listener = Some(addr);

    // The first connection naming the host orders its certificate; the CA
    // validates TLS-ALPN-01 on the listener itself.
    assert_eq!(https_status(addr, BASE, &ca_pem).await, Ok(200));
    {
        let ca = ca.lock().unwrap();
        assert!(ca.validated, "the challenge handshake presented the acmeIdentifier");
        assert_eq!((ca.accounts, ca.orders), (1, 1));
    }
    // Served from the cache and the database afterwards, without new orders.
    assert_eq!(https_status(addr, BASE, &ca_pem).await, Ok(200));
    let (addr2, tls2) = start_tls(&state, source.clone()).await;
    assert_eq!(https_status(addr2, BASE, &ca_pem).await, Ok(200));
    assert_eq!(ca.lock().unwrap().orders, 1);
    // A certificate far from expiry is not ordered again.
    assert!(tls.issue(BASE).await.unwrap());
    assert_eq!(ca.lock().unwrap().orders, 1);
    // Without SNI the canonical host's certificate is presented, and any
    // Host is accepted.
    let (status, leaf) = any_cert_status(addr, "127.0.0.1").await.unwrap();
    assert_eq!(status, 200);
    let (_, cert) = x509_parser::parse_x509_certificate(&leaf).unwrap();
    assert!(cert.subject_alternative_name().unwrap().unwrap().value.general_names.iter().any(|n| n.to_string().contains(BASE)));
    // A host that is not served is remembered as such.
    for _ in 0..2 {
        assert!(tls.certificate(Some("unknown.example.org")).await.unwrap_err().to_string().contains("not served"));
    }

    // While another instance holds the host's lease, a connection waits for
    // the certificate it stores.
    let row: (String, Vec<u8>, time::OffsetDateTime) =
        sqlx::query_as("SELECT chain_pem, key_sealed, not_after FROM tls_certificates WHERE host = $1").bind(BASE).fetch_one(&state.db).await.unwrap();
    reset(&state).await;
    sqlx::query("INSERT INTO acme_leases (host, until) VALUES ($1, now() + interval '5 minutes')").bind(BASE).execute(&state.db).await.unwrap();
    let elsewhere = {
        let (db, row) = (state.db.clone(), row.clone());
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            sqlx::query("INSERT INTO tls_certificates (host, chain_pem, key_sealed, not_after) VALUES ($1, $2, $3, $4)")
                .bind(BASE)
                .bind(&row.0)
                .bind(&row.1)
                .bind(row.2)
                .execute(&db)
                .await
                .unwrap();
        })
    };
    let (addr3, tls3) = start_tls(&state, source.clone()).await;
    assert_eq!(https_status(addr3, BASE, &ca_pem).await, Ok(200));
    elsewhere.await.unwrap();
    // It gives up when nothing arrives in time …
    sqlx::query("DELETE FROM tls_certificates").execute(&state.db).await.unwrap();
    let (_, tls4) = start_tls(&state, source.clone()).await;
    tls4.set_issue_wait(std::time::Duration::from_secs(1));
    let began = std::time::Instant::now();
    assert!(tls4.certificate(Some(BASE)).await.unwrap_err().to_string().contains("no certificate"));
    assert!(began.elapsed() < std::time::Duration::from_millis(1800), "waited {:?} for a 1 s budget", began.elapsed());
    // … or when its own order takes too long.
    reset(&state).await;
    ca.lock().unwrap().mode = Mode::Slow;
    assert!(tls4.certificate(Some(BASE)).await.unwrap_err().to_string().contains("timed out"));
    ca.lock().unwrap().mode = Mode::Issue;
    drop(tls3);

    // Two instances creating the ACME account at once: the one stored first
    // is used by both.
    reset(&state).await;
    let (directory, sealed): (String, Vec<u8>) = sqlx::query_as("SELECT directory, credentials_sealed FROM acme_accounts").fetch_one(&state.db).await.unwrap();
    sqlx::query("DELETE FROM acme_accounts").execute(&state.db).await.unwrap();
    ca.lock().unwrap().race = Some((state.db.clone(), directory, sealed.clone()));
    let (addr5, tls5) = start_tls(&state, source.clone()).await;
    ca.lock().unwrap().listener = Some(addr5);
    assert!(tls5.issue(BASE).await.unwrap());
    let kept: Vec<u8> = sqlx::query_scalar("SELECT credentials_sealed FROM acme_accounts").fetch_one(&state.db).await.unwrap();
    assert_eq!(kept, sealed);
    ca.lock().unwrap().listener = Some(addr);

    // Renewal: a certificate within 30 days of expiry is renewed (by the
    // second instance, with the account stored by the first); one for a
    // host no longer served is dropped.
    sqlx::query("UPDATE tls_certificates SET not_after = now() + interval '10 days'").execute(&state.db).await.unwrap();
    sqlx::query("INSERT INTO tls_certificates (host, chain_pem, key_sealed, not_after) VALUES ('gone.example.org', 'x', '\\x00', now() + interval '1 day')")
        .execute(&state.db)
        .await
        .unwrap();
    ca.lock().unwrap().listener = Some(addr2);
    let before = {
        let ca = ca.lock().unwrap();
        (ca.accounts, ca.orders)
    };
    assert_eq!(tls2.renew_due().await.unwrap(), (1, 1));
    {
        let ca = ca.lock().unwrap();
        assert_eq!((ca.accounts, ca.orders), (before.0, before.1 + 1), "the stored account is reused");
    }
    let hosts: Vec<String> = sqlx::query_scalar("SELECT host FROM tls_certificates").fetch_all(&state.db).await.unwrap();
    assert_eq!(hosts, vec![BASE.to_owned()]);
    let renewed: bool = sqlx::query_scalar("SELECT not_after > now() + interval '30 days' FROM tls_certificates").fetch_one(&state.db).await.unwrap();
    assert!(renewed);
    // Not renewed while another instance holds the lease, nor when the CA
    // refuses.
    sqlx::query("UPDATE tls_certificates SET not_after = now() + interval '10 days'").execute(&state.db).await.unwrap();
    sqlx::query("UPDATE acme_leases SET until = now() + interval '5 minutes'").execute(&state.db).await.unwrap();
    assert_eq!(tls2.renew_due().await.unwrap(), (0, 0));
    sqlx::query("DELETE FROM acme_leases").execute(&state.db).await.unwrap();
    ca.lock().unwrap().mode = Mode::AuthzInvalid;
    assert_eq!(tls2.renew_due().await.unwrap(), (0, 0));
    ca.lock().unwrap().mode = Mode::Issue;
    // When the host check itself fails (storage down), the certificate is
    // neither renewed nor dropped, and no certificate is served for a new
    // host.
    sqlx::query("UPDATE tls_certificates SET not_after = now() + interval '60 days'").execute(&state.db).await.unwrap();
    sqlx::query("INSERT INTO tls_certificates (host, chain_pem, key_sealed, not_after) VALUES ('kept.example.org', 'x', '\\x00', now() + interval '1 day')")
        .execute(&state.db)
        .await
        .unwrap();
    for t in ["domains", "tenants"] {
        sqlx::query(sqlx::AssertSqlSafe(format!("ALTER TABLE {t} RENAME TO {t}_gone"))).execute(&state.db).await.unwrap();
    }
    let renewal = tls2.renew_due().await;
    let handshake = any_cert_status(addr2, "new.example.org").await;
    for t in ["domains", "tenants"] {
        sqlx::query(sqlx::AssertSqlSafe(format!("ALTER TABLE {t}_gone RENAME TO {t}"))).execute(&state.db).await.unwrap();
    }
    assert_eq!(renewal.unwrap(), (0, 0));
    assert!(handshake.is_err(), "no certificate without a host check");
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM tls_certificates WHERE host = 'kept.example.org'").fetch_one(&state.db).await.unwrap();
    assert_eq!(kept, 1, "a failed check keeps the certificate");
    sqlx::query("DELETE FROM tls_certificates WHERE host = 'kept.example.org'").execute(&state.db).await.unwrap();
    ca.lock().unwrap().listener = Some(addr);

    // An already valid authorization needs no challenge.
    reset(&state).await;
    ca.lock().unwrap().mode = Mode::Authorized;
    assert!(tls.issue(BASE).await.unwrap());

    // The CA's refusals fail the order, which then backs off.
    for (mode, why) in [
        (Mode::AuthzInvalid, "authorization is Invalid"),
        (Mode::NoTlsAlpn, "no tls-alpn-01 challenge"),
        (Mode::OrderInvalid, "order is Invalid"),
        (Mode::OrderRejected, "policy forbids this name"),
    ] {
        reset(&state).await;
        ca.lock().unwrap().mode = mode;
        let e = tls.issue(BASE).await.unwrap_err().to_string();
        assert!(e.contains(why), "{mode:?}: {e}");
        let failures: i32 = sqlx::query_scalar("SELECT failures FROM acme_leases WHERE host = $1").bind(BASE).fetch_one(&state.db).await.unwrap();
        assert_eq!(failures, 1);
        assert!(!tls.issue(BASE).await.unwrap(), "{mode:?}: backing off");
    }

    // On a handshake: the refusal is the answer, and while the order backs
    // off the earlier failure is given at once.
    reset(&state).await;
    ca.lock().unwrap().mode = Mode::OrderRejected;
    let fresh = Tls::new(state.clone(), TlsSettings { listen: addr, source: source.clone(), client_certs: Default::default() }).unwrap();
    let e = fresh.certificate(Some(BASE)).await.err().unwrap().to_string();
    assert!(e.contains("policy forbids this name"), "{e}");
    let e = fresh.certificate(Some(BASE)).await.err().unwrap().to_string();
    assert!(e.contains("failed recently") && e.contains("policy forbids this name"), "{e}");
    ca.lock().unwrap().mode = Mode::Issue;

    // A fixed certificate never orders or renews.
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec![BASE.to_owned()]).unwrap().self_signed(&key).unwrap();
    let (cert_file, key_file) = (_guard.dir.join("fixed.pem"), _guard.dir.join("fixed-key.pem"));
    std::fs::write(&cert_file, cert.pem()).unwrap();
    std::fs::write(&key_file, key.serialize_pem()).unwrap();
    let fixed =
        Tls::new(state.clone(), TlsSettings { listen: addr, source: CertSource::Files { cert: cert_file, key: key_file }, client_certs: Default::default() })
            .unwrap();
    assert!(!fixed.issue(BASE).await.unwrap());
    // Unreadable or invalid files stop the listener at start, naming the file.
    let dir = &_guard.dir;
    let write = |name: &str, body: &str| {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        p
    };
    let bad_b64 = write("bad-b64.pem", "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n");
    let bad_der = write("bad-der.pem", "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n");
    let not_key = write("not-key.pem", "not a key");
    let (good_cert, good_key, missing) = (dir.join("fixed.pem"), dir.join("fixed-key.pem"), dir.join("missing.pem"));
    let files = |cert: &std::path::Path, key: &std::path::Path| CertSource::Files { cert: cert.to_owned(), key: key.to_owned() };
    for (source, client_ca, file) in [
        (files(&missing, &good_key), None, "missing.pem"),
        (files(&good_cert, &missing), None, "missing.pem"),
        (files(&good_cert, &not_key), None, "not-key.pem"),
        (files(&good_cert, &good_key), Some(missing.clone()), "missing.pem"),
        (files(&good_cert, &good_key), Some(bad_b64), "bad-b64.pem"),
        (files(&good_cert, &good_key), Some(bad_der), "bad-der.pem"),
    ] {
        let e = Tls::new(
            state.clone(),
            TlsSettings { listen: addr, source, client_certs: client_ca.map_or(Default::default(), oauthz_server::tls::ClientCerts::Required) },
        )
        .map(|_| ())
        .unwrap_err()
        .to_string();
        assert!(e.contains(file), "{file}: {e}");
    }
    assert_eq!(fixed.renew_due().await.unwrap(), (0, 0));
    // The renewal worker runs, then stops with the server; so does the
    // listener.
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let worker = oauthz_server::tls::spawn_renewals(fixed.clone(), stopped.clone(), std::time::Duration::ZERO);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let server = tokio::spawn(fixed.clone().serve(listener, oauthz_server::app(state.clone()), stopped));
    fixed.set_handshake_timeout(std::time::Duration::from_millis(300));
    // A request without a Host header is answered for the name in SNI: by
    // the tenant that name belongs to, not the default one.
    assert_eq!(no_host_status(at, BASE).await, Ok(200));
    let (st, b) =
        call(&app, axum::http::Method::POST, BASE, "/api/v1/system/tenants", Some(&super_token), Some(serde_json::json!({"slug": "sni", "name": "SNI"}))).await;
    assert_eq!(st, axum::http::StatusCode::CREATED, "{b}");
    let issuer = |name: &'static str| async move {
        let (status, body) = no_host_get(at, name, "/.well-known/openid-configuration").await.unwrap();
        assert_eq!(status, 200, "{body}");
        serde_json::from_str::<serde_json::Value>(body.trim()).map(|v| v["issuer"].as_str().unwrap_or_default().to_owned()).unwrap_or(body)
    };
    assert_eq!(issuer("sni.auth.example.com").await, "https://sni.auth.example.com");
    assert_eq!(issuer(BASE).await, format!("https://{BASE}"));
    // A tls-alpn-01 handshake needs SNI to know which challenge to answer.
    assert!(!challenge_has_identifier(at, "127.0.0.1").await);
    // A client that stalls, before or after its ClientHello, is cut off.
    let closed = |stream: tokio::net::TcpStream| async move {
        use tokio::io::AsyncReadExt as _;
        let mut stream = stream;
        let mut buf = vec![0u8; 16 * 1024];
        tokio::time::timeout(std::time::Duration::from_secs(5), async { while stream.read(&mut buf).await.is_ok_and(|n| n > 0) {} }).await.is_ok()
    };
    let silent = tokio::net::TcpStream::connect(at).await.unwrap();
    assert!(closed(silent).await, "a silent client is cut off");
    let mut hello = Vec::new();
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Keep(Mutex::new(None))))
        .with_no_client_auth();
    rustls::ClientConnection::new(Arc::new(cfg), ServerName::try_from(BASE.to_owned()).unwrap()).unwrap().write_tls(&mut hello).unwrap();
    let mut stalled = tokio::net::TcpStream::connect(at).await.unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut stalled, &hello).await.unwrap();
    assert!(closed(stalled).await, "a client that stops after its ClientHello is cut off");
    stop.send(true).unwrap();
    worker.await.unwrap();
    server.await.unwrap();

    // A request still running when serving stops is waited for only up to
    // the drain limit.
    let entered = Arc::new(tokio::sync::Notify::new());
    let slow = {
        let entered = entered.clone();
        axum::Router::new().route(
            "/slow",
            axum::routing::get(move || {
                let entered = entered.clone();
                async move {
                    entered.notify_one();
                    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                    "late"
                }
            }),
        )
    };
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    fixed.set_drain_timeout(std::time::Duration::from_millis(200));
    let server = tokio::spawn(fixed.clone().serve(listener, slow, stopped));
    let client = tokio::spawn(async move { no_host_get(at, BASE, "/slow").await });
    tokio::time::timeout(std::time::Duration::from_secs(10), entered.notified()).await.expect("the slow request started");
    let started = std::time::Instant::now();
    stop.send(true).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), server).await.expect("serving stopped within the drain limit").unwrap();
    assert!(started.elapsed() >= std::time::Duration::from_millis(200), "{:?}", started.elapsed());
    client.abort();
}

/// The plain listener needs a Host to redirect to.
#[tokio::test]
async fn redirect_needs_a_host() {
    let Ctx { state, _guard, .. } = skip_without_db!();
    let plain = oauthz_server::app(state.clone())
        .layer(axum::middleware::from_fn(|req, next| oauthz_server::tls::redirect_to_https(443, Arc::new(oauthz_server::paths::Routes::default()), req, next)));
    let req = axum::http::Request::builder().uri("/login").body(Body::empty()).unwrap();
    let r = tower::ServiceExt::oneshot(plain.clone(), req).await.unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let req = axum::http::Request::builder().uri("/login?a=1").header("host", "auth.example.com:80").body(Body::empty()).unwrap();
    let r = tower::ServiceExt::oneshot(plain, req).await.unwrap();
    assert_eq!(r.headers()["location"], "https://auth.example.com/login?a=1");
}
