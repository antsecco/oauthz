//! The TLS policy, in one place. Every TLS connection oauthz makes or
//! accepts (HTTPS, mutual TLS, outbound HTTP, SMTP, LDAP, ACME, OTLP, audit
//! sinks and Postgres) takes its protocol versions, key exchange groups and
//! cipher suites from a [`Policy`]:
//!
//! * TLS 1.3 only, always: no TLS 1.2 cipher suite is in the provider, so no
//!   configuration built from it, ours or a library's, can negotiate 1.2.
//! * `OAUTHZ_PQC_ENABLED` (default true) with `OAUTHZ_PQC_MODE=strict`
//!   (default): key exchange only through ML-KEM (FIPS 203), hybrid or pure,
//!   and only ciphers with 256-bit keys. `loose`: ML-KEM preferred,
//!   classical groups and AES-128 accepted from peers that lack it.
//! * PQC disabled: rustls's defaults (which still offer X25519MLKEM768
//!   first), TLS 1.3 only.
//!
//! [`Policy::install`] makes the policy's provider the process default, for
//! the libraries that build their own configurations from it (lettre,
//! ldap3, instant-acme, the OTLP exporter). Postgres goes through
//! [`postgres`], since sqlx cannot take a TLS configuration.
//!
//! Certificates stay classical (RSA, ECDSA, Ed25519): public CAs, browsers
//! and webpki do not issue or verify ML-DSA certificates yet. Signatures
//! only need to resist forgery during the handshake, unlike key exchange,
//! which protects recorded traffic for as long as it is stored.

use std::sync::Arc;

pub use rustls;
use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{ClientConfig, ConfigBuilder, RootCertStore, ServerConfig, SupportedCipherSuite, WantsVerifier};
pub use tokio_rustls;

pub mod postgres;

/// The only protocol version, for builders and libraries that ask.
pub static VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// Key exchange through ML-KEM: hybrids with a classical group first, as
/// browsers offer them, then pure ML-KEM (1024 for CNSA 2.0 peers).
static PQ_GROUPS: [&dyn SupportedKxGroup; 4] = [kx_group::X25519MLKEM768, kx_group::SECP256R1MLKEM768, kx_group::MLKEM1024, kx_group::MLKEM768];
static CLASSICAL_GROUPS: [&dyn SupportedKxGroup; 3] = [kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
/// 256-bit keys keep a 128-bit margin against Grover's algorithm.
static SUITES_256: [SupportedCipherSuite; 2] = [cipher_suite::TLS13_AES_256_GCM_SHA384, cipher_suite::TLS13_CHACHA20_POLY1305_SHA256];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// Only post-quantum key exchange and 256-bit ciphers; refuse the rest.
    #[default]
    Strict,
    /// Post-quantum preferred, classical accepted.
    Loose,
}

/// What every TLS connection must use. `Default` is the production default:
/// post-quantum, strict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub pqc: bool,
    pub mode: Mode,
}

impl Default for Policy {
    fn default() -> Self {
        Self { pqc: true, mode: Mode::Strict }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("{0}")]
    Config(String),
    #[error("this process already uses a different TLS crypto provider than the {0} policy")]
    Installed(Policy),
}

impl std::fmt::Display for Policy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.pqc, self.mode) {
            (false, _) => f.write_str("classical"),
            (true, Mode::Strict) => f.write_str("post-quantum strict"),
            (true, Mode::Loose) => f.write_str("post-quantum loose"),
        }
    }
}

impl Policy {
    /// `OAUTHZ_PQC_ENABLED` (`true`/`false`, default true) and
    /// `OAUTHZ_PQC_MODE` (`strict`/`loose`, default strict); unset or empty
    /// values take the default.
    pub fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<Self, PolicyError> {
        let get = |k: &str| var(k).filter(|v| !v.is_empty());
        let pqc = match get("OAUTHZ_PQC_ENABLED").as_deref() {
            None | Some("true" | "1") => true,
            Some("false" | "0") => false,
            Some(v) => return Err(PolicyError::Config(format!("OAUTHZ_PQC_ENABLED must be true or false, not {v:?}"))),
        };
        let mode = match get("OAUTHZ_PQC_MODE").as_deref() {
            None | Some("strict") => Mode::Strict,
            Some("loose") => Mode::Loose,
            Some(v) => return Err(PolicyError::Config(format!("OAUTHZ_PQC_MODE must be strict or loose, not {v:?}"))),
        };
        Ok(Self { pqc, mode })
    }

    /// Post-quantum and strict: classical-only peers are refused.
    pub fn strict(&self) -> bool {
        self.pqc && self.mode == Mode::Strict
    }

    /// The key exchange groups, in order of preference.
    pub fn kx_groups(&self) -> Vec<&'static dyn SupportedKxGroup> {
        match (self.pqc, self.mode) {
            (true, Mode::Strict) => PQ_GROUPS.to_vec(),
            (true, Mode::Loose) => PQ_GROUPS.iter().chain(&CLASSICAL_GROUPS).copied().collect(),
            (false, _) => rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS.to_vec(),
        }
    }

    /// The cipher suites, in order of preference: TLS 1.3 only.
    pub fn cipher_suites(&self) -> Vec<SupportedCipherSuite> {
        let mut suites = SUITES_256.to_vec();
        if !self.strict() {
            suites.push(cipher_suite::TLS13_AES_128_GCM_SHA256);
        }
        suites
    }

    /// aws-lc-rs restricted to this policy's groups and suites.
    pub fn provider(&self) -> CryptoProvider {
        CryptoProvider { cipher_suites: self.cipher_suites(), kx_groups: self.kx_groups(), ..rustls::crypto::aws_lc_rs::default_provider() }
    }

    /// Whether `p` negotiates exactly what this policy allows.
    fn is(&self, p: &CryptoProvider) -> bool {
        let names = |g: &[&dyn SupportedKxGroup]| g.iter().map(|g| g.name()).collect::<Vec<_>>();
        let suites = |s: &[SupportedCipherSuite]| s.iter().map(|s| s.suite()).collect::<Vec<_>>();
        names(&p.kx_groups) == names(&self.kx_groups()) && suites(&p.cipher_suites) == suites(&self.cipher_suites())
    }

    /// Makes this policy's provider the process default, for libraries that
    /// build TLS configurations on their own. Call it before any TLS is set
    /// up; it fails if the process already uses another provider (another
    /// policy, or a library's default installed first).
    pub fn install(&self) -> Result<(), PolicyError> {
        // A no-op when a provider is already installed; checked below.
        let _ = self.provider().install_default();
        if CryptoProvider::get_default().is_some_and(|p| self.is(p)) { Ok(()) } else { Err(PolicyError::Installed(*self)) }
    }

    /// A server configuration builder: this policy's provider, TLS 1.3.
    pub fn server_config(&self) -> ConfigBuilder<ServerConfig, WantsVerifier> {
        ServerConfig::builder_with_provider(Arc::new(self.provider())).with_protocol_versions(VERSIONS).expect("the provider has TLS 1.3 suites")
    }

    /// A client configuration builder: this policy's provider, TLS 1.3.
    pub fn client_config(&self) -> ConfigBuilder<ClientConfig, WantsVerifier> {
        ClientConfig::builder_with_provider(Arc::new(self.provider())).with_protocol_versions(VERSIONS).expect("the provider has TLS 1.3 suites")
    }

    /// A verifier requiring client certificates that chain to `roots`.
    pub fn client_verifier(&self, roots: RootCertStore) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>, rustls::server::VerifierBuilderError> {
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::new(self.provider())).build()
    }

    /// A verifier that asks for a client certificate without requiring one,
    /// and accepts any certificate whose holder proves possession of its key
    /// in the handshake: whom it identifies is for the application to decide
    /// (RFC 8705 client authentication checks it against the client's
    /// registration, or a CA, per request).
    pub fn optional_client_verifier(&self) -> Arc<dyn rustls::server::danger::ClientCertVerifier> {
        Arc::new(AnyClientCert { algorithms: self.provider().signature_verification_algorithms })
    }

    /// A verifier of server certificates chaining to `roots`.
    pub fn server_verifier(&self, roots: RootCertStore) -> Result<Arc<rustls::client::WebPkiServerVerifier>, rustls::server::VerifierBuilderError> {
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(self.provider())).build()
    }

    /// One line for the start-up log.
    pub fn describe(&self) -> String {
        let groups: Vec<String> = self.kx_groups().iter().map(|g| format!("{:?}", g.name())).collect();
        let suites: Vec<String> = self.cipher_suites().iter().map(|s| format!("{:?}", s.suite())).collect();
        format!("{self}: TLS 1.3; key exchange {}; ciphers {}", groups.join(", "), suites.join(", "))
    }
}

/// See [`Policy::optional_client_verifier`].
#[derive(Debug)]
struct AnyClientCert {
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::server::danger::ClientCertVerifier for AnyClientCert {
    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// The signing key of a certificate (RSA, ECDSA or Ed25519, PKCS#8, SEC1 or PKCS#1).
pub fn signing_key(key: &rustls::pki_types::PrivateKeyDer<'_>) -> Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
    rustls::crypto::aws_lc_rs::sign::any_supported_type(key)
}

/// The public (webpki) roots.
pub fn public_roots() -> RootCertStore {
    RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }
}
