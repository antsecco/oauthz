//! Outbound TLS (`OAUTHZ_CLIENT_TLS_*`): extra CAs trusted next to the
//! public roots, and the client certificate presented to servers that ask
//! for one. Used by the shared HTTP client (identity providers, webhooks,
//! CAPTCHA, SMS and email APIs), SMTP, LDAP and the audit sinks.

use std::path::Path;
use std::sync::Arc;

use anyhow::Context;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::config::ClientTlsFiles;

/// Loaded outbound TLS material.
#[derive(Debug, Default)]
pub struct ClientTls {
    extra_roots: Vec<CertificateDer<'static>>,
    identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    /// The same material for lettre's SMTP transport.
    pub smtp: oauthz_authn::sender::SmtpTls,
}

fn certs(path: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let pem = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let certs: Vec<_> = CertificateDer::pem_slice_iter(&pem).collect::<Result<_, _>>().with_context(|| format!("{}", path.display()))?;
    anyhow::ensure!(!certs.is_empty(), "{}: no certificate", path.display());
    Ok(certs)
}

impl ClientTls {
    pub fn load(files: &ClientTlsFiles) -> anyhow::Result<Self> {
        let mut out = Self::default();
        if let Some(ca) = &files.ca_file {
            out.extra_roots = certs(ca).context("OAUTHZ_CLIENT_TLS_CA_FILE")?;
            out.smtp.roots_pem = Some(std::fs::read(ca)?);
        }
        if let (Some(cert), Some(key)) = (&files.cert_file, &files.key_file) {
            let chain = certs(cert).context("OAUTHZ_CLIENT_TLS_CERT_FILE")?;
            let key_pem = std::fs::read(key).with_context(|| format!("OAUTHZ_CLIENT_TLS_KEY_FILE: cannot read {}", key.display()))?;
            let pk = PrivateKeyDer::from_pem_slice(&key_pem).with_context(|| format!("OAUTHZ_CLIENT_TLS_KEY_FILE: {}", key.display()))?;
            out.smtp.identity = Some((std::fs::read(cert)?, key_pem));
            out.identity = Some((chain, pk));
        }
        // Fail at start-up, not on the first request, if the pair is unusable.
        out.config(None)?;
        Ok(out)
    }

    /// Whether anything beyond the defaults is configured.
    pub fn is_configured(&self) -> bool {
        !self.extra_roots.is_empty() || self.identity.is_some()
    }

    /// A rustls client configuration: the public (webpki) roots, the
    /// configured CAs and `extra_ca` (a PEM file), with the client
    /// certificate if one is configured.
    pub fn config(&self, extra_ca: Option<&Path>) -> anyhow::Result<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for c in &self.extra_roots {
            roots.add(c.clone())?;
        }
        if let Some(path) = extra_ca {
            for c in certs(path).with_context(|| format!("ca_file {}", path.display()))? {
                roots.add(c)?;
            }
        }
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots);
        Ok(match &self.identity {
            Some((chain, key)) => builder.with_client_auth_cert(chain.clone(), key.clone_key()).context("client certificate and key do not match")?,
            None => builder.with_no_client_auth(),
        })
    }
}
