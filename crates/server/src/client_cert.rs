//! OAuth clients' TLS certificates (RFC 8705): presented to the built-in
//! HTTPS listener, or forwarded by a TLS-terminating proxy the operator
//! trusts (`OAUTHZ_CLIENT_CERT_HEADER`, `OAUTHZ_CLIENT_CERT_PROXIES`).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::Response;
use base64::Engine;
use oauthz_tls::rustls::pki_types::CertificateDer;

use crate::state::AppState;

/// The certificate chain a client presented, leaf first, with the leaf's
/// `x5t#S256` thumbprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCert {
    chain: Arc<[CertificateDer<'static>]>,
    thumbprint: String,
}

impl ClientCert {
    /// `None` for an empty chain.
    pub fn new(chain: Vec<CertificateDer<'static>>) -> Option<Self> {
        let thumbprint = oauthz_oidc::mtls::thumbprint(chain.first()?);
        Some(Self { chain: chain.into(), thumbprint })
    }

    pub fn leaf(&self) -> &CertificateDer<'static> {
        &self.chain[0]
    }

    pub fn intermediates(&self) -> &[CertificateDer<'static>] {
        &self.chain[1..]
    }

    /// The base64url SHA-256 of the leaf (`cnf.x5t#S256`).
    pub fn thumbprint(&self) -> &str {
        &self.thumbprint
    }
}

/// The client certificate of the request, if any.
#[derive(Debug, Clone)]
pub struct Presented(pub Option<ClientCert>);

impl<S: Send + Sync> FromRequestParts<S> for Presented {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Infallible> {
        Ok(Self(parts.extensions.get::<ClientCert>().cloned()))
    }
}

/// Parses a forwarded certificate: RFC 9440 (`:base64 DER:`), URL-encoded
/// PEM (nginx `$ssl_client_escaped_cert`, AWS ALB), PEM (line breaks may
/// have become spaces) or bare base64 DER. A PEM value may hold the chain.
pub fn parse_header(value: &str) -> Option<Vec<CertificateDer<'static>>> {
    let value = value.trim();
    let b64 = |s: &str| {
        let s: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        base64::engine::general_purpose::STANDARD.decode(s).ok().filter(|d| !d.is_empty()).map(CertificateDer::from)
    };
    if let Some(inner) = value.strip_prefix(':').and_then(|v| v.strip_suffix(':')) {
        return Some(vec![b64(inner)?]);
    }
    let decoded;
    let value = if value.contains('%') {
        decoded = percent_encoding::percent_decode_str(value).decode_utf8().ok()?;
        decoded.as_ref()
    } else {
        value
    };
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    if !value.contains(BEGIN) {
        return Some(vec![b64(value)?]);
    }
    let mut chain = Vec::new();
    let mut rest = value;
    while let Some(start) = rest.find(BEGIN) {
        let body = &rest[start + BEGIN.len()..];
        let end = body.find(END)?;
        chain.push(b64(&body[..end])?);
        rest = &body[end + END.len()..];
    }
    Some(chain)
}

/// Middleware: takes the client certificate from the configured header,
/// but only on a connection from a trusted proxy and only when the
/// connection did not present one itself. The header is always removed,
/// so nothing downstream can mistake an untrusted one for the real thing.
pub async fn from_proxy(State(s): State<AppState>, mut req: Request, next: Next) -> Response {
    let settings = &s.config.client_certs;
    if let Some(name) = &settings.header
        && let Some(value) = req.headers_mut().remove(name)
        && req.extensions().get::<ClientCert>().is_none()
        && let Some(ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<SocketAddr>>()
        && settings.proxies.iter().any(|net| net.contains(&peer.ip().to_canonical()))
    {
        match value.to_str().ok().and_then(parse_header).and_then(ClientCert::new) {
            Some(cert) => {
                req.extensions_mut().insert(cert);
            }
            None => tracing::warn!(header = %name, "a trusted proxy forwarded a client certificate that could not be read"),
        }
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der() -> Vec<u8> {
        rcgen::generate_simple_self_signed(vec!["client.example".into()]).unwrap().cert.der().to_vec()
    }

    #[test]
    fn forwarded_certificates_parse_in_every_format() {
        let der = der();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
        let pem = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", b64);
        let one = Some(vec![CertificateDer::from(der.clone())]);
        assert_eq!(parse_header(&format!(":{b64}:")), one);
        assert_eq!(parse_header(&b64), one);
        assert_eq!(parse_header(&pem), one);
        assert_eq!(parse_header(&pem.replace('\n', " ")), one);
        let escaped: String = percent_encoding::utf8_percent_encode(&pem, percent_encoding::NON_ALPHANUMERIC).to_string();
        assert_eq!(parse_header(&escaped), one);
        assert_eq!(parse_header(&format!("{pem}{pem}")).map(|c| c.len()), Some(2));
        for bad in ["", "::", ":!!:", "!!", "%ff%fe", "-----BEGIN CERTIFICATE-----abc", "-----BEGIN CERTIFICATE-----!!-----END CERTIFICATE-----"] {
            assert_eq!(parse_header(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_chain_has_a_leaf_and_a_thumbprint() {
        assert!(ClientCert::new(Vec::new()).is_none());
        let der = der();
        let cert = ClientCert::new(vec![CertificateDer::from(der.clone()), CertificateDer::from(vec![1u8])]).unwrap();
        assert_eq!(cert.leaf().as_ref(), der.as_slice());
        assert_eq!(cert.intermediates().len(), 1);
        assert_eq!(cert.thumbprint(), oauthz_oidc::mtls::thumbprint(&der));
    }
}
