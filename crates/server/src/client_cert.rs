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

/// Standard base64 with or without padding: RFC 8941 §4.2.7 has recipients
/// of byte sequences synthesize missing padding.
fn b64(s: &str) -> Option<CertificateDer<'static>> {
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
    const LENIENT: GeneralPurpose =
        GeneralPurpose::new(&base64::alphabet::STANDARD, GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent));
    let s: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    LENIENT.decode(s).ok().filter(|d| !d.is_empty()).map(CertificateDer::from)
}

/// Parses an RFC 9440 `Client-Cert-Chain`: a list of byte sequences.
pub fn parse_chain_header(value: &str) -> Option<Vec<CertificateDer<'static>>> {
    value.split(',').map(str::trim).filter(|v| !v.is_empty()).map(|v| v.strip_prefix(':').and_then(|v| v.strip_suffix(':')).and_then(b64)).collect()
}

/// The RFC 9440 chain header that goes with the configured one
/// (`Client-Cert` → `Client-Cert-Chain`).
fn chain_header(name: &axum::http::HeaderName) -> Option<axum::http::HeaderName> {
    axum::http::HeaderName::try_from(format!("{name}-chain")).ok()
}

/// Middleware: takes the client certificate from the configured header,
/// but only on a connection from a trusted proxy and only when the
/// connection did not present one itself. The headers are always removed,
/// so nothing downstream can mistake an untrusted one for the real thing.
/// Intermediates come with a PEM chain in the header or, per RFC 9440, in
/// `<header>-Chain`.
pub async fn from_proxy(State(s): State<AppState>, mut req: Request, next: Next) -> Response {
    let settings = &s.config.client_certs;
    let chain = settings.header.as_ref().and_then(chain_header).and_then(|n| req.headers_mut().remove(n));
    if let Some(name) = &settings.header
        && let Some(value) = req.headers_mut().remove(name)
        && req.extensions().get::<ClientCert>().is_none()
        && let Some(ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<SocketAddr>>()
        // An IPv4-mapped peer matches a proxy listed either way.
        && settings.proxies.iter().any(|net| net.contains(&peer.ip()) || net.contains(&peer.ip().to_canonical()))
    {
        let certs = value.to_str().ok().and_then(parse_header).and_then(|mut certs| {
            if let Some(chain) = &chain {
                certs.extend(chain.to_str().ok().and_then(parse_chain_header)?);
            }
            Some(certs)
        });
        match certs.and_then(ClientCert::new) {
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
        // RFC 8941 recipients synthesize missing padding.
        assert_eq!(parse_header(&format!(":{}:", b64.trim_end_matches('='))), one);
        assert_eq!(parse_header(":AQIDBA:"), Some(vec![CertificateDer::from(vec![1u8, 2, 3, 4])]), "AQIDBA== without its padding");
        for bad in ["", "::", ":!!:", "!!", "%ff%fe", "-----BEGIN CERTIFICATE-----abc", "-----BEGIN CERTIFICATE-----!!-----END CERTIFICATE-----"] {
            assert_eq!(parse_header(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn rfc_9440_chains_are_lists_of_byte_sequences() {
        let (a, b) = (der(), der());
        let enc = |d: &[u8]| base64::engine::general_purpose::STANDARD.encode(d);
        let both = Some(vec![CertificateDer::from(a.clone()), CertificateDer::from(b.clone())]);
        assert_eq!(parse_chain_header(&format!(":{}:, :{}:", enc(&a), enc(&b))), both);
        assert_eq!(parse_chain_header(&format!(":{}:,:{}:,", enc(&a), enc(&b))), both);
        assert_eq!(parse_chain_header(""), Some(Vec::new()));
        for bad in [":!!:", "abc", ":abc", ":YQ==:, junk"] {
            assert_eq!(parse_chain_header(bad), None, "{bad:?}");
        }
        assert_eq!(chain_header(&axum::http::HeaderName::from_static("client-cert")).unwrap(), "client-cert-chain");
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
