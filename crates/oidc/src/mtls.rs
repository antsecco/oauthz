//! Mutual-TLS client authentication and certificate-bound tokens (RFC 8705),
//! without the transport: what a client registers, and whether the
//! certificate it presented matches it.
//!
//! * `tls_client_auth` (PKI): the certificate chains to a trusted CA (checked
//!   by the server) and its subject matches the one registered: a subject DN
//!   (RFC 4514) or one subject alternative name (DNS, URI, IP or email).
//! * `self_signed_tls_client_auth`: the certificate is one of those in the
//!   client's `jwks`, as the first entry of a key's `x5c`.
//!
//! Bound tokens carry `cnf.x5t#S256`: the base64url SHA-256 of the
//! certificate (DER).

use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::Value;
use sha2::{Digest, Sha256};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

/// The registered subject of a `tls_client_auth` client: which kind of
/// name, and what it must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectKind {
    SubjectDn,
    SanDns,
    SanUri,
    SanIp,
    SanEmail,
}

impl SubjectKind {
    pub const ALL: [SubjectKind; 5] = [Self::SubjectDn, Self::SanDns, Self::SanUri, Self::SanIp, Self::SanEmail];

    /// The client metadata name (RFC 8705 §2.1.2).
    pub fn field(self) -> &'static str {
        match self {
            Self::SubjectDn => "tls_client_auth_subject_dn",
            Self::SanDns => "tls_client_auth_san_dns",
            Self::SanUri => "tls_client_auth_san_uri",
            Self::SanIp => "tls_client_auth_san_ip",
            Self::SanEmail => "tls_client_auth_san_email",
        }
    }

    /// The stored name: the metadata name without its prefix.
    pub fn as_str(self) -> &'static str {
        &self.field()["tls_client_auth_".len()..]
    }

    pub fn parse(stored: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == stored)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MtlsError {
    #[error("{0}: {1}")]
    Subject(&'static str, String),
    #[error("x5c: {0}")]
    Certificate(String),
}

/// Checks a registered subject: a DN that parses (RFC 4514), a DNS name, an
/// absolute URI, an IP address or an email address.
pub fn check_subject(kind: SubjectKind, value: &str) -> Result<(), MtlsError> {
    let bad = |why: &str| Err(MtlsError::Subject(kind.field(), why.to_owned()));
    if value.is_empty() || value.len() > 1024 {
        return bad("must be 1 to 1024 characters");
    }
    match kind {
        SubjectKind::SubjectDn => parse_dn(value).map(|_| ()).map_err(|e| MtlsError::Subject(kind.field(), e)),
        SubjectKind::SanDns if value.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '*')) => Ok(()),
        SubjectKind::SanDns => bad("must be a DNS name"),
        SubjectKind::SanUri if url::Url::parse(value).is_ok() => Ok(()),
        SubjectKind::SanUri => bad("must be an absolute URI"),
        SubjectKind::SanIp if value.parse::<IpAddr>().is_ok() => Ok(()),
        SubjectKind::SanIp => bad("must be an IP address"),
        SubjectKind::SanEmail if value.split_once('@').is_some_and(|(l, d)| !l.is_empty() && !d.is_empty()) => Ok(()),
        SubjectKind::SanEmail => bad("must be an email address"),
    }
}

/// The `cnf.x5t#S256` of a certificate (DER).
pub fn thumbprint(der: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(der))
}

/// Does the certificate's subject match the registered one? DNs compare
/// attribute by attribute (types by OID, values exactly, multi-valued RDNs
/// in any order); DNS names and email domains ignore case; IP addresses
/// compare as addresses; URIs exactly. A certificate that does not parse
/// matches nothing.
pub fn subject_matches(der: &[u8], kind: SubjectKind, value: &str) -> bool {
    let Ok((_, cert)) = X509Certificate::from_der(der) else { return false };
    if kind == SubjectKind::SubjectDn {
        return match (parse_dn(value), cert_dn(&cert)) {
            (Ok(want), Some(got)) => want == got,
            _ => false,
        };
    }
    let Ok(Some(san)) = cert.subject_alternative_name() else { return false };
    san.value.general_names.iter().any(|n| match (kind, n) {
        (SubjectKind::SanDns, GeneralName::DNSName(d)) => d.eq_ignore_ascii_case(value),
        (SubjectKind::SanUri, GeneralName::URI(u)) => *u == value,
        (SubjectKind::SanIp, GeneralName::IPAddress(b)) => ip_from_bytes(b).is_some_and(|ip| value.parse::<IpAddr>().is_ok_and(|v| v == ip)),
        (SubjectKind::SanEmail, GeneralName::RFC822Name(e)) => email_eq(e, value),
        _ => false,
    })
}

fn ip_from_bytes(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(b).ok()?)),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(b).ok()?)),
        _ => None,
    }
}

/// The local part compares exactly, the domain without case.
fn email_eq(a: &str, b: &str) -> bool {
    match (a.rsplit_once('@'), b.rsplit_once('@')) {
        (Some((la, da)), Some((lb, db))) => la == lb && da.eq_ignore_ascii_case(db),
        _ => false,
    }
}

/// A DN as RDNs (in RFC 4514 order: the last RDN of the certificate's
/// sequence first), each a sorted list of (type OID, value).
type Dn = Vec<Vec<(String, String)>>;

/// Short attribute names RFC 4514 defines, and common ones for email and
/// serial number, as OIDs.
const NAMES: [(&str, &str); 11] = [
    ("CN", "2.5.4.3"),
    ("L", "2.5.4.7"),
    ("ST", "2.5.4.8"),
    ("O", "2.5.4.10"),
    ("OU", "2.5.4.11"),
    ("C", "2.5.4.6"),
    ("STREET", "2.5.4.9"),
    ("DC", "0.9.2342.19200300.100.1.25"),
    ("UID", "0.9.2342.19200300.100.1.1"),
    ("SERIALNUMBER", "2.5.4.5"),
    ("EMAILADDRESS", "1.2.840.113549.1.9.1"),
];

fn type_oid(t: &str) -> Option<String> {
    let t = t.strip_prefix("OID.").or_else(|| t.strip_prefix("oid.")).unwrap_or(t);
    if !t.is_empty() && t.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) && t.contains('.') {
        return Some(t.to_owned());
    }
    let t = if t.eq_ignore_ascii_case("E") { "EMAILADDRESS" } else { t };
    NAMES.iter().find(|(n, _)| n.eq_ignore_ascii_case(t)).map(|(_, o)| (*o).to_owned())
}

/// The certificate's subject as a [`Dn`]; `None` if a value is not text.
fn cert_dn(cert: &X509Certificate<'_>) -> Option<Dn> {
    let mut dn = Vec::new();
    for rdn in cert.subject().iter() {
        let mut attrs = Vec::new();
        for a in rdn.iter() {
            attrs.push((a.attr_type().to_id_string(), a.as_str().ok()?.to_owned()));
        }
        attrs.sort();
        dn.push(attrs);
    }
    dn.reverse();
    Some(dn)
}

/// Parses an RFC 4514 DN: `type=value` pairs separated by `,` (RDNs) or `+`
/// (attributes of one RDN), with `\` escaping a special character or two
/// hex digits. Spaces around types and values are ignored unless escaped.
/// Hex-encoded (`#…`) values are refused.
fn parse_dn(s: &str) -> Result<Dn, String> {
    let mut dn: Dn = Vec::new();
    let mut rdn: Vec<(String, String)> = Vec::new();
    let mut chars = s.chars().peekable();
    loop {
        // The attribute type, up to `=`.
        let mut ty = String::new();
        loop {
            match chars.next() {
                Some('=') => break,
                Some(c @ (',' | '+' | '\\')) => return Err(format!("unexpected {c:?} in an attribute type")),
                Some(c) => ty.push(c),
                None => return Err("an attribute has no value (=)".into()),
            }
        }
        let oid = type_oid(ty.trim()).ok_or_else(|| format!("unknown attribute type {:?}", ty.trim()))?;
        // The value, up to an unescaped `,` or `+`.
        let mut value: Vec<u8> = Vec::new();
        // Bytes up to here are kept even if they are spaces (escaped ones).
        let mut keep = 0;
        let mut started = false;
        let end = loop {
            match chars.next() {
                None => break None,
                Some(c @ (',' | '+')) => break Some(c),
                Some('\\') => {
                    let a = chars.next().ok_or("a value ends with \\")?;
                    if let Some(hi) = a.to_digit(16) {
                        let lo = chars.next().and_then(|b| b.to_digit(16)).ok_or("\\ must be followed by a special character or two hex digits")?;
                        value.push((hi * 16 + lo) as u8);
                    } else if matches!(a, ',' | '=' | '+' | '<' | '>' | '#' | ';' | '\\' | '"' | ' ') {
                        let mut buf = [0; 4];
                        value.extend_from_slice(a.encode_utf8(&mut buf).as_bytes());
                    } else {
                        return Err(format!("\\{a} is not a valid escape"));
                    }
                    started = true;
                    keep = value.len();
                }
                Some(' ') if !started => {}
                Some('#') if !started => return Err("hex-encoded values (#…) are not supported".into()),
                Some(c) => {
                    let mut buf = [0; 4];
                    value.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                    started = true;
                    if c != ' ' {
                        keep = value.len();
                    }
                }
            }
        };
        value.truncate(keep);
        let value = String::from_utf8(value).map_err(|_| "a value is not UTF-8".to_owned())?;
        if value.is_empty() {
            return Err(format!("{} has an empty value", ty.trim()));
        }
        rdn.push((oid, value));
        if end != Some('+') {
            rdn.sort();
            dn.push(std::mem::take(&mut rdn));
        }
        if end.is_none() {
            return Ok(dn);
        }
    }
}

/// Checks a JWK carrying a certificate for `self_signed_tls_client_auth`:
/// public (no private members), with an `x5c` whose first entry is a
/// certificate (base64 DER).
pub fn check_certificate_jwk(jwk: &Value) -> Result<(), MtlsError> {
    if crate::pq::PRIVATE_MEMBERS.iter().any(|m| jwk.get(m).is_some()) {
        return Err(MtlsError::Certificate("the key holds private parameters".into()));
    }
    let der = jwk_certificate(jwk).ok_or_else(|| MtlsError::Certificate("must be an array of base64 certificates".into()))?;
    X509Certificate::from_der(&der).map(|_| ()).map_err(|_| MtlsError::Certificate("the first entry is not an X.509 certificate".into()))
}

/// The first certificate of a JWK's `x5c` (DER), if it has one.
fn jwk_certificate(jwk: &Value) -> Option<Vec<u8>> {
    let x5c = jwk.get("x5c")?.as_array()?;
    if x5c.is_empty() || !x5c.iter().all(Value::is_string) {
        return None;
    }
    STANDARD.decode(x5c[0].as_str()?).ok()
}

/// Does a JWK set hold a key carrying a certificate (`x5c`)?
pub fn has_certificate(jwks: &Value) -> bool {
    jwks.get("keys").and_then(Value::as_array).is_some_and(|keys| keys.iter().any(|k| k.get("x5c").is_some()))
}

/// Is the certificate (DER) the first `x5c` entry of a key in the set?
pub fn self_signed_matches(der: &[u8], jwks: &Value) -> bool {
    jwks.get("keys").and_then(Value::as_array).is_some_and(|keys| keys.iter().filter_map(jwk_certificate).any(|c| c == der))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cert(dn: &[(rcgen::DnType, &str)], sans: Vec<rcgen::SanType>) -> Vec<u8> {
        let mut p = rcgen::CertificateParams::default();
        let mut name = rcgen::DistinguishedName::new();
        for (t, v) in dn {
            name.push(t.clone(), *v);
        }
        p.distinguished_name = name;
        p.subject_alt_names = sans;
        let key = rcgen::KeyPair::generate().unwrap();
        p.self_signed(&key).unwrap().der().to_vec()
    }

    #[test]
    fn kinds_round_trip() {
        for k in SubjectKind::ALL {
            assert_eq!(SubjectKind::parse(k.as_str()), Some(k));
            assert!(k.field().ends_with(k.as_str()));
        }
        assert_eq!(SubjectKind::parse("subject"), None);
    }

    #[test]
    fn subjects_are_checked() {
        use SubjectKind::*;
        for (k, v) in [
            (SubjectDn, "CN=client,O=Example"),
            (SanDns, "client.example.com"),
            (SanDns, "*.example.com"),
            (SanUri, "spiffe://example.com/client"),
            (SanIp, "192.0.2.1"),
            (SanIp, "2001:db8::1"),
            (SanEmail, "ops@example.com"),
        ] {
            assert_eq!(check_subject(k, v), Ok(()), "{v}");
        }
        for (k, v) in [
            (SubjectDn, ""),
            (SubjectDn, "client"),
            (SubjectDn, "XX=client"),
            (SanDns, "a b"),
            (SanUri, "/relative"),
            (SanIp, "192.0.2.300"),
            (SanEmail, "nobody"),
            (SanEmail, "@example.com"),
        ] {
            let e = check_subject(k, v).unwrap_err().to_string();
            assert!(e.starts_with(k.field()), "{e}");
        }
        assert!(check_subject(SanDns, &"a".repeat(1025)).is_err());
    }

    #[test]
    fn distinguished_names_parse() {
        let dn = |s| parse_dn(s);
        let cn = "2.5.4.3".to_owned();
        let o = "2.5.4.10".to_owned();
        assert_eq!(dn("CN=client,O=Example").unwrap(), vec![vec![(cn.clone(), "client".into())], vec![(o.clone(), "Example".into())]]);
        // Spaces around types and values, case of type names, OIDs.
        assert_eq!(dn(" cn = client , OID.2.5.4.10= Example ").unwrap(), dn("CN=client,O=Example").unwrap());
        assert_eq!(dn("2.5.4.3=client").unwrap(), dn("CN=client").unwrap());
        assert_eq!(dn("E=a@example.com").unwrap(), dn("emailAddress=a@example.com").unwrap());
        // Multi-valued RDNs in any order.
        assert_eq!(dn("CN=a+O=b").unwrap(), dn("O=b+CN=a").unwrap());
        assert_eq!(dn("CN=a+O=b").unwrap().len(), 1);
        // Escapes: special characters, hex bytes (UTF-8), escaped spaces kept.
        assert_eq!(dn(r"CN=Doe\, John").unwrap()[0][0].1, "Doe, John");
        assert_eq!(dn(r"CN=caf\C3\A9").unwrap()[0][0].1, "café");
        assert_eq!(dn(r"CN=\ padded\ ").unwrap()[0][0].1, " padded ");
        assert_eq!(dn(r"CN=a \= b").unwrap()[0][0].1, "a = b");
        assert_eq!(dn("CN=a  b ").unwrap()[0][0].1, "a  b");
        for bad in ["", "CN", "CN=", "CN= ", "CN=a,", "C,N=a", "XX=a", "CN=#04026869", r"CN=a\", r"CN=a\q", r"CN=a\4", r"CN=\FF", "CN=a\\", "1=a", "2.5..4=a"] {
            assert!(dn(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn certificates_match_their_subject() {
        use rcgen::{DnType, SanType};
        let c = cert(
            &[(DnType::CountryName, "US"), (DnType::OrganizationName, "Example"), (DnType::CommonName, "client")],
            vec![
                SanType::DnsName("Client.Example.com".try_into().unwrap()),
                SanType::URI("spiffe://example.com/client".try_into().unwrap()),
                SanType::IpAddress("192.0.2.1".parse().unwrap()),
                SanType::IpAddress("2001:db8::1".parse().unwrap()),
                SanType::Rfc822Name("ops@Example.com".try_into().unwrap()),
            ],
        );
        use SubjectKind::*;
        for (k, v) in [
            (SubjectDn, "CN=client,O=Example,C=US"),
            (SubjectDn, "cn=client, o=Example, c=US"),
            (SanDns, "client.example.com"),
            (SanUri, "spiffe://example.com/client"),
            (SanIp, "192.0.2.1"),
            (SanIp, "2001:0db8::0001"),
            (SanEmail, "ops@example.COM"),
        ] {
            assert!(subject_matches(&c, k, v), "{v}");
        }
        for (k, v) in [
            (SubjectDn, "CN=client,O=Example"),
            (SubjectDn, "C=US,O=Example,CN=client"),
            (SubjectDn, "CN=Client,O=Example,C=US"),
            (SubjectDn, "not a dn"),
            (SanDns, "other.example.com"),
            (SanUri, "spiffe://example.com/Client"),
            (SanIp, "192.0.2.2"),
            (SanIp, "nonsense"),
            (SanEmail, "OPS@example.com"),
            (SanEmail, "ops"),
        ] {
            assert!(!subject_matches(&c, k, v), "{v}");
        }
        // No SAN extension; not a certificate.
        let plain = cert(&[(DnType::CommonName, "client")], vec![]);
        assert!(subject_matches(&plain, SubjectDn, "CN=client"));
        assert!(!subject_matches(&plain, SanDns, "client"));
        assert!(!subject_matches(b"junk", SubjectDn, "CN=client"));
        assert!(!email_eq("a", "a@b"));
        assert_eq!(ip_from_bytes(&[1, 2, 3]), None);
    }

    #[test]
    fn thumbprints_and_self_signed_certificates() {
        let c = cert(&[(rcgen::DnType::CommonName, "client")], vec![]);
        let other = cert(&[(rcgen::DnType::CommonName, "other")], vec![]);
        let t = thumbprint(&c);
        assert_eq!(t.len(), 43);
        assert_eq!(URL_SAFE_NO_PAD.decode(&t).unwrap(), Sha256::digest(&c).to_vec());
        let jwk = json!({"kty": "EC", "kid": "tls", "x5c": [STANDARD.encode(&c)]});
        let set = json!({"keys": [{"kty": "AKP", "kid": "k"}, jwk]});
        assert!(has_certificate(&set));
        assert!(!has_certificate(&json!({"keys": [{"kid": "k"}]})));
        assert!(self_signed_matches(&c, &set));
        assert!(!self_signed_matches(&other, &set));
        assert!(!self_signed_matches(&c, &json!({})));
        assert_eq!(check_certificate_jwk(&jwk), Ok(()));
        for (bad, why) in [
            (json!({"kid": "tls", "x5c": [STANDARD.encode(&c)], "d": "x"}), "private"),
            (json!({"kid": "tls", "x5c": []}), "array"),
            (json!({"kid": "tls", "x5c": [1]}), "array"),
            (json!({"kid": "tls", "x5c": "abc"}), "array"),
            (json!({"kid": "tls", "x5c": ["***"]}), "array"),
            (json!({"kid": "tls", "x5c": [STANDARD.encode(b"junk")]}), "X.509"),
        ] {
            let e = check_certificate_jwk(&bad).unwrap_err().to_string();
            assert!(e.contains(why), "{e}");
        }
    }
}
