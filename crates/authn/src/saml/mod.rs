//! SAML 2.0 service provider: AuthnRequests (HTTP-Redirect binding), SP
//! metadata and validation of `samlp:Response` messages (HTTP-POST
//! binding).
//!
//! Defences, in the order they are applied:
//! - the message is parsed without DTDs (no entity expansion, no XXE) and
//!   with a size limit;
//! - the root is a `samlp:Response` holding exactly one `saml:Assertion`
//!   as a direct child; `EncryptedAssertion` is refused, and no two
//!   elements may share an ID;
//! - every signature on the Response or the Assertion must verify with a
//!   configured certificate, and at least one must exist (see `dsig`);
//!   values are only ever read from the element that was verified;
//! - Status is Success; Destination, Issuer, Audience, Recipient and
//!   InResponseTo match what this SP expects; validity windows hold
//!   (with a small clock skew).

pub mod c14n;
pub mod dsig;

use std::io::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use roxmltree::{Document, Node, ParsingOptions};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

pub use dsig::{Key, key_from_certificate};

pub const PROTOCOL_NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
pub const ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
pub const HTTP_POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
pub const HTTP_REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
pub const NAMEID_EMAIL: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";

/// Largest accepted decoded `SAMLResponse`.
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;
/// Allowed clock difference with the IdP.
pub const CLOCK_SKEW_SECS: i64 = 60;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SamlError {
    #[error("invalid SAML configuration: {0}")]
    Config(String),
    #[error("malformed SAML response: {0}")]
    Malformed(String),
    #[error("SAML signature rejected: {0}")]
    Signature(String),
    #[error("SAML assertion rejected: {0}")]
    Invalid(String),
}

impl SamlError {
    pub(crate) fn config(m: impl Into<String>) -> Self {
        Self::Config(m.into())
    }
    pub(crate) fn malformed(m: impl Into<String>) -> Self {
        Self::Malformed(m.into())
    }
    pub(crate) fn signature(m: impl Into<String>) -> Self {
        Self::Signature(m.into())
    }
    pub(crate) fn invalid(m: impl Into<String>) -> Self {
        Self::Invalid(m.into())
    }
}

/// What the SP expects of a response.
#[derive(Debug, Clone)]
pub struct Expect<'a> {
    /// The IdP's entityID (`Issuer`).
    pub idp_entity_id: &'a str,
    /// This SP's entityID (`Audience`).
    pub sp_entity_id: &'a str,
    /// The Assertion Consumer Service URL (`Destination`, `Recipient`).
    pub acs_url: &'a str,
    /// The ID of the AuthnRequest this answers (`InResponseTo`).
    pub request_id: &'a str,
    pub keys: &'a [Key],
    pub now: OffsetDateTime,
}

/// A validated assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    /// Assertion ID: record it to refuse replays until `expires_at`.
    pub id: String,
    pub name_id: String,
    pub name_id_format: Option<String>,
    pub session_index: Option<String>,
    /// Attributes in document order: name and string values.
    pub attributes: Vec<(String, Vec<String>)>,
    /// When the assertion stops being usable (bearer confirmation expiry).
    pub expires_at: OffsetDateTime,
}

impl Assertion {
    /// The first value of an attribute.
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes.iter().find(|(n, _)| n == name).and_then(|(_, v)| v.first()).map(String::as_str)
    }
}

fn is(n: &Node<'_, '_>, ns: &str, name: &str) -> bool {
    n.is_element() && n.tag_name().namespace() == Some(ns) && n.tag_name().name() == name
}

fn child<'a, 'i>(n: Node<'a, 'i>, ns: &str, name: &str) -> Option<Node<'a, 'i>> {
    n.children().find(|c| is(c, ns, name))
}

fn children<'a, 'i>(n: Node<'a, 'i>, ns: &'a str, name: &'a str) -> impl Iterator<Item = Node<'a, 'i>> + 'a {
    n.children().filter(move |c| is(c, ns, name))
}

fn text(n: Node<'_, '_>) -> String {
    n.descendants().filter(|d| d.is_text()).filter_map(|d| d.text()).collect::<String>().trim().to_owned()
}

fn time_attr(n: Node<'_, '_>, name: &str) -> Result<Option<OffsetDateTime>, SamlError> {
    n.attribute(name).map(|v| OffsetDateTime::parse(v.trim(), &Rfc3339).map_err(|_| SamlError::malformed(format!("{name} is not a valid time")))).transpose()
}

/// Decodes the `SAMLResponse` form value (base64 of the XML).
pub fn decode_post(value: &str) -> Result<String, SamlError> {
    let clean: String = value.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if clean.len() > MAX_RESPONSE_BYTES * 4 / 3 + 4 {
        return Err(SamlError::malformed("response too large"));
    }
    let raw = STANDARD.decode(clean).map_err(|_| SamlError::malformed("SAMLResponse is not base64"))?;
    String::from_utf8(raw).map_err(|_| SamlError::malformed("SAMLResponse is not UTF-8"))
}

/// Validates a decoded `samlp:Response` and returns its assertion.
pub fn validate_response(xml: &str, e: &Expect<'_>) -> Result<Assertion, SamlError> {
    if xml.len() > MAX_RESPONSE_BYTES {
        return Err(SamlError::malformed("response too large"));
    }
    let doc = Document::parse_with_options(xml, ParsingOptions { allow_dtd: false, ..ParsingOptions::default() })
        .map_err(|err| SamlError::malformed(format!("not well-formed XML: {err}")))?;
    let resp = doc.root_element();
    if !is(&resp, PROTOCOL_NS, "Response") {
        return Err(SamlError::malformed("the root element is not samlp:Response"));
    }

    // Structure: one assertion, a direct child; nothing encrypted; unique IDs.
    let mut ids = std::collections::HashSet::new();
    for n in doc.descendants().filter(Node::is_element) {
        if is(&n, ASSERTION_NS, "EncryptedAssertion") || is(&n, ASSERTION_NS, "EncryptedID") || is(&n, ASSERTION_NS, "EncryptedAttribute") {
            return Err(SamlError::malformed("encrypted assertions are not supported; turn off assertion encryption at the IdP"));
        }
        for a in ["ID", "Id", "id"] {
            if let Some(v) = n.attribute(a)
                && !ids.insert(v)
            {
                return Err(SamlError::malformed("duplicate ID in the response"));
            }
        }
    }
    if doc.descendants().filter(|n| is(n, ASSERTION_NS, "Assertion")).count() != 1 {
        return Err(SamlError::malformed("the response must hold exactly one assertion"));
    }
    let assertion = child(resp, ASSERTION_NS, "Assertion").ok_or_else(|| SamlError::malformed("the assertion is not a direct child of the response"))?;

    // Signatures: every one present must verify; at least one must exist.
    let resp_sig = dsig::signature_of(resp)?;
    let asrt_sig = dsig::signature_of(assertion)?;
    if resp_sig.is_none() && asrt_sig.is_none() {
        return Err(SamlError::signature("neither the response nor the assertion is signed"));
    }
    if e.keys.is_empty() {
        return Err(SamlError::config("no IdP certificate is configured"));
    }
    if let Some(sig) = resp_sig {
        dsig::verify(resp, sig, e.keys)?;
    }
    if let Some(sig) = asrt_sig {
        dsig::verify(assertion, sig, e.keys)?;
    }

    // Response.
    if resp.attribute("Version") != Some("2.0") {
        return Err(SamlError::malformed("unsupported SAML version"));
    }
    let status = child(resp, PROTOCOL_NS, "Status").and_then(|s| child(s, PROTOCOL_NS, "StatusCode")).and_then(|c| c.attribute("Value"));
    if status != Some(SUCCESS) {
        let detail = child(resp, PROTOCOL_NS, "Status").and_then(|s| child(s, PROTOCOL_NS, "StatusMessage")).map(text).unwrap_or_default();
        return Err(SamlError::invalid(format!("the IdP did not sign you in ({}) {detail}", status.unwrap_or("no status"))));
    }
    if let Some(d) = resp.attribute("Destination")
        && d != e.acs_url
    {
        return Err(SamlError::invalid("Destination is not this service's ACS URL"));
    }
    if let Some(irt) = resp.attribute("InResponseTo")
        && irt != e.request_id
    {
        return Err(SamlError::invalid("the response does not answer this sign-in request"));
    }
    if let Some(iss) = child(resp, ASSERTION_NS, "Issuer")
        && text(iss) != e.idp_entity_id
    {
        return Err(SamlError::invalid("unexpected response Issuer"));
    }

    // Assertion.
    if assertion.attribute("Version") != Some("2.0") {
        return Err(SamlError::malformed("unsupported assertion version"));
    }
    let id = assertion.attribute("ID").ok_or_else(|| SamlError::malformed("the assertion has no ID"))?.to_owned();
    if child(assertion, ASSERTION_NS, "Issuer").map(text).as_deref() != Some(e.idp_entity_id) {
        return Err(SamlError::invalid("unexpected assertion Issuer"));
    }
    let skew = time::Duration::seconds(CLOCK_SKEW_SECS);
    let conditions = child(assertion, ASSERTION_NS, "Conditions").ok_or_else(|| SamlError::invalid("the assertion has no Conditions"))?;
    if time_attr(conditions, "NotBefore")?.is_some_and(|t| e.now + skew < t) {
        return Err(SamlError::invalid("the assertion is not valid yet"));
    }
    let cond_expiry = time_attr(conditions, "NotOnOrAfter")?;
    if cond_expiry.is_some_and(|t| e.now - skew >= t) {
        return Err(SamlError::invalid("the assertion has expired"));
    }
    let restrictions: Vec<_> = children(conditions, ASSERTION_NS, "AudienceRestriction").collect();
    if restrictions.is_empty() {
        return Err(SamlError::invalid("the assertion has no audience restriction"));
    }
    for r in restrictions {
        if !children(r, ASSERTION_NS, "Audience").any(|a| text(a) == e.sp_entity_id) {
            return Err(SamlError::invalid("this service is not an audience of the assertion"));
        }
    }

    let subject = child(assertion, ASSERTION_NS, "Subject").ok_or_else(|| SamlError::invalid("the assertion has no Subject"))?;
    let name_id = child(subject, ASSERTION_NS, "NameID").ok_or_else(|| SamlError::invalid("the subject has no NameID"))?;
    let name_id_value = text(name_id);
    if name_id_value.is_empty() {
        return Err(SamlError::invalid("empty NameID"));
    }
    // A bearer confirmation for this ACS, this request and still in time.
    let mut confirmed: Option<OffsetDateTime> = None;
    for sc in children(subject, ASSERTION_NS, "SubjectConfirmation") {
        if sc.attribute("Method") != Some(BEARER) {
            continue;
        }
        let Some(data) = child(sc, ASSERTION_NS, "SubjectConfirmationData") else { continue };
        let Some(until) = time_attr(data, "NotOnOrAfter")? else { continue };
        if data.attribute("Recipient") != Some(e.acs_url) || data.attribute("InResponseTo") != Some(e.request_id) || e.now - skew >= until {
            continue;
        }
        if time_attr(data, "NotBefore")?.is_some_and(|t| e.now + skew < t) {
            continue;
        }
        confirmed = Some(until);
        break;
    }
    let mut expires_at = confirmed.ok_or_else(|| SamlError::invalid("no bearer subject confirmation matches this request, ACS URL and time"))?;
    if let Some(c) = cond_expiry {
        expires_at = expires_at.min(c);
    }

    let authn = child(assertion, ASSERTION_NS, "AuthnStatement").ok_or_else(|| SamlError::invalid("the assertion has no AuthnStatement"))?;
    if time_attr(authn, "SessionNotOnOrAfter")?.is_some_and(|t| e.now - skew >= t) {
        return Err(SamlError::invalid("the IdP session has ended"));
    }
    let mut attributes = Vec::new();
    for st in children(assertion, ASSERTION_NS, "AttributeStatement") {
        for a in children(st, ASSERTION_NS, "Attribute") {
            let Some(name) = a.attribute("Name") else { continue };
            let values = children(a, ASSERTION_NS, "AttributeValue").map(text).collect();
            attributes.push((name.to_owned(), values));
        }
    }
    Ok(Assertion {
        id,
        name_id: name_id_value,
        name_id_format: name_id.attribute("Format").map(str::to_owned),
        session_index: authn.attribute("SessionIndex").map(str::to_owned),
        attributes,
        expires_at,
    })
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn instant(t: OffsetDateTime) -> String {
    let t = t.replace_nanosecond(0).unwrap_or(t).to_offset(time::UtcOffset::UTC);
    t.format(&Rfc3339).unwrap_or_default()
}

/// An AuthnRequest, as XML.
pub fn authn_request(id: &str, sp_entity_id: &str, acs_url: &str, sso_url: &str, now: OffsetDateTime) -> String {
    format!(
        r#"<samlp:AuthnRequest xmlns:samlp="{PROTOCOL_NS}" xmlns:saml="{ASSERTION_NS}" ID="{}" Version="2.0" IssueInstant="{}" Destination="{}" AssertionConsumerServiceURL="{}" ProtocolBinding="{HTTP_POST}"><saml:Issuer>{}</saml:Issuer><samlp:NameIDPolicy AllowCreate="true"/></samlp:AuthnRequest>"#,
        escape(id),
        instant(now),
        escape(sso_url),
        escape(acs_url),
        escape(sp_entity_id),
    )
}

/// The URL that sends the browser to the IdP with an AuthnRequest
/// (HTTP-Redirect binding: raw DEFLATE, then base64).
pub fn redirect_url(sso_url: &str, request_xml: &str, relay_state: &str) -> Result<String, SamlError> {
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(request_xml.as_bytes()).map_err(|e| SamlError::config(e.to_string()))?;
    let deflated = enc.finish().map_err(|e| SamlError::config(e.to_string()))?;
    let mut u = url::Url::parse(sso_url).map_err(|_| SamlError::config("invalid IdP SSO URL"))?;
    u.query_pairs_mut().append_pair("SAMLRequest", &STANDARD.encode(deflated)).append_pair("RelayState", relay_state);
    Ok(u.to_string())
}

/// SP metadata to give the IdP.
pub fn sp_metadata(sp_entity_id: &str, acs_url: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{}">
  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="{PROTOCOL_NS}">
    <md:NameIDFormat>{NAMEID_EMAIL}</md:NameIDFormat>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>
    <md:AssertionConsumerService Binding="{HTTP_POST}" Location="{}" index="0" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>
"#,
        escape(sp_entity_id),
        escape(acs_url),
    )
}

/// IdP settings read from its metadata document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdpMetadata {
    pub entity_id: String,
    pub sso_url: String,
    /// Signing certificates (base64 DER).
    pub certificates: Vec<String>,
}

/// Reads entityID, the HTTP-Redirect SSO endpoint and the signing
/// certificates from IdP metadata. The metadata is trusted as configured
/// by an administrator; its own signature, if any, is not checked.
pub fn parse_idp_metadata(xml: &str) -> Result<IdpMetadata, SamlError> {
    const MD: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
    let doc = Document::parse_with_options(xml, ParsingOptions { allow_dtd: false, ..ParsingOptions::default() })
        .map_err(|e| SamlError::config(format!("metadata is not well-formed XML: {e}")))?;
    let ed = doc.descendants().find(|n| is(n, MD, "EntityDescriptor")).ok_or_else(|| SamlError::config("no EntityDescriptor in the metadata"))?;
    let idp = child(ed, MD, "IDPSSODescriptor").ok_or_else(|| SamlError::config("the metadata has no IDPSSODescriptor"))?;
    let sso_url = children(idp, MD, "SingleSignOnService")
        .find(|s| s.attribute("Binding") == Some(HTTP_REDIRECT))
        .and_then(|s| s.attribute("Location"))
        .ok_or_else(|| SamlError::config("the IdP offers no HTTP-Redirect SingleSignOnService"))?;
    let certificates = children(idp, MD, "KeyDescriptor")
        .filter(|k| k.attribute("use").is_none_or(|u| u == "signing"))
        .flat_map(|k| k.descendants().filter(|n| is(n, dsig::DSIG_NS, "X509Certificate")).map(text).collect::<Vec<_>>())
        .map(|c| c.chars().filter(|c| !c.is_whitespace()).collect())
        .collect::<Vec<String>>();
    if certificates.is_empty() {
        return Err(SamlError::config("the metadata has no signing certificate"));
    }
    Ok(IdpMetadata { entity_id: ed.attribute("entityID").unwrap_or_default().to_owned(), sso_url: sso_url.to_owned(), certificates })
}

#[cfg(test)]
mod tests;
