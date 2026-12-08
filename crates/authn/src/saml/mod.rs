//! SAML 2.0 service provider: AuthnRequests (HTTP-Redirect binding), SP
//! metadata and validation of `samlp:Response` messages (HTTP-POST
//! binding).
//!
//! Defences, in the order they are applied:
//! - the message is parsed without DTDs (no entity expansion, no XXE) and
//!   with a size limit;
//! - the root is a `samlp:Response` holding exactly one `saml:Assertion`
//!   or `saml:EncryptedAssertion` as a direct child, and no two elements
//!   may share an ID; an encrypted assertion is decrypted with the SP key
//!   (see `xmlenc`) after the response signature, if any, is verified;
//! - every signature on the Response or the Assertion must verify with a
//!   configured certificate, and at least one must exist (see `dsig`);
//!   values are only ever read from the element that was verified;
//! - Status is Success; Destination, Issuer, Audience, Recipient and
//!   InResponseTo match what this SP expects; validity windows hold
//!   (with a small clock skew).

pub mod c14n;
pub mod dsig;
pub mod slo;
pub mod sp;
pub mod xmlenc;

use std::io::{Read as _, Write as _};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use roxmltree::{Document, Node, ParsingOptions};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

pub use dsig::{Key, key_from_certificate};
pub use sp::SpKey;

pub const PROTOCOL_NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
pub const ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
pub(crate) const SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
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
    /// This SP's key, to decrypt encrypted assertions.
    pub sp_key: Option<&'a SpKey>,
    /// Refuse assertions encrypted with keys shorter than 256 bits.
    pub aes256_only: bool,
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

fn parse(xml: &str) -> Result<Document<'_>, SamlError> {
    Document::parse_with_options(xml, ParsingOptions { allow_dtd: false, ..ParsingOptions::default() })
        .map_err(|err| SamlError::malformed(format!("not well-formed XML: {err}")))
}

/// Validates a decoded `samlp:Response` and returns its assertion. An
/// `EncryptedAssertion` is decrypted with `Expect::sp_key`: a signature on
/// the response is verified over the encrypted form first, then the
/// decrypted assertion takes the encrypted one's place and is validated
/// like a plain one.
pub fn validate_response(xml: &str, e: &Expect<'_>) -> Result<Assertion, SamlError> {
    if xml.len() > MAX_RESPONSE_BYTES {
        return Err(SamlError::malformed("response too large"));
    }
    let doc = parse(xml)?;
    let resp = doc.root_element();
    if !is(&resp, PROTOCOL_NS, "Response") {
        return Err(SamlError::malformed("the root element is not samlp:Response"));
    }
    let encrypted: Vec<_> = doc.descendants().filter(xmlenc::is_encrypted_assertion).collect();
    if encrypted.is_empty() {
        return validate_doc(&doc, e, false);
    }
    unique_ids(&doc)?;
    if encrypted.len() != 1 || doc.descendants().any(|n| is(&n, ASSERTION_NS, "Assertion")) {
        return Err(SamlError::malformed("the response must hold exactly one assertion"));
    }
    let enc = encrypted[0];
    if enc.parent() != Some(resp) {
        return Err(SamlError::malformed("the encrypted assertion is not a direct child of the response"));
    }
    let key = e.sp_key.ok_or_else(|| SamlError::config("the IdP encrypted the assertion but this service has no decryption key"))?;
    let mut outer_verified = false;
    if let Some(sig) = dsig::signature_of(resp)? {
        if e.keys.is_empty() {
            return Err(SamlError::config("no IdP certificate is configured"));
        }
        dsig::verify(resp, sig, e.keys)?;
        outer_verified = true;
    }
    let plain = xmlenc::decrypt_assertion(enc, key, e.aes256_only)?;
    let plain = plain.trim();
    let range = enc.range();
    // No larger than the response: the plaintext is shorter than the
    // base64 ciphertext it was decrypted from.
    let spliced = format!("{}{}{}", &xml[..range.start], plain, &xml[range.end..]);
    let doc2 = parse(&spliced)?;
    // The plaintext must be exactly one element, standing where the
    // encrypted one stood: nothing may leak into the response around it.
    let fits = doc2.root_element().children().any(|c| is(&c, ASSERTION_NS, "Assertion") && c.range() == (range.start..range.start + plain.len()));
    if !fits {
        return Err(SamlError::malformed("the decrypted content is not a single assertion"));
    }
    validate_doc(&doc2, e, outer_verified)
}

fn unique_ids(doc: &Document<'_>) -> Result<(), SamlError> {
    let mut ids = std::collections::HashSet::new();
    for n in doc.descendants().filter(Node::is_element) {
        for a in ["ID", "Id", "id"] {
            if let Some(v) = n.attribute(a)
                && !ids.insert(v)
            {
                return Err(SamlError::malformed("duplicate ID in the response"));
            }
        }
    }
    Ok(())
}

/// Validates a response holding a plain assertion. `outer_verified`: the
/// response signature was already verified over its encrypted form.
fn validate_doc(doc: &Document<'_>, e: &Expect<'_>, outer_verified: bool) -> Result<Assertion, SamlError> {
    let resp = doc.root_element();
    // Structure: one assertion, a direct child; nothing (else) encrypted;
    // unique IDs.
    for n in doc.descendants().filter(Node::is_element) {
        if is(&n, ASSERTION_NS, "EncryptedAssertion") || is(&n, ASSERTION_NS, "EncryptedID") || is(&n, ASSERTION_NS, "EncryptedAttribute") {
            return Err(SamlError::malformed("encrypted NameIDs and attributes are not supported; encrypt the whole assertion instead"));
        }
    }
    unique_ids(doc)?;
    if doc.descendants().filter(|n| is(n, ASSERTION_NS, "Assertion")).count() != 1 {
        return Err(SamlError::malformed("the response must hold exactly one assertion"));
    }
    let assertion = child(resp, ASSERTION_NS, "Assertion").ok_or_else(|| SamlError::malformed("the assertion is not a direct child of the response"))?;

    // Signatures: every one present must verify; at least one must exist.
    let resp_sig = if outer_verified { None } else { dsig::signature_of(resp)? };
    let asrt_sig = dsig::signature_of(assertion)?;
    if resp_sig.is_none() && asrt_sig.is_none() && !outer_verified {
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

fn deflate(xml: &str) -> Vec<u8> {
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    // Compressing into memory cannot fail.
    enc.write_all(xml.as_bytes()).expect("deflate into a Vec");
    enc.finish().expect("deflate into a Vec")
}

fn form_encode(v: &str) -> String {
    url::form_urlencoded::byte_serialize(v.as_bytes()).collect()
}

/// A URL that sends the browser to `endpoint` with a SAML message (the
/// HTTP-Redirect binding: raw DEFLATE, base64, then URL-encoded) in the
/// `param` (`SAMLRequest` or `SAMLResponse`) query parameter. With a key,
/// the message is signed: RSA-SHA256 over
/// `param=..&RelayState=..&SigAlg=..` exactly as sent.
pub fn redirect_url(endpoint: &str, param: &str, xml: &str, relay_state: Option<&str>, key: Option<&SpKey>) -> Result<String, SamlError> {
    let u = url::Url::parse(endpoint).map_err(|_| SamlError::config("invalid IdP endpoint URL"))?;
    let mut q = format!("{param}={}", form_encode(&STANDARD.encode(deflate(xml))));
    if let Some(r) = relay_state {
        q.push_str(&format!("&RelayState={}", form_encode(r)));
    }
    if let Some(k) = key {
        q.push_str(&format!("&SigAlg={}", form_encode(dsig::RSA_SHA256)));
        let sig = k.sign(q.as_bytes())?;
        q.push_str(&format!("&Signature={}", form_encode(&STANDARD.encode(sig))));
    }
    let mut out = u.to_string();
    out.push(if u.query().is_some() { '&' } else { '?' });
    out.push_str(&q);
    Ok(out)
}

/// A SAML message received with the HTTP-Redirect binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectMessage {
    /// `SAMLRequest` or `SAMLResponse`.
    pub param: &'static str,
    pub xml: String,
    pub relay_state: Option<String>,
    /// Whether a query signature was present (and verified).
    pub signed: bool,
}

/// Reads an HTTP-Redirect message from a raw query string and verifies its
/// signature, if present, with `keys`; `require_signature` refuses an
/// unsigned one. The signed octets are the parameters as received, so the
/// raw (still encoded) values are used.
pub fn read_redirect(raw_query: &str, keys: &[Key], require_signature: bool) -> Result<RedirectMessage, SamlError> {
    let mut msg: Option<(&'static str, &str)> = None;
    let (mut relay, mut sig_alg, mut sig) = (None, None, None);
    for pair in raw_query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let slot = match k {
            "SAMLRequest" | "SAMLResponse" => {
                if msg.is_some() {
                    return Err(SamlError::malformed("more than one SAML message in the query"));
                }
                msg = Some((if k == "SAMLRequest" { "SAMLRequest" } else { "SAMLResponse" }, v));
                continue;
            }
            "RelayState" => &mut relay,
            "SigAlg" => &mut sig_alg,
            "Signature" => &mut sig,
            _ => continue,
        };
        if slot.replace(v).is_some() {
            return Err(SamlError::malformed(format!("repeated {k} parameter")));
        }
    }
    let (param, raw_msg) = msg.ok_or_else(|| SamlError::malformed("no SAMLRequest or SAMLResponse in the query"))?;
    let decode = |v: &str| -> String { url::form_urlencoded::parse(format!("v={v}").as_bytes()).next().map(|(_, v)| v.into_owned()).unwrap_or_default() };
    let signed = match (sig_alg, sig) {
        (Some(alg), Some(sig)) => {
            let mut data = format!("{param}={raw_msg}");
            if let Some(r) = relay {
                data.push_str(&format!("&RelayState={r}"));
            }
            data.push_str(&format!("&SigAlg={alg}"));
            let value = STANDARD.decode(decode(sig).as_bytes()).map_err(|_| SamlError::signature("Signature is not base64"))?;
            if keys.is_empty() {
                return Err(SamlError::config("no IdP certificate is configured"));
            }
            dsig::verify_raw(&decode(alg), data.as_bytes(), &value, keys)?;
            true
        }
        (None, None) if !require_signature => false,
        (None, None) => return Err(SamlError::signature("the message is not signed")),
        _ => return Err(SamlError::signature("SigAlg and Signature must come together")),
    };
    let raw = STANDARD.decode(decode(raw_msg).as_bytes()).map_err(|_| SamlError::malformed(format!("{param} is not base64")))?;
    let mut xml = String::new();
    let mut dec = flate2::read::DeflateDecoder::new(raw.as_slice()).take(MAX_RESPONSE_BYTES as u64 + 1);
    std::io::Read::read_to_string(&mut dec, &mut xml).map_err(|_| SamlError::malformed(format!("{param} is not DEFLATE-compressed UTF-8")))?;
    if xml.len() > MAX_RESPONSE_BYTES {
        return Err(SamlError::malformed("message too large"));
    }
    Ok(RedirectMessage { param, xml, relay_state: relay.map(decode), signed })
}

/// SP metadata to give the IdP. With a certificate, it is published for
/// signing and encryption, and AuthnRequests are declared signed; with a
/// Single Logout URL, SLO is offered over HTTP-Redirect. `aes256_only`
/// leaves AES-128 out of the encryption methods offered.
pub fn sp_metadata(sp_entity_id: &str, acs_url: &str, certificate_b64: Option<&str>, slo_url: Option<&str>, aes256_only: bool) -> String {
    let keys = certificate_b64
        .map(|c| {
            let ki = format!(r#"<ds:KeyInfo xmlns:ds="{}"><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"#, dsig::DSIG_NS, escape(c));
            let aes128 = if aes256_only { "" } else { "<md:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes128-gcm\"/>" };
            format!(
                "\n    <md:KeyDescriptor use=\"signing\">{ki}</md:KeyDescriptor>\n    <md:KeyDescriptor use=\"encryption\">{ki}<md:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes256-gcm\"/>{aes128}<md:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes256-cbc\"/><md:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"/></md:KeyDescriptor>"
            )
        })
        .unwrap_or_default();
    let slo = slo_url.map(|u| format!("\n    <md:SingleLogoutService Binding=\"{HTTP_REDIRECT}\" Location=\"{}\"/>", escape(u))).unwrap_or_default();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{}">
  <md:SPSSODescriptor AuthnRequestsSigned="{}" WantAssertionsSigned="true" protocolSupportEnumeration="{PROTOCOL_NS}">{keys}{slo}
    <md:NameIDFormat>{NAMEID_EMAIL}</md:NameIDFormat>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>
    <md:AssertionConsumerService Binding="{HTTP_POST}" Location="{}" index="0" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>
"#,
        escape(sp_entity_id),
        certificate_b64.is_some(),
        escape(acs_url),
    )
}

/// IdP settings read from its metadata document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdpMetadata {
    pub entity_id: String,
    pub sso_url: String,
    /// The HTTP-Redirect `SingleLogoutService` `Location`, if offered.
    pub slo_url: Option<String>,
    /// Its `ResponseLocation`, where it differs.
    pub slo_response_url: Option<String>,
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
    let slo = children(idp, MD, "SingleLogoutService").find(|s| s.attribute("Binding") == Some(HTTP_REDIRECT));
    Ok(IdpMetadata {
        entity_id: ed.attribute("entityID").unwrap_or_default().to_owned(),
        sso_url: sso_url.to_owned(),
        slo_url: slo.and_then(|s| s.attribute("Location")).map(str::to_owned),
        slo_response_url: slo.and_then(|s| s.attribute("ResponseLocation")).map(str::to_owned),
        certificates,
    })
}

#[cfg(test)]
mod tests;
