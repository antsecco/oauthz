//! SAML Single Logout (HTTP-Redirect binding): building and reading
//! `LogoutRequest` and `LogoutResponse`. Signatures travel in the query
//! string (see `read_redirect` and `redirect_url`); this module checks the
//! messages themselves.

use roxmltree::Node;
use time::OffsetDateTime;

use super::{ASSERTION_NS, CLOCK_SKEW_SECS, PROTOCOL_NS, SUCCESS, SamlError, child, children, escape, instant, is, parse, text, time_attr, unique_ids};

pub const PARTIAL_LOGOUT: &str = "urn:oasis:names:tc:SAML:2.0:status:PartialLogout";
const RESPONDER: &str = "urn:oasis:names:tc:SAML:2.0:status:Responder";

/// How long a LogoutRequest this SP sends is valid.
pub const REQUEST_TTL_SECS: i64 = 600;

/// A LogoutRequest from this SP, ending the IdP session of `name_id`.
pub fn logout_request(
    id: &str,
    sp_entity_id: &str,
    destination: &str,
    name_id: &str,
    name_id_format: Option<&str>,
    session_index: Option<&str>,
    now: OffsetDateTime,
) -> String {
    let format = name_id_format.map(|f| format!(r#" Format="{}""#, escape(f))).unwrap_or_default();
    let index = session_index.map(|i| format!("<samlp:SessionIndex>{}</samlp:SessionIndex>", escape(i))).unwrap_or_default();
    format!(
        r#"<samlp:LogoutRequest xmlns:samlp="{PROTOCOL_NS}" xmlns:saml="{ASSERTION_NS}" ID="{}" Version="2.0" IssueInstant="{}" Destination="{}" NotOnOrAfter="{}"><saml:Issuer>{}</saml:Issuer><saml:NameID{format}>{}</saml:NameID>{index}</samlp:LogoutRequest>"#,
        escape(id),
        instant(now),
        escape(destination),
        instant(now + time::Duration::seconds(REQUEST_TTL_SECS)),
        escape(sp_entity_id),
        escape(name_id),
    )
}

/// A LogoutResponse from this SP; `status` is a SAML status code URI.
pub fn logout_response(id: &str, sp_entity_id: &str, destination: &str, in_response_to: &str, status: &str, now: OffsetDateTime) -> String {
    let (top, sub) = if status == SUCCESS { (SUCCESS, String::new()) } else { (RESPONDER, format!(r#"<samlp:StatusCode Value="{}"/>"#, escape(status))) };
    format!(
        r#"<samlp:LogoutResponse xmlns:samlp="{PROTOCOL_NS}" xmlns:saml="{ASSERTION_NS}" ID="{}" Version="2.0" IssueInstant="{}" Destination="{}" InResponseTo="{}"><saml:Issuer>{}</saml:Issuer><samlp:Status><samlp:StatusCode Value="{top}">{sub}</samlp:StatusCode></samlp:Status></samlp:LogoutResponse>"#,
        escape(id),
        instant(now),
        escape(destination),
        escape(in_response_to),
        escape(sp_entity_id),
    )
}

/// A LogoutRequest from the IdP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutRequest {
    pub id: String,
    pub name_id: String,
    /// Empty: every session of `name_id`.
    pub session_indexes: Vec<String>,
    /// Until when the request ID must be remembered against replay.
    pub expires_at: OffsetDateTime,
}

fn common<'a, 'i>(root: Node<'a, 'i>, idp_entity_id: &str, destination: &str, now: OffsetDateTime) -> Result<(), SamlError> {
    if root.attribute("Version") != Some("2.0") {
        return Err(SamlError::malformed("unsupported SAML version"));
    }
    if child(root, ASSERTION_NS, "Issuer").map(text).as_deref() != Some(idp_entity_id) {
        return Err(SamlError::invalid("unexpected Issuer"));
    }
    if let Some(d) = root.attribute("Destination")
        && d != destination
    {
        return Err(SamlError::invalid("Destination is not this service's logout URL"));
    }
    let skew = time::Duration::seconds(CLOCK_SKEW_SECS);
    let issued = time_attr(root, "IssueInstant")?.ok_or_else(|| SamlError::malformed("no IssueInstant"))?;
    if issued > now + skew || issued < now - time::Duration::seconds(REQUEST_TTL_SECS) - skew {
        return Err(SamlError::invalid("the message is too old or from the future"));
    }
    Ok(())
}

/// Reads a LogoutRequest sent by the IdP (its signature already verified).
pub fn parse_logout_request(xml: &str, idp_entity_id: &str, destination: &str, now: OffsetDateTime) -> Result<LogoutRequest, SamlError> {
    let doc = parse(xml)?;
    unique_ids(&doc)?;
    let root = doc.root_element();
    if !is(&root, PROTOCOL_NS, "LogoutRequest") {
        return Err(SamlError::malformed("not a LogoutRequest"));
    }
    common(root, idp_entity_id, destination, now)?;
    let skew = time::Duration::seconds(CLOCK_SKEW_SECS);
    let not_after = time_attr(root, "NotOnOrAfter")?;
    if not_after.is_some_and(|t| now - skew >= t) {
        return Err(SamlError::invalid("the logout request has expired"));
    }
    if child(root, ASSERTION_NS, "EncryptedID").is_some() {
        return Err(SamlError::malformed("encrypted NameIDs are not supported"));
    }
    let name_id =
        child(root, ASSERTION_NS, "NameID").map(text).filter(|n| !n.is_empty()).ok_or_else(|| SamlError::malformed("the logout request has no NameID"))?;
    let id = root.attribute("ID").ok_or_else(|| SamlError::malformed("the logout request has no ID"))?.to_owned();
    let session_indexes = children(root, PROTOCOL_NS, "SessionIndex").map(text).filter(|s| !s.is_empty()).collect();
    let expires_at = not_after.unwrap_or(now + time::Duration::seconds(REQUEST_TTL_SECS)) + skew;
    Ok(LogoutRequest { id, name_id, session_indexes, expires_at })
}

/// Reads the IdP's LogoutResponse to a request of this SP; returns its
/// status code (Success, PartialLogout or an error status).
pub fn parse_logout_response(xml: &str, idp_entity_id: &str, destination: &str, request_id: &str, now: OffsetDateTime) -> Result<String, SamlError> {
    let doc = parse(xml)?;
    unique_ids(&doc)?;
    let root = doc.root_element();
    if !is(&root, PROTOCOL_NS, "LogoutResponse") {
        return Err(SamlError::malformed("not a LogoutResponse"));
    }
    common(root, idp_entity_id, destination, now)?;
    if root.attribute("InResponseTo") != Some(request_id) {
        return Err(SamlError::invalid("the logout response does not answer this logout request"));
    }
    let code = child(root, PROTOCOL_NS, "Status").and_then(|s| child(s, PROTOCOL_NS, "StatusCode")).ok_or_else(|| SamlError::malformed("no status"))?;
    let top = code.attribute("Value").unwrap_or_default();
    if top == SUCCESS {
        return Ok(SUCCESS.to_owned());
    }
    Ok(child(code, PROTOCOL_NS, "StatusCode").and_then(|c| c.attribute("Value")).unwrap_or(top).to_owned())
}
