//! Signed request objects (JAR, RFC 9101).
//!
//! A client may send its authorization request as a JWT signed with one of
//! its registered ML-DSA keys: by value in the `request` parameter of
//! `/oauth/authorize`, or pushed to `/oauth/par` (whose `request_uri` then
//! refers to it). Only the object's parameters are used (RFC 9101 §6.3);
//! whatever else the query or form holds is ignored. Request objects by
//! reference (a `request_uri` the server would fetch) are not supported.

use std::collections::HashMap;

use oauthz_oidc::{OAuthError, OAuthErrorCode};
use oauthz_store::apps::AppRecord;
use serde_json::Value;

use crate::tenancy::Tenancy;

/// Claims about the JWT itself rather than the authorization request.
const JWT_CLAIMS: [&str; 7] = ["iss", "aud", "exp", "nbf", "iat", "jti", "sub"];
/// The authorization parameters `/oauth/authorize` reads (the fields of
/// `AuthorizeParams` but `request` and `request_uri`, refused above). One of
/// these with a value that is neither a string nor a number is refused: if
/// it were dropped, `"prompt": ["login"]` or `"max_age": true` would quietly
/// skip the re-authentication the client asked for.
const PARAMETERS: [&str; 14] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "prompt",
    "max_age",
    "login_hint",
    "org_id",
    "dpop_jkt",
    "authorization_details",
];

fn invalid(description: impl Into<String>) -> OAuthError {
    OAuthError::new(OAuthErrorCode::InvalidRequestObject, description)
}

/// Verifies `jwt` as a request object of `app` and returns its
/// authorization parameters. Numbers (such as `max_age`) become strings, and
/// so does `authorization_details`, a JSON array here (RFC 9396 §3).
/// Other claims oauthz does not read (such as `claims`, which it does not
/// support) are ignored, as they would be in the query, whatever their type.
pub fn parameters(t: &Tenancy, app: &AppRecord, jwt: &str) -> Result<HashMap<String, String>, OAuthError> {
    let keys = app.app.jwks.as_ref().and_then(|j| j.get("keys")).and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
    let claims = oauthz_oidc::proof::verify_request_object(jwt, keys, &app.app.id.to_string(), &t.issuer, super::now().unix_timestamp())
        .map_err(|e| invalid(format!("request object refused: {e}")))?;
    if claims.contains_key("request") || claims.contains_key("request_uri") {
        return Err(invalid("a request object cannot hold request or request_uri"));
    }
    let mut params = HashMap::new();
    for (k, v) in claims.into_iter().filter(|(k, _)| !JWT_CLAIMS.contains(&k.as_str())) {
        match v {
            Value::String(s) => _ = params.insert(k, s),
            Value::Number(n) => _ = params.insert(k, n.to_string()),
            Value::Array(_) if k == "authorization_details" => _ = params.insert(k, v.to_string()),
            _ if PARAMETERS.contains(&k.as_str()) => return Err(invalid(format!("{k} must be a string or a number"))),
            _ => {}
        }
    }
    Ok(params)
}
