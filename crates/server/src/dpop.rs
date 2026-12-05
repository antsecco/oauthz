//! DPoP (RFC 9449): sender-constrained access and refresh tokens.
//!
//! A client that sends a `DPoP` proof to the token endpoint gets tokens
//! bound to the proof key (`cnf.jkt`). Bound access tokens are sent with
//! `Authorization: DPoP <token>` plus a fresh proof (with `ath`) on every
//! request; the `Bearer` scheme is refused for them. Every proof's `jti` is
//! recorded, so a captured proof cannot be replayed.

use axum::http::{HeaderMap, Method, header};
use oauthz_oidc::proof::{MAX_PROOF_AGE_SECS, verify_dpop};
use serde_json::Value;

use crate::state::AppState;
use crate::tenancy::Tenancy;

/// How an access token was presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Bearer,
    DPoP,
}

/// The access token from `Authorization: Bearer|DPoP <token>`.
pub fn access_token(headers: &HeaderMap) -> Option<(Scheme, &str)> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    let scheme = if scheme.eq_ignore_ascii_case("bearer") {
        Scheme::Bearer
    } else if scheme.eq_ignore_ascii_case("dpop") {
        Scheme::DPoP
    } else {
        return None;
    };
    Some((scheme, token.trim()))
}

/// The external URL of this request (the tenant's origin plus the path), as
/// clients put it in a proof's `htu`.
pub fn request_url(t: &Tenancy, path: &str) -> String {
    format!("{}{path}", t.issuer.trim_end_matches('/'))
}

/// Verifies the request's single `DPoP` header and records its `jti`.
/// `Ok(None)` when there is no proof.
pub async fn proof(s: &AppState, headers: &HeaderMap, method: &Method, url: &str, access_token: Option<&str>) -> Result<Option<String>, &'static str> {
    let mut values = headers.get_all("dpop").iter();
    let Some(first) = values.next() else { return Ok(None) };
    if values.next().is_some() {
        return Err("more than one DPoP proof");
    }
    let raw = first.to_str().map_err(|_| "malformed DPoP proof")?;
    let now = crate::oauth::now().unix_timestamp();
    let p = verify_dpop(raw, method.as_str(), url, access_token, now).map_err(|e| {
        tracing::debug!(error = %e, "DPoP proof refused");
        "invalid DPoP proof"
    })?;
    // Scope the jti to the key, so clients cannot collide with each other.
    let key = crate::oauth::hash(&format!("dpop:{}:{}", p.jkt, p.jti));
    let exp = time::OffsetDateTime::from_unix_timestamp(p.iat + 2 * MAX_PROOF_AGE_SECS).map_err(|_| "invalid DPoP proof")?;
    match oauthz_store::oauth::use_jti(&s.db, &key, exp).await {
        Ok(true) => Ok(Some(p.jkt)),
        Ok(false) => Err("DPoP proof already used"),
        Err(e) => {
            tracing::error!(error = %e, "recording a DPoP proof failed");
            Err("DPoP proof could not be checked")
        }
    }
}

/// The `cnf.jkt` an access token is bound to, if any.
pub fn bound_jkt(claims: &Value) -> Option<&str> {
    claims.get("cnf").and_then(|c| c.get("jkt")).and_then(Value::as_str)
}

/// How a request presented its access token.
pub struct Presented<'a> {
    pub scheme: Scheme,
    pub token: &'a str,
    pub method: &'a Method,
    /// The request path (without query), for the proof's `htu`.
    pub path: &'a str,
}

/// Checks that a verified access token was presented as its binding
/// requires: bound tokens need the `DPoP` scheme and a proof with the same
/// key; unbound tokens need the `Bearer` scheme.
pub async fn check_presentation(s: &AppState, t: &Tenancy, headers: &HeaderMap, p: &Presented<'_>, claims: &Value) -> Result<(), &'static str> {
    match (bound_jkt(claims), p.scheme) {
        (None, Scheme::Bearer) => Ok(()),
        (None, Scheme::DPoP) => Err("the access token is not DPoP-bound; use the Bearer scheme"),
        (Some(_), Scheme::Bearer) => Err("the access token is DPoP-bound; use the DPoP scheme with a proof"),
        (Some(jkt), Scheme::DPoP) => match proof(s, headers, p.method, &request_url(t, p.path), Some(p.token)).await? {
            Some(k) if k == jkt => Ok(()),
            Some(_) => Err("the DPoP proof key does not match the token binding"),
            None => Err("a DPoP proof is required"),
        },
    }
}
