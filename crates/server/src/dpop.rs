//! DPoP (RFC 9449): sender-constrained access and refresh tokens.
//!
//! A client that sends a `DPoP` proof to the token endpoint gets tokens
//! bound to the proof key (`cnf.jkt`). Bound access tokens are sent with
//! `Authorization: DPoP <token>` plus a fresh proof (with `ath`) on every
//! request; the `Bearer` scheme is refused for them. Every proof's `jti` is
//! recorded, so a captured proof cannot be replayed.
//!
//! With `OAUTHZ_DPOP_NONCE`, proofs must also carry a server nonce (RFC 9449
//! §8, §9). Nonces are stateless: an HMAC of the tenant and a 5-minute
//! window under a key derived from the deployment secret, so every replica
//! issues and accepts the same ones. The current and the previous window's
//! nonces are accepted; every response to a request with a proof carries
//! the current one in `DPoP-Nonce`.

use axum::http::{HeaderMap, Method, header};
use oauthz_oidc::proof::{MAX_PROOF_AGE_SECS, verify_dpop};
use serde_json::Value;

use crate::state::AppState;
use crate::tenancy::Tenancy;

/// The error a proof without a valid nonce gets (also the OAuth error code).
pub const USE_NONCE: &str = "use_dpop_nonce";
const NONCE_WINDOW_SECS: i64 = 300;

fn nonce_at(s: &AppState, tenant: oauthz_zid::TenantId, window: i64) -> String {
    use base64::Engine as _;
    use hmac::Mac as _;
    let key = s.sealer.derive_key("dpop_nonce");
    let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::Mac>::new_from_slice(&key).expect("any key length");
    mac.update(format!("{tenant}:{window}").as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&mac.finalize().into_bytes()[..18])
}

/// The nonce clients should put in their next proofs.
pub fn current_nonce(s: &AppState, tenant: oauthz_zid::TenantId) -> String {
    nonce_at(s, tenant, crate::oauth::now().unix_timestamp() / NONCE_WINDOW_SECS)
}

fn nonce_ok(s: &AppState, tenant: oauthz_zid::TenantId, nonce: Option<&str>) -> bool {
    let Some(n) = nonce else { return false };
    let w = crate::oauth::now().unix_timestamp() / NONCE_WINDOW_SECS;
    [w, w - 1].iter().any(|w| bool::from(subtle::ConstantTimeEq::ct_eq(nonce_at(s, tenant, *w).as_bytes(), n.as_bytes())))
}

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
pub fn request_url(s: &AppState, t: &Tenancy, path: &str) -> String {
    s.config.routes.public_url(&t.issuer, path)
}

/// Verifies the request's single `DPoP` header and records its `jti`.
/// `Ok(None)` when there is no proof.
pub async fn proof(
    s: &AppState,
    t: &Tenancy,
    headers: &HeaderMap,
    method: &Method,
    url: &str,
    access_token: Option<&str>,
) -> Result<Option<String>, &'static str> {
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
    // Checked before the jti is spent, so the retry with a nonce can reuse it.
    if s.config.dpop_nonce && !nonce_ok(s, t.tenant_id, p.nonce.as_deref()) {
        return Err(USE_NONCE);
    }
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

/// The OAuth error for a refused proof at the token or PAR endpoint.
pub fn oauth_error(e: &'static str) -> oauthz_oidc::OAuthError {
    use oauthz_oidc::{OAuthError, OAuthErrorCode};
    if e == USE_NONCE {
        OAuthError::new(OAuthErrorCode::UseDpopNonce, "a DPoP nonce is required; retry with the one in the DPoP-Nonce header")
    } else {
        OAuthError::new(OAuthErrorCode::InvalidDpopProof, e)
    }
}

/// Middleware: with nonces on, every response to a request carrying a
/// proof gets the current nonce in `DPoP-Nonce`.
pub async fn nonce_header(
    axum::extract::State(s): axum::extract::State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::extract::FromRequestParts as _;
    if !s.config.dpop_nonce || !req.headers().contains_key("dpop") {
        return next.run(req).await;
    }
    let (mut parts, body) = req.into_parts();
    let tenant = Tenancy::from_request_parts(&mut parts, &s).await.ok().map(|t| t.tenant_id);
    let mut res = next.run(axum::extract::Request::from_parts(parts, body)).await;
    // Only a database failure leaves the tenant unknown (unknown hosts are
    // the default tenant's); the response then goes out without a nonce.
    let Some(t) = tenant else { return res };
    let nonce = header::HeaderValue::try_from(current_nonce(&s, t)).expect("a base64url nonce is a valid header value");
    res.headers_mut().insert(header::HeaderName::from_static("dpop-nonce"), nonce);
    res.headers_mut().append(header::ACCESS_CONTROL_EXPOSE_HEADERS, header::HeaderValue::from_static("DPoP-Nonce"));
    res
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
    /// The TLS client certificate of the request (RFC 8705).
    pub cert: Option<&'a crate::client_cert::ClientCert>,
}

/// The certificate thumbprint a token is bound to (RFC 8705 §3.1).
pub fn bound_x5t(claims: &Value) -> Option<&str> {
    claims.get("cnf").and_then(|c| c.get("x5t#S256")).and_then(Value::as_str)
}

/// Checks that a verified access token was presented as its binding
/// requires: bound tokens need the `DPoP` scheme and a proof with the same
/// key; unbound tokens need the `Bearer` scheme. Certificate-bound tokens
/// also need the same TLS client certificate (RFC 8705 §3).
pub async fn check_presentation(s: &AppState, t: &Tenancy, headers: &HeaderMap, p: &Presented<'_>, claims: &Value) -> Result<(), &'static str> {
    if let Some(x5t) = bound_x5t(claims)
        && p.cert.is_none_or(|c| c.thumbprint() != x5t)
    {
        return Err("the access token is bound to a TLS client certificate that this request did not present");
    }
    match (bound_jkt(claims), p.scheme) {
        (None, Scheme::Bearer) => Ok(()),
        (None, Scheme::DPoP) => Err("the access token is not DPoP-bound; use the Bearer scheme"),
        (Some(_), Scheme::Bearer) => Err("the access token is DPoP-bound; use the DPoP scheme with a proof"),
        (Some(jkt), Scheme::DPoP) => match proof(s, t, headers, p.method, &request_url(s, t, p.path), Some(p.token)).await? {
            Some(k) if k == jkt => Ok(()),
            Some(_) => Err("the DPoP proof key does not match the token binding"),
            None => Err("a DPoP proof is required"),
        },
    }
}
