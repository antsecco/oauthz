//! API errors rendered as RFC 9457 `application/problem+json`.

use axum::Json;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    /// Short machine-readable code, also used as the problem `type` suffix.
    pub code: &'static str,
    pub detail: String,
}

#[derive(Serialize)]
struct Problem<'a> {
    #[serde(rename = "type")]
    type_: String,
    title: &'a str,
    status: u16,
    detail: &'a str,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, detail: impl Into<String>) -> Self {
        Self { status, code, detail: detail.into() }
    }
    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", detail)
    }
    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", detail)
    }
    pub fn internal(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", detail)
    }
}

/// Turns any failure into a 500, for errors that mean corrupt stored data
/// or a broken invariant rather than a bad request.
pub trait Internal<T> {
    /// The error's own message.
    fn internal(self) -> Result<T, ApiError>;
    /// A fixed message in place of the error's.
    fn or_internal(self, msg: &str) -> Result<T, ApiError>;
    /// `"{ctx}: {error}"`.
    fn internal_ctx(self, ctx: &str) -> Result<T, ApiError>;
}

impl<T, E: std::fmt::Display> Internal<T> for Result<T, E> {
    fn internal(self) -> Result<T, ApiError> {
        match self {
            Ok(v) => Ok(v),
            Err(e) => Err(ApiError::internal(e.to_string())),
        }
    }
    fn or_internal(self, msg: &str) -> Result<T, ApiError> {
        match self {
            Ok(v) => Ok(v),
            Err(_) => Err(ApiError::internal(msg)),
        }
    }
    fn internal_ctx(self, ctx: &str) -> Result<T, ApiError> {
        match self {
            Ok(v) => Ok(v),
            Err(e) => Err(ApiError::internal(format!("{ctx}: {e}"))),
        }
    }
}

impl ApiError {
    pub fn unauthorized(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", detail)
    }
    pub fn forbidden(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", detail)
    }
}

impl From<oauthz_store::StoreError> for ApiError {
    fn from(e: oauthz_store::StoreError) -> Self {
        use oauthz_store::StoreError as E;
        match e {
            E::NotFound => Self::not_found("resource not found"),
            E::Conflict(m) => Self::new(StatusCode::CONFLICT, "conflict", m),
            E::Invalid(m) => Self::bad_request(m),
            other => Self::internal(other.to_string()),
        }
    }
}

impl From<oauthz_authz::AuthzError> for ApiError {
    fn from(e: oauthz_authz::AuthzError) -> Self {
        use oauthz_authz::AuthzError as E;
        match e {
            E::UnknownRelation { .. } | E::InvalidTuple { .. } => Self::bad_request(e.to_string()),
            other => Self::internal(other.to_string()),
        }
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        Self::internal(format!("database error: {e}"))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        // Never leak internal details to clients; log them instead.
        let detail = if self.status.is_server_error() {
            tracing::error!(code = self.code, detail = %self.detail, "request failed");
            "an internal error occurred"
        } else {
            self.detail.as_str()
        };
        let body = Problem {
            type_: format!("https://oauthz.dev/problems/{}", self.code),
            title: self.status.canonical_reason().unwrap_or("error"),
            status: self.status.as_u16(),
            detail,
        };
        let mut r = (self.status, [(header::CONTENT_TYPE, "application/problem+json")], Json(body)).into_response();
        if self.code == crate::dpop::USE_NONCE {
            r.headers_mut().insert(header::WWW_AUTHENTICATE, header::HeaderValue::from_static("DPoP error=\"use_dpop_nonce\""));
        }
        r
    }
}

#[cfg(test)]
mod internal_tests {
    use super::*;

    #[test]
    fn failures_become_internal_errors() {
        let bad = || "x".parse::<u8>();
        let e = bad().internal().unwrap_err();
        assert_eq!((e.status, e.detail.as_str()), (StatusCode::INTERNAL_SERVER_ERROR, "invalid digit found in string"));
        assert_eq!(bad().or_internal("bad number").unwrap_err().detail, "bad number");
        assert_eq!(bad().internal_ctx("count").unwrap_err().detail, "count: invalid digit found in string");
        assert_eq!("7".parse::<u8>().internal().unwrap(), 7);
        assert_eq!("7".parse::<u8>().or_internal("x").unwrap(), 7);
        assert_eq!("7".parse::<u8>().internal_ctx("x").unwrap(), 7);
    }
}
