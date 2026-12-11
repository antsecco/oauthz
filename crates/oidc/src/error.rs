//! OAuth 2.0 error responses (RFC 6749 §5.2, OIDC Core §3.1.2.6).

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthErrorCode {
    InvalidRequest,
    InvalidClient,
    InvalidGrant,
    UnauthorizedClient,
    UnsupportedGrantType,
    UnsupportedResponseType,
    InvalidScope,
    AccessDenied,
    ServerError,
    LoginRequired,
    ConsentRequired,
    InteractionRequired,
    InvalidToken,
    UnsupportedTokenType,
    /// RFC 9449.
    InvalidDpopProof,
    /// RFC 9449 §8: retry with the nonce from the `DPoP-Nonce` header.
    UseDpopNonce,
    /// RFC 8628 (device authorization grant).
    AuthorizationPending,
    SlowDown,
    ExpiredToken,
    /// RFC 8707 / RFC 8693.
    InvalidTarget,
    /// RFC 9101 §6.2: the request object is invalid.
    InvalidRequestObject,
    /// RFC 7591 §3.2.2 (dynamic client registration).
    InvalidRedirectUri,
    InvalidClientMetadata,
    /// RFC 9396 §5: `authorization_details` is malformed or not allowed.
    InvalidAuthorizationDetails,
    /// OpenID CIBA §13: the hint names no (active) user.
    UnknownUserId,
    /// OpenID CIBA §13: the binding message is invalid.
    InvalidBindingMessage,
}

impl OAuthErrorCode {
    /// HTTP status for token-endpoint style responses.
    pub fn status(self) -> u16 {
        match self {
            Self::InvalidClient | Self::InvalidToken => 401,
            Self::ServerError => 500,
            _ => 400,
        }
    }
}

#[derive(Debug, Clone, Serialize, thiserror::Error)]
#[error("{error:?}: {error_description}")]
pub struct OAuthError {
    pub error: OAuthErrorCode,
    pub error_description: String,
}

impl OAuthError {
    pub fn new(error: OAuthErrorCode, description: impl Into<String>) -> Self {
        Self { error, error_description: description.into() }
    }
    pub fn invalid_request(d: impl Into<String>) -> Self {
        Self::new(OAuthErrorCode::InvalidRequest, d)
    }
    pub fn invalid_client(d: impl Into<String>) -> Self {
        Self::new(OAuthErrorCode::InvalidClient, d)
    }
    pub fn invalid_grant(d: impl Into<String>) -> Self {
        Self::new(OAuthErrorCode::InvalidGrant, d)
    }
    pub fn invalid_scope(d: impl Into<String>) -> Self {
        Self::new(OAuthErrorCode::InvalidScope, d)
    }
    pub fn server_error(d: impl Into<String>) -> Self {
        Self::new(OAuthErrorCode::ServerError, d)
    }
    pub fn status(&self) -> u16 {
        self.error.status()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_like_rfc6749() {
        let e = OAuthError::invalid_grant("code expired");
        assert_eq!(serde_json::to_value(&e).unwrap(), serde_json::json!({"error": "invalid_grant", "error_description": "code expired"}));
        assert_eq!(e.status(), 400);
        assert_eq!(OAuthError::invalid_client("x").status(), 401);
        let e = OAuthError::new(OAuthErrorCode::InvalidRequestObject, "bad");
        assert_eq!(serde_json::to_value(&e).unwrap()["error"], "invalid_request_object");
        assert_eq!(e.status(), 400);
        let e = OAuthError::new(OAuthErrorCode::InvalidClientMetadata, "bad");
        assert_eq!(serde_json::to_value(&e).unwrap()["error"], "invalid_client_metadata");
        assert_eq!(serde_json::to_value(OAuthErrorCode::InvalidRedirectUri).unwrap(), "invalid_redirect_uri");
        assert_eq!(serde_json::to_value(OAuthErrorCode::InvalidAuthorizationDetails).unwrap(), "invalid_authorization_details");
        assert_eq!(serde_json::to_value(OAuthErrorCode::UnknownUserId).unwrap(), "unknown_user_id");
        assert_eq!(serde_json::to_value(OAuthErrorCode::InvalidBindingMessage).unwrap(), "invalid_binding_message");
    }
}
