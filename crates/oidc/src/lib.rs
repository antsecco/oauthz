//! OAuth 2.0 / OpenID Connect building blocks: signing keys and JWKS,
//! JWS/JWT, PKCE, redirect-URI and scope rules, and protocol errors.
//! Transport-free: the server crate wires these into HTTP endpoints.

pub mod error;
pub mod jwt;
pub mod keys;
pub mod mtls;
pub mod pkce;
pub mod pq;
pub mod proof;
pub mod redirect;
pub mod scope;

pub use error::{OAuthError, OAuthErrorCode};
pub use keys::{Alg, SigningKey};
