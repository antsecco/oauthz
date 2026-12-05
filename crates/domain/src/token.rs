//! Opaque secrets: personal access tokens, refresh tokens, client secrets.
//!
//! Format: `oaz_<kind>_<43 chars base64url (256 random bits)>`. The prefix
//! makes tokens recognizable (secret scanners, logs). Only a SHA-256 hash is
//! stored, and lookup is by hash.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use oauthz_zid::{OrgId, PatId, TenantId};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;

use crate::entities::Principal;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    /// Personal access token.
    Pat,
    /// Refresh token.
    Rt,
    /// Client secret.
    Cs,
}

impl SecretKind {
    fn prefix(self) -> &'static str {
        match self {
            Self::Pat => "oaz_pat_",
            Self::Rt => "oaz_rt_",
            Self::Cs => "oaz_cs_",
        }
    }
}

/// A freshly generated secret. `plaintext` must be shown to the user once and
/// then dropped; persist only `hash`.
pub struct NewSecret {
    pub plaintext: String,
    pub hash: [u8; 32],
}

impl std::fmt::Debug for NewSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewSecret")
            .field("plaintext", &"<redacted>")
            .finish()
    }
}

pub fn generate_secret(kind: SecretKind) -> NewSecret {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    let plaintext = format!("{}{}", kind.prefix(), URL_SAFE_NO_PAD.encode(bytes));
    let hash = hash_secret(&plaintext);
    NewSecret { plaintext, hash }
}

pub fn hash_secret(plaintext: &str) -> [u8; 32] {
    Sha256::digest(plaintext.as_bytes()).into()
}

/// Returns the kind if `s` is syntactically a secret of a known kind.
pub fn parse_secret_kind(s: &str) -> Option<SecretKind> {
    [SecretKind::Pat, SecretKind::Rt, SecretKind::Cs]
        .into_iter()
        .find(|k| {
            s.strip_prefix(k.prefix()).is_some_and(|rest| {
                rest.len() == 43
                    && rest
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
        })
}

/// Constant-time comparison of a presented secret against a stored hash.
pub fn verify_secret(plaintext: &str, stored_hash: &[u8; 32]) -> bool {
    hash_secret(plaintext).ct_eq(stored_hash).into()
}

/// Personal access token metadata (the secret itself is never stored).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersonalAccessToken {
    pub id: PatId,
    pub tenant_id: TenantId,
    pub owner: Principal,
    pub name: String,
    pub scopes: Vec<String>,
    /// Restrict the token to acting within this org (and descendants).
    pub org_id: Option<OrgId>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl PersonalAccessToken {
    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        self.expires_at.is_some_and(|e| e <= now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_parse_verify() {
        let s = generate_secret(SecretKind::Pat);
        assert!(s.plaintext.starts_with("oaz_pat_"));
        assert_eq!(parse_secret_kind(&s.plaintext), Some(SecretKind::Pat));
        assert!(verify_secret(&s.plaintext, &s.hash));
        assert!(!verify_secret(
            &generate_secret(SecretKind::Pat).plaintext,
            &s.hash
        ));
        assert_eq!(parse_secret_kind("oaz_pat_short"), None);
        assert!(!format!("{s:?}").contains(&s.plaintext));
    }
}
