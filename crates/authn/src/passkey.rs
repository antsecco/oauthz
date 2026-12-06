//! Passkeys (WebAuthn) via `webauthn-rs`.
//!
//! The relying party is the host the user signs in on: each tenant/org
//! custom domain is its own RP, so a passkey created on `login.acme.com`
//! works there (and on its subdomains) but not on `auth.example.com`.
//! WebAuthn user handles are the user's zid UUID; ceremony state is
//! serializable so it can be kept server-side between the two requests.

use webauthn_rs::prelude::{AuthenticationResult, Webauthn, WebauthnBuilder};
pub use webauthn_rs::prelude::{
    CreationChallengeResponse, DiscoverableAuthentication, Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, RequestChallengeResponse, Url, Uuid,
};

#[derive(Debug, thiserror::Error)]
pub enum PasskeyError {
    #[error("invalid relying party configuration: {0}")]
    Config(String),
    #[error("webauthn ceremony failed: {0}")]
    Ceremony(String),
}

pub struct PasskeyService {
    webauthn: Webauthn,
}

/// Outcome of a successful authentication. If `needs_update`, persist the
/// passkey again after calling [`Passkey::update_credential`] (counter /
/// backup state changed).
pub struct LoginResult {
    pub credential_id: Vec<u8>,
    pub user_verified: bool,
    pub needs_update: bool,
    pub raw: AuthenticationResult,
}

impl From<AuthenticationResult> for LoginResult {
    fn from(r: AuthenticationResult) -> Self {
        Self { credential_id: r.cred_id().to_vec(), user_verified: r.user_verified(), needs_update: r.needs_update(), raw: r }
    }
}

fn cer(e: impl std::fmt::Display) -> PasskeyError {
    PasskeyError::Ceremony(e.to_string())
}

impl PasskeyService {
    /// `origin` is the full origin the login page is served from
    /// (e.g. `https://login.acme.com`); `rp_id` is normally its host.
    pub fn new(rp_id: &str, origin: &str, rp_name: &str) -> Result<Self, PasskeyError> {
        let origin = Url::parse(origin).map_err(|e| PasskeyError::Config(e.to_string()))?;
        let webauthn = WebauthnBuilder::new(rp_id, &origin)
            .map_err(|e| PasskeyError::Config(e.to_string()))?
            .rp_name(rp_name)
            .build()
            .map_err(|e| PasskeyError::Config(e.to_string()))?;
        Ok(Self { webauthn })
    }

    /// One RP ID for several origins (WebAuthn Related Origin Requests):
    /// `rp_id` is a host the passkeys bind to, `origin` the page's origin,
    /// which may be on another domain listed in `https://{rp_id}/.well-known/webauthn`.
    pub fn with_related_origin(rp_id: &str, origin: &str, rp_name: &str) -> Result<Self, PasskeyError> {
        let rp_origin = Url::parse(&format!("https://{rp_id}")).map_err(|e| PasskeyError::Config(e.to_string()))?;
        let origin = Url::parse(origin).map_err(|e| PasskeyError::Config(e.to_string()))?;
        let webauthn = WebauthnBuilder::new(rp_id, &rp_origin)
            .map_err(|e| PasskeyError::Config(e.to_string()))?
            .append_allowed_origin(&origin)
            .rp_name(rp_name)
            .build()
            .map_err(|e| PasskeyError::Config(e.to_string()))?;
        Ok(Self { webauthn })
    }

    pub fn start_registration(
        &self,
        user_handle: Uuid,
        user_name: &str,
        display_name: &str,
        existing: &[Passkey],
    ) -> Result<(CreationChallengeResponse, PasskeyRegistration), PasskeyError> {
        let exclude = (!existing.is_empty()).then(|| existing.iter().map(|p| p.cred_id().clone()).collect());
        let (ccr, state) = self.webauthn.start_passkey_registration(user_handle, user_name, display_name, exclude).map_err(cer)?;
        // Ask for a discoverable credential, so the usernameless "Sign in
        // with a passkey" works. Preferred, not required: security keys
        // without free slots still register (and work once identified).
        let mut v = serde_json::to_value(&ccr).map_err(|e| PasskeyError::Config(e.to_string()))?;
        if let Some(sel) = v.pointer_mut("/publicKey/authenticatorSelection").and_then(serde_json::Value::as_object_mut) {
            sel.insert("residentKey".into(), serde_json::json!("preferred"));
        }
        let ccr = serde_json::from_value(v).map_err(|e| PasskeyError::Config(e.to_string()))?;
        Ok((ccr, state))
    }

    pub fn finish_registration(&self, response: &RegisterPublicKeyCredential, state: &PasskeyRegistration) -> Result<Passkey, PasskeyError> {
        self.webauthn.finish_passkey_registration(response, state).map_err(cer)
    }

    /// Login when the user is already identified (e.g. typed their email).
    pub fn start_login(&self, passkeys: &[Passkey]) -> Result<(RequestChallengeResponse, PasskeyAuthentication), PasskeyError> {
        self.webauthn.start_passkey_authentication(passkeys).map_err(cer)
    }

    pub fn finish_login(&self, response: &PublicKeyCredential, state: &PasskeyAuthentication) -> Result<LoginResult, PasskeyError> {
        self.webauthn.finish_passkey_authentication(response, state).map(Into::into).map_err(cer)
    }

    /// Usernameless login (browser autofill / "Sign in with a passkey").
    pub fn start_discoverable(&self) -> Result<(RequestChallengeResponse, DiscoverableAuthentication), PasskeyError> {
        self.webauthn.start_discoverable_authentication().map_err(cer)
    }

    /// Returns the user handle and credential id from the response, so the
    /// caller can load that user's passkeys.
    pub fn identify<'a>(&self, response: &'a PublicKeyCredential) -> Result<(Uuid, &'a [u8]), PasskeyError> {
        self.webauthn.identify_discoverable_authentication(response).map_err(cer)
    }

    /// Completes a usernameless login. `passkey` is the stored passkey whose
    /// credential id [`Self::identify`] returned, belonging to that user.
    pub fn finish_discoverable(
        &self,
        response: &PublicKeyCredential,
        state: DiscoverableAuthentication,
        passkey: &Passkey,
    ) -> Result<LoginResult, PasskeyError> {
        self.webauthn.finish_discoverable_authentication_v2(response, state, passkey).map(Into::into).map_err(cer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_challenge_and_state_serialization() {
        let svc = PasskeyService::new("login.acme.com", "https://login.acme.com", "Acme").unwrap();
        let user = Uuid::now_v7();
        let (challenge, state) = svc.start_registration(user, "alice@acme.com", "Alice", &[]).unwrap();
        let json = serde_json::to_value(&challenge).unwrap();
        assert_eq!(json["publicKey"]["rp"]["id"], "login.acme.com");
        assert_eq!(json["publicKey"]["authenticatorSelection"]["userVerification"], "required");
        assert_eq!(json["publicKey"]["authenticatorSelection"]["residentKey"], "preferred", "discoverable, for usernameless sign-in");
        // Ceremony state round-trips (stored server-side between requests).
        let s = serde_json::to_string(&state).unwrap();
        let _: PasskeyRegistration = serde_json::from_str(&s).unwrap();

        let (_, d) = svc.start_discoverable().unwrap();
        let _: DiscoverableAuthentication = serde_json::from_str(&serde_json::to_string(&d).unwrap()).unwrap();
    }

    #[test]
    fn rp_must_match_origin() {
        assert!(PasskeyService::new("acme.com", "https://login.acme.com", "Acme").is_ok(), "parent domain RP");
        assert!(PasskeyService::new("evil.com", "https://login.acme.com", "Acme").is_err());
        assert!(PasskeyService::new("acme.com", "not a url", "Acme").is_err());
    }
}
