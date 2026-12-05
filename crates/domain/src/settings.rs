//! Per-tenant settings (`tenants.settings`): which sign-in methods are
//! offered, MFA, self-registration, session lifetime and audit retention.
//! Secrets (SMTP passwords, CAPTCHA secrets, …) are not stored here but in
//! sealed provider configurations.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MfaMode {
    /// Never ask for a second factor (orgs may still require one).
    Off,
    /// Users who enrolled a second factor must use it.
    #[default]
    Enrolled,
    /// Everyone must complete MFA; users without a factor enroll TOTP
    /// during sign-in.
    Required,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LoginSettings {
    pub password: bool,
    pub passkey: bool,
    pub email_otp: bool,
    pub sms_otp: bool,
    pub totp: bool,
    pub recovery_codes: bool,
    pub mfa: MfaMode,
    /// Anyone may create an account on the hosted login page.
    pub registration: bool,
    /// Require a CAPTCHA (if a provider is configured) for password and
    /// one-time-code sign-in and for registration.
    pub captcha: bool,
}

impl Default for LoginSettings {
    fn default() -> Self {
        Self {
            password: true,
            passkey: true,
            email_otp: true,
            sms_otp: false,
            totp: true,
            recovery_codes: true,
            mfa: MfaMode::Enrolled,
            registration: false,
            captcha: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TenantSettings {
    pub login: LoginSettings,
    /// Browser session lifetime.
    pub session_ttl_secs: i64,
    /// Delete audit events older than this (None: keep forever).
    pub audit_retention_days: Option<u32>,
    /// Origins allowed to call the API from browsers (CORS) with bearer tokens.
    pub cors_origins: Vec<String>,
}

pub const MIN_SESSION_TTL: i64 = 300;
pub const MAX_SESSION_TTL: i64 = 90 * 24 * 3600;

impl Default for TenantSettings {
    fn default() -> Self {
        Self {
            login: LoginSettings::default(),
            session_ttl_secs: 14 * 24 * 3600,
            audit_retention_days: None,
            cors_origins: Vec::new(),
        }
    }
}

impl TenantSettings {
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_SESSION_TTL..=MAX_SESSION_TTL).contains(&self.session_ttl_secs) {
            return Err(format!("session_ttl_secs must be within {MIN_SESSION_TTL}..={MAX_SESSION_TTL}"));
        }
        if self.audit_retention_days == Some(0) {
            return Err("audit_retention_days must be at least 1".into());
        }
        let l = &self.login;
        if !(l.password || l.passkey || l.email_otp || l.sms_otp) {
            return Err("at least one first-factor sign-in method must be enabled".into());
        }
        if l.mfa == MfaMode::Required && !l.totp && !l.passkey {
            return Err("mfa=required needs TOTP or passkeys enabled (for enrollment)".into());
        }
        for o in &self.cors_origins {
            let ok = (o.starts_with("https://") || o.starts_with("http://"))
                && !o[o.find("//").unwrap_or(0) + 2..].contains('/');
            if !ok {
                return Err(format!("cors origin {o:?} must be scheme://host[:port]"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_validation() {
        let s: TenantSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(s, TenantSettings::default());
        assert!(s.validate().is_ok());
        let mut bad = s.clone();
        bad.login = LoginSettings { password: false, passkey: false, email_otp: false, sms_otp: false, ..Default::default() };
        assert!(bad.validate().is_err());
        let mut bad = s.clone();
        bad.cors_origins = vec!["https://a.com/path".into()];
        assert!(bad.validate().is_err());
    }
}
