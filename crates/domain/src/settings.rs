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
    /// Email sign-in codes also carry a sign-in link, which completes the
    /// step when opened in the browser that started the sign-in.
    pub magic_link: bool,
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
            magic_link: true,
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
    /// End a browser session after this long without use (None: only the
    /// absolute lifetime applies).
    pub session_idle_timeout_secs: Option<i64>,
    /// Lifetime of access tokens.
    pub access_token_ttl_secs: i64,
    /// Lifetime of ID tokens.
    pub id_token_ttl_secs: i64,
    /// Lifetime of refresh tokens (each rotation issues a new one).
    pub refresh_token_ttl_secs: i64,
    /// Delete audit events older than this (None: keep forever).
    pub audit_retention_days: Option<u32>,
    /// Origins allowed to call the API from browsers (CORS) with bearer tokens.
    pub cors_origins: Vec<String>,
    /// One passkey RP ID for all of the tenant's hosts (the tenant's own
    /// host or a verified domain). None: passkeys bind to the host they were
    /// created on. Changing it makes existing passkeys unusable.
    pub passkey_rp_id: Option<String>,
    /// Minimum password length (8–128).
    pub password_min_length: u32,
    /// Refuse passwords found in public breach corpora (Have I Been Pwned,
    /// k-anonymity range queries: the password never leaves the server).
    pub password_check_breached: bool,
}

pub const MIN_SESSION_TTL: i64 = 300;
pub const MAX_SESSION_TTL: i64 = 90 * 24 * 3600;

impl Default for TenantSettings {
    fn default() -> Self {
        Self {
            login: LoginSettings::default(),
            session_ttl_secs: 14 * 24 * 3600,
            session_idle_timeout_secs: None,
            access_token_ttl_secs: 900,
            id_token_ttl_secs: 3600,
            refresh_token_ttl_secs: 30 * 24 * 3600,
            audit_retention_days: None,
            cors_origins: Vec::new(),
            passkey_rp_id: None,
            password_min_length: 8,
            password_check_breached: false,
        }
    }
}

impl TenantSettings {
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_SESSION_TTL..=MAX_SESSION_TTL).contains(&self.session_ttl_secs) {
            return Err(format!("session_ttl_secs must be within {MIN_SESSION_TTL}..={MAX_SESSION_TTL}"));
        }
        if let Some(idle) = self.session_idle_timeout_secs
            && !(MIN_SESSION_TTL..=self.session_ttl_secs).contains(&idle)
        {
            return Err(format!("session_idle_timeout_secs must be within {MIN_SESSION_TTL}..=session_ttl_secs"));
        }
        if !(60..=24 * 3600).contains(&self.access_token_ttl_secs) {
            return Err("access_token_ttl_secs must be within 60..=86400".into());
        }
        if !(60..=24 * 3600).contains(&self.id_token_ttl_secs) {
            return Err("id_token_ttl_secs must be within 60..=86400".into());
        }
        if !(300..=365 * 24 * 3600).contains(&self.refresh_token_ttl_secs) {
            return Err("refresh_token_ttl_secs must be within 300..=31536000".into());
        }
        if !(8..=128).contains(&self.password_min_length) {
            return Err("password_min_length must be within 8..=128".into());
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
            let ok = (o.starts_with("https://") || o.starts_with("http://")) && !o[o.find("//").unwrap_or(0) + 2..].contains('/');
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
        type Change = fn(&mut TenantSettings);
        let cases: [(Change, &str); 8] = [
            (|s| s.session_ttl_secs = 0, "session_ttl_secs"),
            (|s| s.session_idle_timeout_secs = Some(s.session_ttl_secs + 1), "session_idle_timeout_secs"),
            (|s| s.access_token_ttl_secs = 59, "access_token_ttl_secs"),
            (|s| s.id_token_ttl_secs = 86_401, "id_token_ttl_secs"),
            (|s| s.refresh_token_ttl_secs = 299, "refresh_token_ttl_secs"),
            (|s| s.password_min_length = 7, "password_min_length"),
            (|s| s.audit_retention_days = Some(0), "audit_retention_days"),
            (
                |s| {
                    s.login.mfa = MfaMode::Required;
                    s.login.totp = false;
                    s.login.passkey = false;
                },
                "mfa=required",
            ),
        ];
        for (change, field) in cases {
            let mut bad = s.clone();
            change(&mut bad);
            let e = bad.validate().unwrap_err();
            assert!(e.starts_with(field), "{field}: {e}");
        }
        let mut good = s.clone();
        good.session_idle_timeout_secs = Some(good.session_ttl_secs);
        good.cors_origins = vec!["https://a.com".into(), "http://localhost:5173".into()];
        assert_eq!(good.validate(), Ok(()));
    }
}
