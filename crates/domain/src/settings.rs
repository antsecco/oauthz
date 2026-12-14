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
    Enrolled,
    /// Everyone must complete MFA; users without a factor enroll TOTP
    /// during sign-in.
    #[default]
    Required,
}

/// What to do with a sign-in whose risk score reaches the threshold.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskAction {
    /// Nothing beyond the usual factors.
    #[default]
    Allow,
    /// Ask for a second factor even where it would not be asked otherwise.
    Mfa,
    /// Refuse the sign-in.
    Block,
}

impl RiskAction {
    pub fn logic(self) -> oauthz_logic::risk::Action {
        match self {
            RiskAction::Allow => oauthz_logic::risk::Action::Allow,
            RiskAction::Mfa => oauthz_logic::risk::Action::Mfa,
            RiskAction::Block => oauthz_logic::risk::Action::Block,
        }
    }
}

/// Sign-in risk signals (`oauthz_logic::risk`): known devices, new
/// networks and recent failures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RiskSettings {
    /// Email users when they sign in from a device they have not used
    /// before (not on their first sign-in).
    pub notify_new_device: bool,
    /// What a sign-in scoring `threshold` or more requires.
    pub action: RiskAction,
    /// The score (1–100) from which `action` applies.
    pub threshold: u8,
}

impl Default for RiskSettings {
    fn default() -> Self {
        Self { notify_new_device: false, action: RiskAction::Allow, threshold: 60 }
    }
}

/// How a user is asked to approve a backchannel authentication request
/// (OpenID CIBA). Every request is also recorded as a
/// `user.ciba_requested` audit event, which Actions can deliver to a
/// webhook (for example a push notification service).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CibaNotify {
    /// An email with the approval link, to the user's verified address.
    #[default]
    Email,
    /// A text message with the approval link, to the user's verified phone.
    Sms,
    /// Only the audit event: the tenant delivers it with Actions.
    Actions,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CibaSettings {
    pub notify: CibaNotify,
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
            email_otp: false,
            magic_link: false,
            sms_otp: false,
            totp: true,
            recovery_codes: true,
            mfa: MfaMode::Required,
            registration: false,
            captcha: false,
        }
    }
}

/// An `authorization_details` type the tenant's clients may request (Rich
/// Authorization Requests, RFC 9396). The type says what a detail means; the
/// lists bound what a detail of the type may contain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationDetailType {
    /// The value of a detail's `type` (a short name or a URI).
    #[serde(rename = "type")]
    pub kind: String,
    /// What a detail of this type lets the client do: shown to the user
    /// when they are asked to consent.
    pub description: String,
    /// The `actions` a detail may list; empty: any.
    #[serde(default)]
    pub actions: Vec<String>,
    /// The `locations` a detail may list; empty: any.
    #[serde(default)]
    pub locations: Vec<String>,
    /// Members beyond the common ones (RFC 9396 §2.2) a detail may hold.
    #[serde(default)]
    pub fields: Vec<String>,
}

/// The members every detail may hold (RFC 9396 §2, §2.2).
pub const COMMON_DETAIL_FIELDS: [&str; 6] = ["type", "locations", "actions", "datatypes", "identifier", "privileges"];
/// The most `authorization_details` types a tenant may declare.
pub const MAX_DETAIL_TYPES: usize = 32;
/// The most entries of a type's `actions`, `locations` or `fields`.
const MAX_DETAIL_LIST: usize = 64;

/// A detail type name, action, location or field name: 1–200 visible ASCII
/// characters (URIs included).
pub fn valid_detail_type(s: &str) -> bool {
    (1..=200).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
}

impl AuthorizationDetailType {
    fn validate(&self) -> Result<(), String> {
        let k = &self.kind;
        if !valid_detail_type(k) {
            return Err(format!("authorization_details_types: {k:?} is not a valid type name"));
        }
        if self.description.trim().is_empty() || self.description.len() > 500 {
            return Err(format!("authorization_details_types: {k}: description must be 1-500 characters"));
        }
        for (name, list) in [("actions", &self.actions), ("locations", &self.locations), ("fields", &self.fields)] {
            if list.len() > MAX_DETAIL_LIST {
                return Err(format!("authorization_details_types: {k}: at most {MAX_DETAIL_LIST} {name}"));
            }
            if let Some(bad) = list.iter().find(|v| !valid_detail_type(v)) {
                return Err(format!("authorization_details_types: {k}: {name} entry {bad:?} is not valid"));
            }
        }
        if let Some(f) = self.fields.iter().find(|f| COMMON_DETAIL_FIELDS.contains(&f.as_str())) {
            return Err(format!("authorization_details_types: {k}: {f} is a common field, not an extra one"));
        }
        Ok(())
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
    /// Sign-in risk signals and what they require.
    pub risk: RiskSettings,
    /// The `authorization_details` types clients may request (RFC 9396).
    pub authorization_details_types: Vec<AuthorizationDetailType>,
    /// Backchannel authentication (OpenID CIBA).
    pub ciba: CibaSettings,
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
            risk: RiskSettings::default(),
            authorization_details_types: Vec::new(),
            ciba: CibaSettings::default(),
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
        if !(1..=100).contains(&self.risk.threshold) {
            return Err("risk.threshold must be within 1..=100".into());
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
        if self.authorization_details_types.len() > MAX_DETAIL_TYPES {
            return Err(format!("authorization_details_types: at most {MAX_DETAIL_TYPES} types"));
        }
        for (i, d) in self.authorization_details_types.iter().enumerate() {
            d.validate()?;
            if self.authorization_details_types[..i].iter().any(|o| o.kind == d.kind) {
                return Err(format!("authorization_details_types: {} is declared twice", d.kind));
            }
        }
        Ok(())
    }

    /// The declared detail type named `kind`.
    pub fn detail_type(&self, kind: &str) -> Option<&AuthorizationDetailType> {
        self.authorization_details_types.iter().find(|d| d.kind == kind)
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
        let cases: [(Change, &str); 10] = [
            (|s| s.risk.threshold = 0, "risk.threshold"),
            (|s| s.risk.threshold = 101, "risk.threshold"),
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
        // Risk actions map onto the logic crate's.
        use oauthz_logic::risk::Action;
        let actions: Vec<Action> = [RiskAction::Allow, RiskAction::Mfa, RiskAction::Block].into_iter().map(RiskAction::logic).collect();
        assert_eq!(actions, [Action::Allow, Action::Mfa, Action::Block]);
        let r: RiskSettings = serde_json::from_str(r#"{"action":"block","threshold":70}"#).unwrap();
        assert_eq!(r, RiskSettings { notify_new_device: false, action: RiskAction::Block, threshold: 70 });
        // CIBA notifications default to email.
        assert_eq!(TenantSettings::default().ciba.notify, CibaNotify::Email);
        let c: CibaSettings = serde_json::from_str(r#"{"notify":"actions"}"#).unwrap();
        assert_eq!(c.notify, CibaNotify::Actions);
        assert!(serde_json::from_str::<CibaSettings>(r#"{"notify":"pigeon"}"#).is_err());
    }

    #[test]
    fn authorization_detail_types() {
        let payment = || AuthorizationDetailType {
            kind: "payment_initiation".into(),
            description: "Initiate payments".into(),
            actions: vec!["initiate".into(), "status".into()],
            locations: vec!["https://pay.example.com".into()],
            fields: vec!["instructedAmount".into()],
        };
        let mut s = TenantSettings { authorization_details_types: vec![payment()], ..Default::default() };
        assert_eq!(s.validate(), Ok(()));
        assert_eq!(s.detail_type("payment_initiation"), Some(&payment()));
        assert_eq!(s.detail_type("other"), None);
        // `type` on the wire; the lists default to empty.
        let d: AuthorizationDetailType = serde_json::from_str(r#"{"type":"t","description":"d"}"#).unwrap();
        assert_eq!((d.kind.as_str(), d.actions.len(), d.locations.len(), d.fields.len()), ("t", 0, 0, 0));
        assert_eq!(serde_json::to_value(&d).unwrap()["type"], "t");
        assert!(valid_detail_type("https://example.com/rar/payment"));
        for bad in ["", "has space", "\u{e9}t\u{e9}", &"x".repeat(201)] {
            assert!(!valid_detail_type(bad), "{bad}");
        }
        type Change = fn(&mut AuthorizationDetailType);
        let cases: [(Change, &str); 6] = [
            (|d| d.kind = "two words".into(), "is not a valid type name"),
            (|d| d.description = " ".into(), "description must be"),
            (|d| d.description = "x".repeat(501), "description must be"),
            (|d| d.actions = vec!["x".into(); 65], "at most 64 actions"),
            (|d| d.locations = vec!["bad location".into()], "locations entry"),
            (|d| d.fields = vec!["identifier".into()], "identifier is a common field"),
        ];
        for (change, msg) in cases {
            let mut d = payment();
            change(&mut d);
            s.authorization_details_types = vec![d];
            let e = s.validate().unwrap_err();
            assert!(e.starts_with("authorization_details_types") && e.contains(msg), "{msg}: {e}");
        }
        s.authorization_details_types = vec![payment(), payment()];
        assert_eq!(s.validate().unwrap_err(), "authorization_details_types: payment_initiation is declared twice");
        s.authorization_details_types = (0..33).map(|i| AuthorizationDetailType { kind: format!("t{i}"), ..payment() }).collect();
        assert_eq!(s.validate().unwrap_err(), "authorization_details_types: at most 32 types");
    }
}
