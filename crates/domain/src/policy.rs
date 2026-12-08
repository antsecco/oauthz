//! Org membership policies: requirements a session must satisfy to act in an
//! org context, inherited down the org tree (children may only tighten).

use std::net::IpAddr;

use ipnet::IpNet;
use oauthz_zid::IdpId;
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

/// How a user authenticated in a single step of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    Password,
    Passkey,
    Totp,
    EmailOtp,
    SmsOtp,
    MagicLink,
    RecoveryCode,
    /// Federated login through an external IdP (social or enterprise SSO).
    Federated,
}

impl AuthMethod {
    /// Does this method count as a second factor when combined with another?
    pub fn is_second_factor(self) -> bool {
        matches!(self, Self::Totp | Self::SmsOtp | Self::EmailOtp | Self::Passkey | Self::RecoveryCode)
    }

    /// Bit of this method in [`oauthz_logic::mfa`].
    pub fn mfa_bit(self) -> u16 {
        use oauthz_logic::mfa;
        match self {
            Self::Password => mfa::PASSWORD,
            Self::Passkey => mfa::PASSKEY,
            Self::Totp => mfa::TOTP,
            Self::EmailOtp | Self::MagicLink => mfa::EMAIL,
            Self::SmsOtp => mfa::SMS,
            Self::RecoveryCode => mfa::RECOVERY,
            Self::Federated => mfa::FEDERATED,
        }
    }

    /// Bit set of the methods in `events`.
    pub fn bits<'a>(events: impl IntoIterator<Item = &'a AuthEvent>) -> u16 {
        events.into_iter().fold(0, |acc, e| acc | e.method.mfa_bit())
    }

    /// RFC 8176 `amr` value.
    pub fn amr(self) -> &'static str {
        match self {
            Self::Password => "pwd",
            Self::Passkey => "hwk",
            Self::Totp => "otp",
            Self::EmailOtp | Self::MagicLink => "email",
            Self::SmsOtp => "sms",
            Self::RecoveryCode => "kba",
            Self::Federated => "fed",
        }
    }
}

/// One successful authentication step recorded on a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthEvent {
    pub method: AuthMethod,
    /// Set for [`AuthMethod::Federated`].
    pub idp_id: Option<IdpId>,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
}

/// What the policy engine knows about the session being evaluated.
#[derive(Debug, Clone)]
pub struct SessionContext<'a> {
    pub events: &'a [AuthEvent],
    pub email: Option<&'a str>,
    pub email_verified: bool,
    pub ip: Option<IpAddr>,
    pub now: OffsetDateTime,
}

/// Requirements for acting within an org. Allow-lists are `Option`s:
/// `None` means unrestricted, `Some(vec![])` means nothing is allowed (this
/// arises when a child's list does not overlap its parent's).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MembershipPolicy {
    /// Must have authenticated through an IdP (restricted to `sso_idps` if set).
    pub sso_required: bool,
    pub sso_idps: Option<Vec<IdpId>>,
    /// The qualifying authentication (SSO if required, else any) must be
    /// younger than this many seconds.
    pub max_auth_age_secs: Option<u64>,
    pub mfa_required: bool,
    /// At least one session event must use one of these methods.
    pub allowed_methods: Option<Vec<AuthMethod>>,
    /// The user's verified email must be in one of these domains.
    pub email_domains: Option<Vec<String>>,
    /// The request IP must be inside one of these networks.
    pub ip_allowlist: Option<Vec<IpNet>>,
    /// Automatically create a membership on first SSO login.
    pub jit_provisioning: bool,
}

/// A requirement that is not met, and how the login flow can satisfy it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "requirement", rename_all = "snake_case")]
pub enum Unmet {
    /// Step-up: authenticate through one of these IdPs (any if `None`).
    Sso { idps: Option<Vec<IdpId>> },
    /// Step-up: re-authenticate (through SSO if `sso`).
    Reauthenticate { max_age_secs: u64, sso: bool },
    /// Step-up: complete a second factor.
    Mfa,
    /// Step-up: authenticate with one of these methods.
    Method { allowed: Vec<AuthMethod> },
    /// Not recoverable in-flow.
    EmailDomain { allowed: Vec<String> },
    /// Not recoverable in-flow.
    IpNotAllowed,
}

impl Unmet {
    /// Whether the login flow can resolve this by asking the user to do something.
    pub fn is_step_up(&self) -> bool {
        !matches!(self, Unmet::EmailDomain { .. } | Unmet::IpNotAllowed)
    }
}

fn intersect<T: Clone>(a: &Option<Vec<T>>, b: &Option<Vec<T>>, eq: impl Fn(&T, &T) -> bool) -> Option<Vec<T>> {
    oauthz_logic::allow_list::tighten(a.as_deref(), b.as_deref(), eq)
}

/// CIDR blocks either nest or are disjoint, so the intersection of two
/// allow-lists is the smaller block of every nested pair.
fn intersect_nets(a: &Option<Vec<IpNet>>, b: &Option<Vec<IpNet>>) -> Option<Vec<IpNet>> {
    match (a, b) {
        (None, x) | (x, None) => x.clone(),
        (Some(a), Some(b)) => {
            let mut out: Vec<IpNet> = Vec::new();
            for p in a {
                for c in b {
                    let n = if p.contains(c) {
                        Some(*c)
                    } else if c.contains(p) {
                        Some(*p)
                    } else {
                        None
                    };
                    if let Some(n) = n.filter(|n| !out.contains(n)) {
                        out.push(n);
                    }
                }
            }
            Some(out)
        }
    }
}

impl MembershipPolicy {
    /// Combines a parent's (effective) policy with a child's own policy.
    /// The result is at least as strict as both.
    pub fn tighten(&self, child: &MembershipPolicy) -> MembershipPolicy {
        MembershipPolicy {
            sso_required: self.sso_required || child.sso_required,
            sso_idps: intersect(&self.sso_idps, &child.sso_idps, |a, b| a == b),
            max_auth_age_secs: oauthz_logic::allow_list::min_bound(self.max_auth_age_secs, child.max_auth_age_secs),
            mfa_required: self.mfa_required || child.mfa_required,
            allowed_methods: intersect(&self.allowed_methods, &child.allowed_methods, |a, b| a == b),
            email_domains: intersect(&self.email_domains, &child.email_domains, |a, b| a.eq_ignore_ascii_case(b)),
            ip_allowlist: intersect_nets(&self.ip_allowlist, &child.ip_allowlist),
            // JIT is a convenience, not a restriction: the child decides.
            jit_provisioning: child.jit_provisioning,
        }
    }

    /// Effective policy from a root→leaf chain of org policies.
    pub fn effective<'a>(chain: impl IntoIterator<Item = &'a MembershipPolicy>) -> MembershipPolicy {
        let mut iter = chain.into_iter();
        let Some(first) = iter.next() else {
            return MembershipPolicy::default();
        };
        iter.fold(first.clone(), |acc, p| acc.tighten(p))
    }

    /// No requirement at all (the default).
    pub fn is_unrestricted(&self) -> bool {
        !self.sso_required
            && self.max_auth_age_secs.is_none()
            && !self.mfa_required
            && self.allowed_methods.is_none()
            && self.email_domains.is_none()
            && self.ip_allowlist.is_none()
    }

    /// Evaluates the policy. Returns every unmet requirement (empty = allowed).
    pub fn evaluate(&self, ctx: &SessionContext<'_>) -> Vec<Unmet> {
        let mut unmet = Vec::new();

        // Hard requirements.
        if let Some(nets) = &self.ip_allowlist
            && !ctx.ip.is_some_and(|ip| nets.iter().any(|n| n.contains(&ip)))
        {
            unmet.push(Unmet::IpNotAllowed);
        }
        if let Some(domains) = &self.email_domains {
            let ok = ctx.email_verified
                && ctx.email.and_then(|e| e.rsplit_once('@')).is_some_and(|(_, d)| domains.iter().any(|allowed| allowed.eq_ignore_ascii_case(d)));
            if !ok {
                unmet.push(Unmet::EmailDomain { allowed: domains.clone() });
            }
        }

        // Step-up requirements.
        let max_age = self.max_auth_age_secs.map(|s| Duration::seconds(s.min(i64::MAX as u64) as i64));
        let fresh = |e: &AuthEvent| max_age.is_none_or(|m| ctx.now - e.at <= m);

        if self.sso_required {
            let qualifies =
                |e: &AuthEvent| e.method == AuthMethod::Federated && self.sso_idps.as_ref().is_none_or(|ids| e.idp_id.is_some_and(|i| ids.contains(&i)));
            if !ctx.events.iter().any(qualifies) {
                unmet.push(Unmet::Sso { idps: self.sso_idps.clone() });
            } else if !ctx.events.iter().any(|e| qualifies(e) && fresh(e)) {
                unmet.push(Unmet::Reauthenticate { max_age_secs: self.max_auth_age_secs.unwrap_or(0), sso: true });
            }
        } else if let Some(secs) = self.max_auth_age_secs
            && !ctx.events.iter().any(fresh)
        {
            unmet.push(Unmet::Reauthenticate { max_age_secs: secs, sso: false });
        }

        // MFA: a phishing-resistant method, or two distinct methods including
        // a second factor (proven in oauthz_logic::mfa).
        if self.mfa_required && !oauthz_logic::mfa::satisfied(AuthMethod::bits(ctx.events)) {
            unmet.push(Unmet::Mfa);
        }

        if let Some(allowed) = &self.allowed_methods
            && !ctx.events.iter().any(|e| allowed.contains(&e.method))
        {
            unmet.push(Unmet::Method { allowed: allowed.clone() });
        }

        unmet
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oauthz_zid::{Region, TypedZid};

    fn idp() -> IdpId {
        TypedZid::generate_in(Region::new("t").unwrap())
    }
    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }
    fn ev(method: AuthMethod, idp_id: Option<IdpId>, ago_secs: i64) -> AuthEvent {
        AuthEvent { method, idp_id, at: now() - Duration::seconds(ago_secs) }
    }
    fn ctx(events: &[AuthEvent]) -> SessionContext<'_> {
        SessionContext { events, email: Some("a@acme.com"), email_verified: true, ip: Some("10.0.0.5".parse().unwrap()), now: now() }
    }

    #[test]
    fn empty_policy_allows() {
        assert!(MembershipPolicy::default().evaluate(&ctx(&[ev(AuthMethod::Password, None, 10)])).is_empty());
    }

    #[test]
    fn sso_and_freshness() {
        let okta = idp();
        let p = MembershipPolicy { sso_required: true, sso_idps: Some(vec![okta]), max_auth_age_secs: Some(3600), ..Default::default() };

        assert_eq!(p.evaluate(&ctx(&[ev(AuthMethod::Password, None, 10)])), vec![Unmet::Sso { idps: Some(vec![okta]) }]);
        assert_eq!(p.evaluate(&ctx(&[ev(AuthMethod::Federated, Some(idp()), 10)])), vec![Unmet::Sso { idps: Some(vec![okta]) }]);
        assert_eq!(p.evaluate(&ctx(&[ev(AuthMethod::Federated, Some(okta), 7200)])), vec![Unmet::Reauthenticate { max_age_secs: 3600, sso: true }]);
        assert!(p.evaluate(&ctx(&[ev(AuthMethod::Federated, Some(okta), 60)])).is_empty());
    }

    #[test]
    fn freshness_and_methods_without_sso() {
        let p = MembershipPolicy { max_auth_age_secs: Some(3600), ..Default::default() };
        assert_eq!(p.evaluate(&ctx(&[ev(AuthMethod::Password, None, 7200)])), vec![Unmet::Reauthenticate { max_age_secs: 3600, sso: false }]);
        assert!(p.evaluate(&ctx(&[ev(AuthMethod::Password, None, 60)])).is_empty());
        let p = MembershipPolicy { allowed_methods: Some(vec![AuthMethod::Passkey]), ..Default::default() };
        assert_eq!(p.evaluate(&ctx(&[ev(AuthMethod::Password, None, 1)])), vec![Unmet::Method { allowed: vec![AuthMethod::Passkey] }]);
        assert!(p.evaluate(&ctx(&[ev(AuthMethod::Passkey, None, 1)])).is_empty());
    }

    #[test]
    fn mfa() {
        let p = MembershipPolicy { mfa_required: true, ..Default::default() };
        assert_eq!(p.evaluate(&ctx(&[ev(AuthMethod::Password, None, 1)])), vec![Unmet::Mfa]);
        assert!(p.evaluate(&ctx(&[ev(AuthMethod::Password, None, 2), ev(AuthMethod::Totp, None, 1)])).is_empty());
        assert!(p.evaluate(&ctx(&[ev(AuthMethod::Passkey, None, 1)])).is_empty());
    }

    #[test]
    fn hard_requirements() {
        let p = MembershipPolicy {
            email_domains: Some(vec!["other.com".into()]),
            ip_allowlist: Some(vec!["192.168.0.0/16".parse().unwrap()]),
            ..Default::default()
        };
        let unmet = p.evaluate(&ctx(&[ev(AuthMethod::Password, None, 1)]));
        assert_eq!(unmet.len(), 2);
        assert!(unmet.iter().all(|u| !u.is_step_up()));
        // A verified address in an allowed domain (any case) meets the rule.
        let p = MembershipPolicy { email_domains: Some(vec!["ACME.com".into()]), ..Default::default() };
        assert!(p.evaluate(&ctx(&[ev(AuthMethod::Password, None, 1)])).is_empty());
    }

    #[test]
    fn inheritance_tightens() {
        let a = idp();
        let b = idp();
        let parent = MembershipPolicy {
            sso_required: true,
            sso_idps: Some(vec![a, b]),
            max_auth_age_secs: Some(86400),
            ip_allowlist: Some(vec!["10.0.0.0/8".parse().unwrap()]),
            ..Default::default()
        };
        let child = MembershipPolicy {
            sso_idps: Some(vec![b]),
            max_auth_age_secs: Some(3600),
            mfa_required: true,
            ip_allowlist: Some(vec!["10.1.0.0/16".parse().unwrap(), "172.16.0.0/12".parse().unwrap()]),
            ..Default::default()
        };
        assert_eq!(MembershipPolicy::effective(Vec::new()), MembershipPolicy::default(), "no orgs, no requirements");
        // The narrower block wins whichever side holds it.
        let wide = MembershipPolicy { ip_allowlist: Some(vec!["10.0.0.0/8".parse().unwrap()]), ..Default::default() };
        let narrow = MembershipPolicy { ip_allowlist: Some(vec!["10.2.0.0/16".parse().unwrap()]), ..Default::default() };
        assert_eq!(narrow.tighten(&wide).ip_allowlist, narrow.ip_allowlist);
        let eff = MembershipPolicy::effective(vec![&parent, &child]);
        assert!(eff.sso_required && eff.mfa_required);
        assert_eq!(eff.sso_idps, Some(vec![b]));
        assert_eq!(eff.max_auth_age_secs, Some(3600));
        assert_eq!(eff.ip_allowlist, Some(vec!["10.1.0.0/16".parse::<IpNet>().unwrap()]));
        // A child cannot loosen: an empty child policy inherits everything.
        assert_eq!(MembershipPolicy::effective([&parent, &MembershipPolicy::default()]), parent);
        // Disjoint allow-lists deny everything rather than lifting the restriction.
        let disjoint = MembershipPolicy { email_domains: Some(vec!["b.com".into()]), ..Default::default() };
        let base = MembershipPolicy { email_domains: Some(vec!["acme.com".into()]), ..Default::default() };
        let eff = MembershipPolicy::effective([&base, &disjoint]);
        assert_eq!(eff.email_domains, Some(vec![]));
        assert!(!eff.evaluate(&ctx(&[ev(AuthMethod::Password, None, 1)])).is_empty());
    }

    #[test]
    fn allowed_methods_intersect() {
        let parent = MembershipPolicy { allowed_methods: Some(vec![AuthMethod::Password, AuthMethod::Federated]), ..Default::default() };
        let child = MembershipPolicy { allowed_methods: Some(vec![AuthMethod::Federated]), ..Default::default() };
        assert_eq!(parent.tighten(&child).allowed_methods, Some(vec![AuthMethod::Federated]));
    }

    #[test]
    fn method_bits_and_amr() {
        use oauthz_logic::mfa;
        let all = [
            (AuthMethod::Password, mfa::PASSWORD, "pwd"),
            (AuthMethod::Passkey, mfa::PASSKEY, "hwk"),
            (AuthMethod::Totp, mfa::TOTP, "otp"),
            (AuthMethod::EmailOtp, mfa::EMAIL, "email"),
            (AuthMethod::MagicLink, mfa::EMAIL, "email"),
            (AuthMethod::SmsOtp, mfa::SMS, "sms"),
            (AuthMethod::RecoveryCode, mfa::RECOVERY, "kba"),
            (AuthMethod::Federated, mfa::FEDERATED, "fed"),
        ];
        for (m, bit, amr) in all {
            assert_eq!((m.mfa_bit(), m.amr()), (bit, amr), "{m:?}");
        }
    }
}
