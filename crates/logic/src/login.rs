//! Which stage a login flow is in. [REQ-LOGIN-010] [REQ-STEP-001]
//!
//! The flow completes only when a user is identified, multi-factor
//! requirements are met and no organization requirement is outstanding.

use crate::mfa;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts {
    /// A first factor identified the user (or this is a step-up of a session).
    pub identified: bool,
    /// Tenant or org policy demands MFA.
    pub mfa_required: bool,
    /// Methods completed (bits from [`crate::mfa`]).
    pub methods: u16,
    /// An org requirement that no further step can satisfy (IP, email domain).
    pub policy_fatal: bool,
    /// An org requirement a further step can satisfy (SSO, fresh login, method).
    pub policy_step_up: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Ask for a first factor (password, passkey, one-time code, IdP).
    Identify,
    /// Ask for another factor (MFA or an org step-up requirement).
    StepUp,
    /// Stop: the user cannot satisfy the requirements.
    Denied,
    /// Create or extend the session and finish.
    Complete,
}

pub fn stage(f: Facts) -> Stage {
    if !f.identified {
        Stage::Identify
    } else if f.policy_fatal {
        Stage::Denied
    } else if (f.mfa_required && !mfa::satisfied(f.methods)) || f.policy_step_up {
        Stage::StepUp
    } else {
        Stage::Complete
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unidentified_flows_ask_for_a_first_factor() {
        let f = Facts { identified: false, mfa_required: true, methods: 0, policy_fatal: true, policy_step_up: true };
        assert_eq!(stage(f), Stage::Identify, "nothing else matters before a first factor");
        assert_eq!(stage(Facts { identified: true, ..f }), Stage::Denied);
    }

    #[test]
    fn identified_flows_step_up_until_satisfied() {
        let f = Facts { identified: true, mfa_required: true, methods: 0, policy_fatal: false, policy_step_up: false };
        assert_eq!(stage(f), Stage::StepUp, "MFA required and not done");
        assert_eq!(stage(Facts { mfa_required: false, policy_step_up: true, ..f }), Stage::StepUp, "an org requirement left");
        assert_eq!(stage(Facts { mfa_required: false, ..f }), Stage::Complete);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn completes_only_when_satisfied() {
        let f = Facts { identified: kani::any(), mfa_required: kani::any(), methods: kani::any(), policy_fatal: kani::any(), policy_step_up: kani::any() };
        if stage(f) == Stage::Complete {
            assert!(f.identified);
            assert!(!f.policy_fatal && !f.policy_step_up);
            assert!(!f.mfa_required || mfa::satisfied(f.methods));
        }
        if f.policy_fatal && f.identified {
            assert!(stage(f) == Stage::Denied);
        }
    }
}
