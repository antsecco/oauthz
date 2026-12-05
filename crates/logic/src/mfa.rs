//! Multi-factor sufficiency over a set of authentication methods.
//! [REQ-MFA-001] [REQ-POL-006]
//!
//! Methods are bits so the decision is a total function over a tiny finite
//! domain that Kani checks exhaustively.

pub const PASSWORD: u16 = 1 << 0;
pub const PASSKEY: u16 = 1 << 1;
pub const TOTP: u16 = 1 << 2;
/// Email one-time code and magic link: both prove control of the mailbox,
/// so they are one factor.
pub const EMAIL: u16 = 1 << 3;
pub const SMS: u16 = 1 << 4;
pub const RECOVERY: u16 = 1 << 5;
pub const FEDERATED: u16 = 1 << 6;

pub const ALL: u16 = PASSWORD | PASSKEY | TOTP | EMAIL | SMS | RECOVERY | FEDERATED;

/// Methods that count as a second factor next to another one.
pub const SECOND_FACTORS: u16 = PASSKEY | TOTP | EMAIL | SMS | RECOVERY;

/// Phishing-resistant methods satisfy MFA on their own (user-verifying
/// passkeys combine possession and inherence).
pub const PHISHING_RESISTANT: u16 = PASSKEY;

/// Is the set of completed methods multi-factor?
/// A phishing-resistant method, or at least two distinct methods of which
/// at least one is a second factor.
pub fn satisfied(methods: u16) -> bool {
    let m = methods & ALL;
    m & PHISHING_RESISTANT != 0 || (m.count_ones() >= 2 && m & SECOND_FACTORS != 0)
}

/// Methods that would complete MFA if added to `methods` (what the login
/// flow offers as the next step). Empty when already satisfied.
pub fn completing(methods: u16, available: u16) -> u16 {
    if satisfied(methods) {
        return 0;
    }
    let mut out = 0;
    let mut bit = 1u16;
    while bit & ALL != 0 {
        if available & bit != 0 && methods & bit == 0 && satisfied(methods | bit) {
            out |= bit;
        }
        bit <<= 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decisions() {
        assert!(!satisfied(0));
        assert!(!satisfied(PASSWORD));
        assert!(satisfied(PASSKEY));
        assert!(satisfied(PASSWORD | TOTP));
        assert!(satisfied(FEDERATED | SMS));
        assert!(!satisfied(PASSWORD | FEDERATED));
        assert!(!satisfied(TOTP));
        assert_eq!(completing(PASSWORD, ALL), SECOND_FACTORS);
        assert_eq!(completing(PASSWORD, TOTP | PASSWORD), TOTP);
        assert_eq!(completing(PASSKEY, ALL), 0);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Monotone: completing more steps never loses MFA; a single
    /// non-phishing-resistant method is never enough; offered methods
    /// complete MFA and are new and available.
    #[kani::proof]
    fn sufficiency() {
        let a: u16 = kani::any();
        let b: u16 = kani::any();
        if satisfied(a) {
            assert!(satisfied(a | b));
        }
        let single = a & ALL;
        if single.count_ones() == 1 && single & PHISHING_RESISTANT == 0 {
            assert!(!satisfied(a));
        }
        // Without any second factor, MFA is never satisfied.
        if a & SECOND_FACTORS == 0 {
            assert!(!satisfied(a));
        }
    }

    #[kani::proof]
    #[kani::unwind(9)]
    fn completing_is_sound() {
        let have: u16 = kani::any();
        let avail: u16 = kani::any();
        let c = completing(have, avail);
        assert!(c & !avail == 0);
        assert!(c & have == 0);
        assert!(c & !ALL == 0);
        if satisfied(have) {
            assert!(c == 0);
        }
        let bit: u16 = kani::any();
        kani::assume(bit.count_ones() == 1 && c & bit != 0);
        assert!(satisfied(have | bit));
    }
}
