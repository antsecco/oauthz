//! Sign-in risk: a score from a few signals, and what the tenant's policy
//! makes of it. [REQ-RISK-001, REQ-RISK-002]
//!
//! The signals are deliberately coarse and computed by the caller:
//! * a device the user has not signed in from before (the device cookie),
//! * a network (IPv4 /24, IPv6 /48) none of the user's known devices used,
//! * failed sign-ins since the last success.
//!
//! A user with no known device at all (their first sign-in, or after they
//! forgot every device) scores nothing for device and network: otherwise
//! every first sign-in would be "risky" and a strict policy would lock new
//! users out.

/// Points for a device the user has not used before.
pub const NEW_DEVICE: u8 = 40;
/// Points for a network none of the user's devices used.
pub const NEW_NETWORK: u8 = 30;
/// Points per failed sign-in since the last success, up to [`MAX_FAILURES`].
pub const PER_FAILURE: u8 = 10;
pub const MAX_FAILURES: u8 = 30;
/// The highest score.
pub const MAX_SCORE: u8 = NEW_DEVICE + NEW_NETWORK + MAX_FAILURES;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Signals {
    /// The user has at least one known device.
    pub has_known_devices: bool,
    pub new_device: bool,
    pub new_network: bool,
    /// Failed sign-ins since the last success (negative counts as none).
    pub failed_logins: i32,
}

/// The risk score, 0..=[`MAX_SCORE`].
pub fn score(s: Signals) -> u8 {
    let failures = (s.failed_logins.clamp(0, i32::from(MAX_FAILURES / PER_FAILURE)) as u8) * PER_FAILURE;
    let mut points = failures;
    if s.has_known_devices {
        if s.new_device {
            points += NEW_DEVICE;
        }
        if s.new_network {
            points += NEW_NETWORK;
        }
    }
    points
}

/// What a tenant does with a risky sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Nothing beyond the usual factors.
    Allow,
    /// Ask for a second factor even where it would not be asked otherwise.
    Mfa,
    /// Refuse the sign-in.
    Block,
}

/// The decision for a score: `action` once the score reaches `threshold`,
/// otherwise [`Action::Allow`]. A threshold of 0 would make every sign-in
/// risky, so it counts as 1.
pub fn decide(score: u8, threshold: u8, action: Action) -> Action {
    if score >= threshold.max(1) { action } else { Action::Allow }
}

/// The network an address belongs to, for the new-network signal: the IPv4
/// /24 or the IPv6 /48 (an IPv4-mapped IPv6 address counts as IPv4).
pub fn network(ip: std::net::IpAddr) -> String {
    use std::net::IpAddr;
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks() {
        let n = |s: &str| network(s.parse().unwrap());
        assert_eq!(n("203.0.113.9"), "203.0.113.0/24");
        assert_eq!(n("::ffff:203.0.113.9"), "203.0.113.0/24");
        assert_eq!(n("2001:db8:aa:1::5"), "2001:db8:aa::/48");
    }

    #[test]
    fn scores() {
        let known = Signals { has_known_devices: true, ..Default::default() };
        assert_eq!(score(Signals::default()), 0);
        assert_eq!(score(known), 0);
        assert_eq!(score(Signals { new_device: true, ..known }), 40);
        assert_eq!(score(Signals { new_device: true, new_network: true, ..known }), 70);
        assert_eq!(score(Signals { new_device: true, new_network: true, failed_logins: 99, ..known }), MAX_SCORE);
        // First sign-in: device and network count for nothing; failures do.
        assert_eq!(score(Signals { new_device: true, new_network: true, failed_logins: 2, has_known_devices: false }), 20);
        assert_eq!(score(Signals { failed_logins: -5, ..known }), 0);
    }

    #[test]
    fn decisions() {
        assert_eq!(decide(70, 60, Action::Mfa), Action::Mfa);
        assert_eq!(decide(60, 60, Action::Block), Action::Block);
        assert_eq!(decide(59, 60, Action::Block), Action::Allow);
        assert_eq!(decide(0, 0, Action::Block), Action::Allow);
        assert_eq!(decide(100, 60, Action::Allow), Action::Allow);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// The score is bounded, never counts device or network without a known
    /// device, and only rises with each signal.
    #[kani::proof]
    fn score_bounded_and_monotone() {
        let s = Signals { has_known_devices: kani::any(), new_device: kani::any(), new_network: kani::any(), failed_logins: kani::any() };
        let v = score(s);
        assert!(v <= MAX_SCORE);
        if !s.has_known_devices {
            assert!(v <= MAX_FAILURES);
        }
        let more: i32 = kani::any();
        if more >= s.failed_logins {
            assert!(score(Signals { failed_logins: more, ..s }) >= v);
        }
        assert!(score(Signals { new_device: true, ..s }) >= v);
        assert!(score(Signals { new_network: true, ..s }) >= v);
    }

    /// Below the threshold the sign-in is always allowed, and a score of 0
    /// never triggers the policy.
    #[kani::proof]
    fn decide_gated() {
        let (score, threshold): (u8, u8) = (kani::any(), kani::any());
        let action = match kani::any::<u8>() % 3 {
            0 => Action::Allow,
            1 => Action::Mfa,
            _ => Action::Block,
        };
        let d = decide(score, threshold, action);
        assert!(d == Action::Allow || d == action);
        if score < threshold || score == 0 {
            assert!(d == Action::Allow);
        }
    }
}
