//! One-time-code challenge state machine (email/SMS OTP). [REQ-OTP-003..006]
//!
//! The code comparison itself (a keyed hash, constant time) happens in the
//! caller; this module decides what a submission means given the challenge
//! state, so its safety properties can be proven independent of crypto.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State {
    pub attempts: u32,
    pub max_attempts: u32,
    pub consumed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Correct: the challenge is now consumed.
    Accepted,
    /// Wrong code: the attempt counter was incremented.
    Rejected { remaining: u32 },
    Expired,
    Exhausted,
    AlreadyUsed,
}

/// Applies one submission. `expired` is `now >= expires_at`; `code_ok`
/// is the result of the constant-time comparison (it is ignored unless the
/// challenge is still live).
pub fn submit(s: State, expired: bool, code_ok: bool) -> (Verdict, State) {
    if s.consumed {
        return (Verdict::AlreadyUsed, s);
    }
    if expired {
        return (Verdict::Expired, s);
    }
    if s.attempts >= s.max_attempts {
        return (Verdict::Exhausted, s);
    }
    // `attempts < max_attempts` here, so this never saturates; saturating
    // anyway keeps the function total for arbitrary (unreachable) states.
    let attempts = s.attempts.saturating_add(1);
    if code_ok {
        (Verdict::Accepted, State { attempts, consumed: true, ..s })
    } else {
        let next = State { attempts, ..s };
        if attempts >= s.max_attempts {
            (Verdict::Exhausted, next)
        } else {
            (Verdict::Rejected { remaining: s.max_attempts - attempts }, next)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle() {
        let s = State { attempts: 0, max_attempts: 2, consumed: false };
        let (v, s) = submit(s, false, false);
        assert_eq!(v, Verdict::Rejected { remaining: 1 });
        let (v, s2) = submit(s, false, true);
        assert_eq!(v, Verdict::Accepted);
        assert_eq!(submit(s2, false, true).0, Verdict::AlreadyUsed);
        assert_eq!(submit(s, false, false).0, Verdict::Exhausted);
        assert_eq!(submit(s, true, true).0, Verdict::Expired);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    fn any_state() -> State {
        let s = State { attempts: kani::any(), max_attempts: kani::any(), consumed: kani::any() };
        // Reachable states: attempts never exceed the limit.
        kani::assume(s.attempts <= s.max_attempts);
        s
    }

    /// Acceptance requires a correct code on a live, unconsumed challenge
    /// within the attempt budget; the invariant `attempts <= max` holds;
    /// a consumed challenge never accepts again; attempts never decrease.
    #[kani::proof]
    fn single_step_safety() {
        let s = any_state();
        let (expired, ok): (bool, bool) = (kani::any(), kani::any());
        let (v, n) = submit(s, expired, ok);
        if v == Verdict::Accepted {
            assert!(ok && !expired && !s.consumed && s.attempts < s.max_attempts);
            assert!(n.consumed);
        }
        assert!(n.attempts <= n.max_attempts);
        assert!(n.attempts >= s.attempts && u64::from(n.attempts) <= u64::from(s.attempts) + 1);
        assert_eq!(n.max_attempts, s.max_attempts);
        if s.consumed {
            assert_eq!(v, Verdict::AlreadyUsed);
            assert_eq!(n, s);
        }
        if let Verdict::Rejected { remaining } = v {
            assert!(remaining > 0 && remaining == n.max_attempts - n.attempts);
        }
    }

    /// Across any sequence of submissions, at most one is accepted and at
    /// most `max_attempts` codes are ever compared (brute-force bound).
    #[kani::proof]
    #[kani::unwind(7)]
    fn sequence_bounds() {
        let max: u32 = kani::any();
        kani::assume(max <= 4);
        let mut s = State { attempts: 0, max_attempts: max, consumed: false };
        let mut accepted = 0u32;
        let mut compared = 0u32;
        for _ in 0..6 {
            let before = s.attempts;
            let (v, n) = submit(s, kani::any(), kani::any());
            if n.attempts > before {
                compared += 1;
            }
            if v == Verdict::Accepted {
                accepted += 1;
            }
            s = n;
        }
        assert!(accepted <= 1);
        assert!(compared <= max);
    }
}
