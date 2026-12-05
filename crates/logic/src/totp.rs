//! TOTP step selection with skew window and replay protection. [REQ-TOTP-002..004]
//!
//! `matches(step)` abstracts the HMAC comparison of the submitted code
//! against the code for `step`; it is evaluated for every candidate step
//! (no early exit) so timing does not reveal which step matched.

/// Returns the accepted step, which the caller must persist as the new
/// `last_used`. Only steps in `[now - skew, now + skew]` and strictly after
/// `last_used` can be accepted; the latest such matching step wins.
pub fn select_step(now: u64, skew: u64, last_used: Option<u64>, mut matches: impl FnMut(u64) -> bool) -> Option<u64> {
    let lo = now.saturating_sub(skew);
    let hi = now.saturating_add(skew);
    let mut accepted = None;
    let mut step = lo;
    loop {
        let ok = matches(step);
        if ok && last_used.is_none_or(|last| step > last) {
            accepted = Some(step);
        }
        if step == hi {
            break;
        }
        step += 1;
    }
    accepted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_and_replay() {
        assert_eq!(select_step(10, 1, None, |s| s == 9), Some(9));
        assert_eq!(select_step(10, 1, None, |s| s == 12), None);
        assert_eq!(select_step(10, 1, Some(10), |s| s == 10), None);
        assert_eq!(select_step(10, 1, Some(9), |s| s == 10), Some(10));
        assert_eq!(select_step(u64::MAX, 1, None, |s| s == u64::MAX), Some(u64::MAX));
        assert_eq!(select_step(0, 1, None, |s| s == 0), Some(0));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Any accepted step is inside the skew window, strictly newer than the
    /// last used step, and actually matched. Replaying the accepted step
    /// (now persisted as `last_used`) is always refused.
    #[kani::proof]
    #[kani::unwind(6)]
    fn accepted_step_is_fresh_and_in_window() {
        let now: u64 = kani::any();
        let skew: u64 = kani::any();
        kani::assume(skew <= 2);
        let last: Option<u64> = if kani::any() { Some(kani::any()) } else { None };
        // Nondeterministic code oracle: matches an arbitrary subset of offsets.
        let mask: u8 = kani::any();
        let lo = now.saturating_sub(skew);
        let oracle = move |s: u64| s >= lo && s - lo < 8 && (mask >> (s - lo)) & 1 == 1;

        if let Some(step) = select_step(now, skew, last, oracle) {
            assert!(step >= now.saturating_sub(skew) && step <= now.saturating_add(skew));
            assert!(last.is_none_or(|l| step > l));
            assert!(oracle(step));
            // Replay with the same code is refused.
            assert_eq!(select_step(now, skew, Some(step), |s| s == step), None);
        }
    }
}
