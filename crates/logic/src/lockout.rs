//! Account lockout after consecutive failed sign-ins. [REQ-LOGIN-012]
//!
//! Below the threshold nothing happens; from the threshold on, the account
//! is locked for one minute, doubling per further failure, capped at
//! [`MAX_LOCK_SECS`]. A successful sign-in resets the counter.

pub const THRESHOLD: i32 = 5;
pub const BASE_LOCK_SECS: i64 = 60;
pub const MAX_LOCK_SECS: i64 = 3600;

/// Lock duration after `failures` consecutive failures.
pub fn lock_secs(failures: i32) -> i64 {
    if failures < THRESHOLD {
        return 0;
    }
    let over = (failures - THRESHOLD).clamp(0, 16) as u32;
    (BASE_LOCK_SECS << over).min(MAX_LOCK_SECS)
}

/// Whether a sign-in may be attempted at `now` given the lock deadline.
pub fn may_attempt(now: i64, locked_until: Option<i64>) -> bool {
    locked_until.is_none_or(|until| now >= until)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule() {
        let s: Vec<i64> = (3..=13).map(lock_secs).collect();
        assert_eq!(s, [0, 0, 60, 120, 240, 480, 960, 1920, 3600, 3600, 3600]);
        assert!(may_attempt(10, None) && may_attempt(10, Some(10)) && !may_attempt(9, Some(10)));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn bounded_monotone_and_gated() {
        let a: i32 = kani::any();
        let b: i32 = kani::any();
        let la = lock_secs(a);
        assert!((0..=MAX_LOCK_SECS).contains(&la));
        assert!((la == 0) == (a < THRESHOLD));
        if a <= b {
            assert!(la <= lock_secs(b));
        }
        let now: i64 = kani::any();
        let until: i64 = kani::any();
        assert!(may_attempt(now, Some(until)) == (now >= until));
    }
}
