//! Retry schedule for asynchronous webhook deliveries. [REQ-ACT-012]

pub const MIN_DELAY_SECS: i64 = 5;
pub const MAX_DELAY_SECS: i64 = 3600;
pub const MAX_ATTEMPTS: i32 = 10;

/// Delay before the next attempt after `attempts` failures:
/// 5 s, 10 s, 20 s, … capped at one hour.
pub fn backoff_secs(attempts: i32) -> i64 {
    (MIN_DELAY_SECS << attempts.clamp(1, 20).saturating_sub(1)).min(MAX_DELAY_SECS)
}

/// Whether a delivery that has failed `attempts` times is dead-lettered.
pub fn exhausted(attempts: i32) -> bool {
    attempts >= MAX_ATTEMPTS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule() {
        let s: Vec<i64> = (0..=11).map(backoff_secs).collect();
        assert_eq!(s, [5, 5, 10, 20, 40, 80, 160, 320, 640, 1280, 2560, 3600]);
        assert!(exhausted(10) && !exhausted(9));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn bounded_and_monotone() {
        let a: i32 = kani::any();
        let b: i32 = kani::any();
        let da = backoff_secs(a);
        assert!((MIN_DELAY_SECS..=MAX_DELAY_SECS).contains(&da));
        if a <= b {
            assert!(da <= backoff_secs(b));
        }
        // Each step at most doubles the delay.
        if a < i32::MAX {
            assert!(backoff_secs(a + 1) <= 2 * da);
        }
    }
}
