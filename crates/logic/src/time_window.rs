//! Token lifetime checks with clock-skew leeway. [REQ-JWT-004, REQ-JWT-005]

/// `exp` is honoured: valid while `now <= exp + leeway`.
/// Saturating, so extreme claim values can neither overflow nor wrap
/// into validity.
pub fn not_expired(now: i64, exp: i64, leeway: i64) -> bool {
    let leeway = leeway.max(0);
    now <= exp.saturating_add(leeway)
}

/// `nbf` is honoured: valid once `now + leeway >= nbf`.
pub fn not_before_ok(now: i64, nbf: i64, leeway: i64) -> bool {
    let leeway = leeway.max(0);
    now.saturating_add(leeway) >= nbf
}

/// Whether an artifact issued at `issued_at` with a lifetime of `ttl`
/// seconds has expired at `now` (no leeway: server-side state).
pub fn expired(now: i64, issued_at: i64, ttl: i64) -> bool {
    now >= issued_at.saturating_add(ttl.max(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boundaries() {
        assert!(not_expired(100, 100, 0));
        assert!(!not_expired(101, 100, 0));
        assert!(not_expired(105, 100, 5));
        assert!(not_expired(i64::MAX, i64::MAX, 60));
        assert!(!not_expired(0, i64::MIN, i64::MAX)); // -1 < 0
        assert!(not_before_ok(100, 100, 0));
        assert!(!not_before_ok(99, 100, 0));
        assert!(not_before_ok(95, 100, 5));
        assert!(!not_expired(101, 100, -50)); // negative leeway is ignored, not added
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Without leeway the check is exactly `now <= exp`; leeway only ever
    /// extends validity by at most `leeway` seconds and never wraps.
    #[kani::proof]
    fn exp_semantics() {
        let (now, exp, leeway): (i64, i64, i64) = (kani::any(), kani::any(), kani::any());
        assert_eq!(not_expired(now, exp, 0), now <= exp);
        if not_expired(now, exp, leeway) {
            // Accepted ⇒ within leeway of exp (computed in i128: no overflow).
            assert!((now as i128) <= (exp as i128) + (leeway.max(0) as i128));
        }
        // Monotone in leeway.
        let more: i64 = kani::any();
        if more >= leeway && not_expired(now, exp, leeway) {
            assert!(not_expired(now, exp, more));
        }
        // Monotone in time: once expired, stays expired.
        let later: i64 = kani::any();
        if later >= now && !not_expired(now, exp, leeway) {
            assert!(!not_expired(later, exp, leeway));
        }
    }

    #[kani::proof]
    fn nbf_semantics() {
        let (now, nbf, leeway): (i64, i64, i64) = (kani::any(), kani::any(), kani::any());
        assert_eq!(not_before_ok(now, nbf, 0), now >= nbf);
        if not_before_ok(now, nbf, leeway) {
            assert!((now as i128) + (leeway.max(0) as i128) >= nbf as i128);
        }
        let later: i64 = kani::any();
        if later >= now && not_before_ok(now, nbf, leeway) {
            assert!(not_before_ok(later, nbf, leeway));
        }
    }

    #[kani::proof]
    fn server_expiry() {
        let (now, iat, ttl): (i64, i64, i64) = (kani::any(), kani::any(), kani::any());
        if !expired(now, iat, ttl) {
            assert!((now as i128) < (iat as i128) + (ttl.max(0) as i128));
            assert!(now < iat || ttl > 0);
        }
    }
}
