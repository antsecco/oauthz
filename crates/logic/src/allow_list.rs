//! Allow-list algebra for hierarchical membership policies. [REQ-POL-002]
//!
//! `None` means "unrestricted"; `Some(list)` means "only these", so
//! `Some([])` denies everything. Tightening a parent's list with a child's
//! must never widen access: the result admits a value only if both inputs do.

/// Does the allow-list admit `x`?
pub fn admits<T>(list: Option<&[T]>, x: &T, eq: impl Fn(&T, &T) -> bool) -> bool {
    match list {
        None => true,
        Some(l) => l.iter().any(|y| eq(x, y)),
    }
}

/// Intersection of two allow-lists.
pub fn tighten<T: Clone>(a: Option<&[T]>, b: Option<&[T]>, eq: impl Fn(&T, &T) -> bool) -> Option<Vec<T>> {
    match (a, b) {
        (None, None) => None,
        (Some(x), None) | (None, Some(x)) => Some(x.to_vec()),
        (Some(a), Some(b)) => Some(a.iter().filter(|x| b.iter().any(|y| eq(x, y))).cloned().collect()),
    }
}

/// The stricter of two optional upper bounds (e.g. max auth age).
pub fn min_bound<T: Ord + Copy>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Is `subset` contained in `superset` (both treated as sets)?
pub fn is_subset<T>(subset: &[T], superset: &[T], eq: impl Fn(&T, &T) -> bool) -> bool {
    subset.iter().all(|x| superset.iter().any(|y| eq(x, y)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn same(a: &i32, b: &i32) -> bool {
        a == b
    }

    #[test]
    fn disjoint_lists_deny_all() {
        let t = tighten(Some(&[1, 2][..]), Some(&[3][..]), same);
        assert_eq!(t, Some(vec![]));
        assert!(!admits(t.as_deref(), &1, same));
        assert_eq!(tighten(None, None, same), None);
        assert!(admits(None, &1, same), "no list admits everything");
    }

    #[test]
    fn a_list_admits_only_its_members() {
        assert!(admits(Some(&[1, 2][..]), &2, same));
        assert!(!admits(Some(&[1, 2][..]), &3, same));
        assert_eq!(tighten(Some(&[1, 2][..]), None, same), Some(vec![1, 2]));
        assert!(is_subset(&[1], &[1, 2], same) && !is_subset(&[3], &[1, 2], same));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    fn any_list() -> Option<Vec<u8>> {
        if kani::any() {
            return None;
        }
        let len: usize = kani::any();
        kani::assume(len <= 3);
        let mut v = Vec::new();
        for _ in 0..len {
            v.push(kani::any::<u8>());
        }
        Some(v)
    }

    /// x ∈ tighten(a, b) ⇔ x ∈ a ∧ x ∈ b (soundness and completeness).
    #[kani::proof]
    #[kani::unwind(5)]
    fn tighten_is_intersection() {
        let a = any_list();
        let b = any_list();
        let x: u8 = kani::any();
        let eq = |p: &u8, q: &u8| p == q;
        let t = tighten(a.as_deref(), b.as_deref(), eq);
        assert_eq!(admits(t.as_deref(), &x, eq), admits(a.as_deref(), &x, eq) && admits(b.as_deref(), &x, eq));
        // Restricted stays restricted: never None when either side is Some.
        assert_eq!(t.is_none(), a.is_none() && b.is_none());
    }

    /// The effective bound never exceeds either input bound.
    #[kani::proof]
    fn min_bound_is_stricter() {
        let a: Option<i64> = if kani::any() { Some(kani::any()) } else { None };
        let b: Option<i64> = if kani::any() { Some(kani::any()) } else { None };
        let m = min_bound(a, b);
        if let Some(a) = a {
            assert!(m.is_some_and(|m| m <= a));
        }
        if let Some(b) = b {
            assert!(m.is_some_and(|m| m <= b));
        }
        assert_eq!(m.is_none(), a.is_none() && b.is_none());
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn subset_sound() {
        let a = any_list().unwrap_or_default();
        let b = any_list().unwrap_or_default();
        let x: u8 = kani::any();
        if is_subset(&a, &b, |p, q| p == q) && a.contains(&x) {
            assert!(b.contains(&x));
        }
    }
}
