//! Single-use credential redemption: authorization codes and rotating
//! refresh tokens. [REQ-OAUTH-CODE-*, REQ-OAUTH-RT-*]

/// What the token endpoint knows about a presented authorization code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeFacts {
    pub found: bool,
    pub consumed: bool,
    pub expired: bool,
    pub client_matches: bool,
    pub redirect_matches: bool,
    pub pkce_ok: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeOutcome {
    /// Mark consumed and issue tokens.
    Issue,
    /// `invalid_grant`, no side effects.
    Invalid,
    /// The code was already redeemed: `invalid_grant`, and revoke every
    /// token previously issued from it (RFC 6749 §4.1.2).
    Replay,
}

pub fn redeem_code(f: CodeFacts) -> CodeOutcome {
    if !f.found {
        return CodeOutcome::Invalid;
    }
    if f.consumed {
        // Only the legitimate client can trigger revocation of its own
        // tokens; others just get invalid_grant.
        return if f.client_matches { CodeOutcome::Replay } else { CodeOutcome::Invalid };
    }
    if f.expired || !f.client_matches || !f.redirect_matches || !f.pkce_ok {
        return CodeOutcome::Invalid;
    }
    CodeOutcome::Issue
}

/// What the token endpoint knows about a presented refresh token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshFacts {
    pub found: bool,
    /// Already exchanged for a successor.
    pub used: bool,
    /// The token's family was revoked (logout, reuse, admin action).
    pub revoked: bool,
    pub expired: bool,
    pub client_matches: bool,
    /// Requested scopes are a subset of the originally granted ones.
    pub scope_subset: bool,
    /// The subject may still sign in (not disabled/deleted, still a
    /// member where the grant is org-bound).
    pub subject_active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshOutcome {
    /// Mark used, issue a successor in the same family.
    Rotate,
    Invalid,
    /// A used token was presented again: revoke the whole family.
    ReuseDetected,
}

pub fn redeem_refresh(f: RefreshFacts) -> RefreshOutcome {
    if !f.found || !f.client_matches {
        return RefreshOutcome::Invalid;
    }
    if f.revoked {
        return RefreshOutcome::Invalid;
    }
    if f.used {
        return RefreshOutcome::ReuseDetected;
    }
    if f.expired || !f.scope_subset || !f.subject_active {
        return RefreshOutcome::Invalid;
    }
    RefreshOutcome::Rotate
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_codes_are_invalid() {
        let f = CodeFacts { found: false, consumed: false, expired: false, client_matches: true, redirect_matches: true, pkce_ok: true };
        assert_eq!(redeem_code(f), CodeOutcome::Invalid);
        assert_eq!(redeem_code(CodeFacts { found: true, ..f }), CodeOutcome::Issue);
    }

    /// Every combination of facts, against the rule stated plainly.
    #[test]
    fn code_redemption_is_exhaustively_right() {
        for bits in 0u8..64 {
            let b = |i: u8| bits & (1 << i) != 0;
            let f = CodeFacts { found: b(0), consumed: b(1), expired: b(2), client_matches: b(3), redirect_matches: b(4), pkce_ok: b(5) };
            let want = if f.found && f.consumed && f.client_matches {
                CodeOutcome::Replay
            } else if f.found && !f.consumed && !f.expired && f.client_matches && f.redirect_matches && f.pkce_ok {
                CodeOutcome::Issue
            } else {
                CodeOutcome::Invalid
            };
            assert_eq!(redeem_code(f), want, "{f:?}");
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    fn any_code() -> CodeFacts {
        CodeFacts {
            found: kani::any(),
            consumed: kani::any(),
            expired: kani::any(),
            client_matches: kani::any(),
            redirect_matches: kani::any(),
            pkce_ok: kani::any(),
        }
    }

    /// Tokens are issued iff every check passes; a consumed code never
    /// issues; only the owning client can trigger replay revocation.
    #[kani::proof]
    fn code_redemption() {
        let f = any_code();
        let o = redeem_code(f);
        assert_eq!(o == CodeOutcome::Issue, f.found && !f.consumed && !f.expired && f.client_matches && f.redirect_matches && f.pkce_ok);
        if o == CodeOutcome::Replay {
            assert!(f.found && f.consumed && f.client_matches);
        }
        // Once redeemed (consumed := true) the same code can never issue again.
        let after = CodeFacts { consumed: true, ..f };
        assert_ne!(redeem_code(after), CodeOutcome::Issue);
    }

    /// Rotation iff every check passes; a used token is never rotated and,
    /// unless the family is already revoked, triggers family revocation.
    #[kani::proof]
    fn refresh_rotation() {
        let f = RefreshFacts {
            found: kani::any(),
            used: kani::any(),
            revoked: kani::any(),
            expired: kani::any(),
            client_matches: kani::any(),
            scope_subset: kani::any(),
            subject_active: kani::any(),
        };
        let o = redeem_refresh(f);
        assert_eq!(o == RefreshOutcome::Rotate, f.found && f.client_matches && !f.revoked && !f.used && !f.expired && f.scope_subset && f.subject_active);
        if f.found && f.client_matches && !f.revoked && f.used {
            assert_eq!(o, RefreshOutcome::ReuseDetected);
        }
        if o == RefreshOutcome::ReuseDetected {
            assert!(f.used && f.client_matches);
        }
        // After rotation the old token is used; after reuse the family is revoked.
        assert_ne!(redeem_refresh(RefreshFacts { used: true, ..f }), RefreshOutcome::Rotate);
        assert_ne!(redeem_refresh(RefreshFacts { revoked: true, ..f }), RefreshOutcome::Rotate);
    }
}
