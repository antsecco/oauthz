//! Security-critical decision procedures for oauthz.
//!
//! Everything here is pure, allocation-light and free of dependencies so it
//! can be model-checked with [Kani](https://model-checking.github.io/kani/).
//! Each module carries `#[cfg(kani)]` proof harnesses next to unit tests;
//! run them with `cargo kani -p oauthz-logic`. The rest of the workspace
//! delegates to these functions rather than re-implementing the checks, so
//! the proofs cover the code that actually runs.
//!
//! Requirement ids (`[REQ-…]`) refer to `docs/SPECIFICATION.md`.

#![forbid(unsafe_code)]

pub mod allow_list;
pub mod backoff;
pub mod grant;
pub mod host;
pub mod lockout;
pub mod login;
pub mod mfa;
pub mod otp;
pub mod pkce;
pub mod redirect;
pub mod risk;
pub mod secret;
pub mod time_window;
pub mod totp;
