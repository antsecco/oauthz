//! Authentication building blocks used by the login flow.
//!
//! * [`totp`] — authenticator-app codes (RFC 6238) with replay protection.
//! * [`otp`] — one-time codes sent by email / SMS.
//! * [`captcha`] — reCAPTCHA v2/v3, hCaptcha, Cloudflare Turnstile.
//! * [`passkey`] — WebAuthn registration and (discoverable) login.
//! * [`sender`] — SMTP / HTTP email, Twilio / HTTP SMS.

pub mod captcha;
pub mod otp;
pub mod passkey;
pub mod password;
pub mod saml;
pub mod sender;
pub mod totp;
