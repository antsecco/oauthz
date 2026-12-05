//! One-time codes delivered by email or SMS (login, verification, recovery).
//!
//! Codes are short and therefore guessable offline, so they are stored as a
//! keyed HMAC (the key never lives in the database) bound to the challenge
//! id, and online guessing is capped by `max_attempts` and a short TTL.

use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use time::{Duration, OffsetDateTime};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    Email,
    Sms,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    Login,
    VerifyEmail,
    VerifyPhone,
    Recovery,
    MfaSetup,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OtpPolicy {
    pub length: usize,
    pub ttl: Duration,
    pub max_attempts: u32,
}

impl Default for OtpPolicy {
    fn default() -> Self {
        Self {
            length: 6,
            ttl: Duration::minutes(10),
            max_attempts: 5,
        }
    }
}

/// Keyed hasher for codes. Derive the key from the deployment master key.
#[derive(Clone)]
pub struct CodeHasher {
    key: Vec<u8>,
}

impl CodeHasher {
    pub fn new(key: impl Into<Vec<u8>>) -> Self {
        Self { key: key.into() }
    }

    pub fn hash(&self, challenge_id: &str, code: &str) -> [u8; 32] {
        let mut m = Hmac::<Sha256>::new_from_slice(&self.key).expect("any key length");
        m.update(challenge_id.as_bytes());
        m.update(b":");
        m.update(code.as_bytes());
        m.finalize().into_bytes().into()
    }
}

/// A uniformly random numeric code.
pub fn generate_code(length: usize) -> String {
    let mut rng = rand::rng();
    (0..length)
        .map(|_| char::from(b'0' + rng.random_range(0..10u8)))
        .collect()
}

/// Persisted state of a challenge.
#[derive(Debug, Clone)]
pub struct OtpChallenge {
    pub id: String,
    pub channel: Channel,
    pub purpose: Purpose,
    pub destination: String,
    pub code_hash: [u8; 32],
    pub attempts: u32,
    pub max_attempts: u32,
    pub expires_at: OffsetDateTime,
    pub consumed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Correct: mark the challenge consumed.
    Accepted,
    /// Wrong code: persist the incremented attempt counter.
    Rejected {
        remaining: u32,
    },
    Expired,
    Exhausted,
    AlreadyUsed,
}

impl OtpChallenge {
    /// Creates a challenge and returns it with the plaintext code to send.
    pub fn issue(
        id: String,
        channel: Channel,
        purpose: Purpose,
        destination: String,
        policy: &OtpPolicy,
        hasher: &CodeHasher,
        now: OffsetDateTime,
    ) -> (Self, String) {
        let code = generate_code(policy.length);
        let code_hash = hasher.hash(&id, &code);
        let c = Self {
            id,
            channel,
            purpose,
            destination,
            code_hash,
            attempts: 0,
            max_attempts: policy.max_attempts,
            expires_at: now + policy.ttl,
            consumed: false,
        };
        (c, code)
    }

    /// Checks a submitted code and updates `attempts` / `consumed`.
    pub fn verify(&mut self, code: &str, hasher: &CodeHasher, now: OffsetDateTime) -> Verdict {
        if self.consumed {
            return Verdict::AlreadyUsed;
        }
        if now >= self.expires_at {
            return Verdict::Expired;
        }
        if self.attempts >= self.max_attempts {
            return Verdict::Exhausted;
        }
        self.attempts += 1;
        let ok: bool = hasher
            .hash(&self.id, code.trim())
            .ct_eq(&self.code_hash)
            .into();
        if ok {
            self.consumed = true;
            Verdict::Accepted
        } else if self.attempts >= self.max_attempts {
            Verdict::Exhausted
        } else {
            Verdict::Rejected {
                remaining: self.max_attempts - self.attempts,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle() {
        let h = CodeHasher::new(b"k".to_vec());
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let p = OtpPolicy {
            max_attempts: 3,
            ..Default::default()
        };
        let (mut c, code) = OtpChallenge::issue(
            "otp1".into(),
            Channel::Email,
            Purpose::Login,
            "a@b.c".into(),
            &p,
            &h,
            now,
        );
        assert_eq!(code.len(), 6);
        assert!(code.bytes().all(|b| b.is_ascii_digit()));
        let wrong = if code == "000000" { "111111" } else { "000000" };
        assert_eq!(c.verify(wrong, &h, now), Verdict::Rejected { remaining: 2 });
        assert_eq!(c.verify(&code, &h, now), Verdict::Accepted);
        assert_eq!(c.verify(&code, &h, now), Verdict::AlreadyUsed);

        let (mut c, code) = OtpChallenge::issue(
            "otp2".into(),
            Channel::Sms,
            Purpose::Login,
            "+1".into(),
            &p,
            &h,
            now,
        );
        assert_eq!(
            c.verify(&code, &h, now + Duration::minutes(11)),
            Verdict::Expired
        );
        for _ in 0..2 {
            c.verify(wrong, &h, now);
        }
        assert_eq!(c.verify(wrong, &h, now), Verdict::Exhausted);
        assert_eq!(
            c.verify(&code, &h, now),
            Verdict::Exhausted,
            "correct code after lockout still refused"
        );

        // Hash is bound to the challenge id.
        assert_ne!(h.hash("a", "123456"), h.hash("b", "123456"));
    }
}
