//! Password hashing (Argon2id, PHC string format) and basic policy.

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};

/// OWASP-recommended Argon2id parameters (19 MiB, 2 iterations, 1 lane).
fn hasher() -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(19 * 1024, 2, 1, None).expect("valid params"))
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PasswordError {
    #[error("password must be at least {0} characters")]
    TooShort(usize),
    #[error("password must be at most {0} characters")]
    TooLong(usize),
}

pub const MIN_LEN: usize = 8;
pub const MAX_LEN: usize = 256;

/// Have I Been Pwned range query (k-anonymity): the first five hex
/// characters of the password's SHA-1 are sent, the rest is compared
/// locally against the returned suffixes.
pub fn breach_query(password: &str) -> (String, String) {
    use sha1::Digest;
    let h = hex_upper(&sha1::Sha1::digest(password.as_bytes()));
    let (p, s) = h.split_at(5);
    (p.to_owned(), s.to_owned())
}

/// Whether a range response (`SUFFIX:COUNT` lines) lists `suffix` with a
/// non-zero count (padding entries have count 0).
pub fn breach_listed(body: &str, suffix: &str) -> bool {
    body.lines().filter_map(|l| l.trim().split_once(':')).any(|(s, n)| s.eq_ignore_ascii_case(suffix) && n.trim() != "0")
}

fn hex_upper(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

/// Length policy with a configurable minimum (at least `MIN_LEN`).
pub fn check_length(password: &str, min: usize) -> Result<(), PasswordError> {
    let n = password.chars().count();
    let min = min.max(MIN_LEN);
    if n < min {
        return Err(PasswordError::TooShort(min));
    }
    if n > MAX_LEN {
        return Err(PasswordError::TooLong(MAX_LEN));
    }
    Ok(())
}

/// Length policy (NIST SP 800-63B: length over composition rules).
pub fn check_policy(password: &str) -> Result<(), PasswordError> {
    let n = password.chars().count();
    if n < MIN_LEN {
        return Err(PasswordError::TooShort(MIN_LEN));
    }
    if n > MAX_LEN {
        return Err(PasswordError::TooLong(MAX_LEN));
    }
    Ok(())
}

/// Hashes a password. CPU-heavy: call from a blocking thread.
pub fn hash(password: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    hasher().hash_password(password.as_bytes(), &salt).expect("argon2 hashing").to_string()
}

/// Verifies a password against a PHC string. With `None` (unknown user) a
/// dummy hash is verified so timing does not reveal whether the account
/// exists; the result is then always false.
pub fn verify(password: &str, phc: Option<&str>) -> bool {
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let dummy = DUMMY.get_or_init(|| hash("dummy-password-for-timing"));
    let (target, real) = match phc {
        Some(p) => (p, true),
        None => (dummy.as_str(), false),
    };
    let Ok(parsed) = PasswordHash::new(target) else { return false };
    // Verify with the parameters embedded in the hash (supports upgrades).
    let ok = Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok();
    ok && real
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify() {
        let h = hash("correct horse battery");
        assert!(h.starts_with("$argon2id$"));
        assert!(verify("correct horse battery", Some(&h)));
        assert!(!verify("wrong", Some(&h)));
        assert!(!verify("dummy-password-for-timing", None));
        assert!(!verify("x", Some("not a phc string")));
        assert_eq!(check_policy("short"), Err(PasswordError::TooShort(8)));
        assert_eq!(check_length("eleven char", 12), Err(PasswordError::TooShort(12)));
        assert!(check_length("twelve chars", 12).is_ok());
        let long = "x".repeat(MAX_LEN + 1);
        assert_eq!(check_policy(&long), Err(PasswordError::TooLong(MAX_LEN)));
        assert_eq!(check_length(&long, 12), Err(PasswordError::TooLong(MAX_LEN)));
        assert!(check_policy(&long[1..]).is_ok(), "exactly MAX_LEN is allowed");
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let (p, sfx) = breach_query("password");
        assert_eq!(p, "5BAA6");
        assert_eq!(sfx, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
        assert!(breach_listed("0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n", &sfx));
        assert!(!breach_listed("1E4C9B93F3F0682250B6CF8331B7EE68FD8:0\r\n", &sfx), "padding entries do not count");
        assert!(check_policy("long enough").is_ok());
    }
}
