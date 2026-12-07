//! Signatures for outgoing Actions requests (webhooks, calls).
//!
//! Header: `Oauthz-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(key, "<t>.<body>")>`.
//! Receivers must recompute the HMAC over the raw body, compare it in
//! constant time and reject timestamps outside a tolerance window (replay
//! protection). Several `v1=` entries may appear during key rotation.

use hmac::{Hmac, Mac};
use sha2::Sha256;

pub const SIGNATURE_HEADER: &str = "Oauthz-Signature";

type HmacSha256 = Hmac<Sha256>;

fn mac(key: &str, timestamp: i64, body: &[u8]) -> HmacSha256 {
    let mut m = HmacSha256::new_from_slice(key.as_bytes()).expect("HMAC accepts any key length");
    m.update(timestamp.to_string().as_bytes());
    m.update(b".");
    m.update(body);
    m
}

/// Computes the header value.
pub fn sign(key: &str, timestamp: i64, body: &[u8]) -> String {
    format!("t={timestamp},v1={}", hex::encode(mac(key, timestamp, body).finalize().into_bytes()))
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("malformed signature header")]
    Malformed,
    #[error("timestamp outside tolerance")]
    Expired,
    #[error("signature mismatch")]
    Mismatch,
}

/// Verifies a header value against the raw body.
pub fn verify(header: &str, key: &str, body: &[u8], now: i64, tolerance_secs: i64) -> Result<(), VerifyError> {
    let mut ts = None;
    let mut sigs = Vec::new();
    for part in header.split(',') {
        match part.trim().split_once('=') {
            Some(("t", v)) => ts = v.parse::<i64>().ok(),
            Some(("v1", v)) => sigs.push(hex::decode(v).map_err(|_| VerifyError::Malformed)?),
            _ => {}
        }
    }
    let ts = ts.ok_or(VerifyError::Malformed)?;
    if sigs.is_empty() {
        return Err(VerifyError::Malformed);
    }
    // `ts` is the sender's: `abs_diff` cannot overflow, as `now - ts` can.
    if now.abs_diff(ts) > tolerance_secs.unsigned_abs() {
        return Err(VerifyError::Expired);
    }
    if sigs.iter().any(|s| mac(key, ts, body).verify_slice(s).is_ok()) { Ok(()) } else { Err(VerifyError::Mismatch) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let h = sign("k", 1000, b"{}");
        assert!(h.starts_with("t=1000,v1="));
        assert_eq!(verify(&h, "k", b"{}", 1010, 300), Ok(()));
        assert_eq!(verify(&h, "other", b"{}", 1010, 300), Err(VerifyError::Mismatch));
        assert_eq!(verify(&h, "k", b"{ }", 1010, 300), Err(VerifyError::Mismatch));
        assert_eq!(verify(&h, "k", b"{}", 2000, 300), Err(VerifyError::Expired));
        assert_eq!(verify("v1=00", "k", b"{}", 0, 300), Err(VerifyError::Malformed));
        assert_eq!(verify("t=1000", "k", b"{}", 1000, 300), Err(VerifyError::Malformed), "no signature");
        assert_eq!(verify(&format!("{h},v0=ignored"), "k", b"{}", 1010, 300), Ok(()), "unknown parts are ignored");
        // A timestamp whose distance from now does not fit an i64 is refused, not an overflow.
        assert_eq!(verify(&sign("k", i64::MIN, b"{}"), "k", b"{}", 1000, 300), Err(VerifyError::Expired));
    }
}
