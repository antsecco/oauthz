//! A software WebAuthn authenticator for tests: one ES256 credential,
//! `none` attestation, user verification asserted. It answers the JSON
//! options `webauthn-rs` sends with the JSON the browser would send back.
//! Shared by the server's HTTP tests and the authn crate's unit tests.
#![allow(dead_code)]

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::{Value, json};

pub struct SoftPasskey {
    key: EcdsaKeyPair,
    pub cred_id: Vec<u8>,
    /// The user handle from registration (sent back on authentication).
    pub user_handle: Option<String>,
    /// Flags of the next assertion (UP | UV by default).
    pub flags: u8,
    /// Signature counter: 0 at registration, raised by each assertion.
    pub counter: u32,
    /// An authenticator without a counter: every assertion sends 0.
    pub counterless: bool,
}

fn head(major: u8, n: usize) -> Vec<u8> {
    let m = major << 5;
    match n {
        0..=23 => vec![m | n as u8],
        24..=255 => vec![m | 24, n as u8],
        _ => [vec![m | 25], (n as u16).to_be_bytes().to_vec()].concat(),
    }
}

fn int(i: i64) -> Vec<u8> {
    if i >= 0 { head(0, i as usize) } else { head(1, (-1 - i) as usize) }
}

fn bytes(b: &[u8]) -> Vec<u8> {
    [head(2, b.len()), b.to_vec()].concat()
}

fn text(s: &str) -> Vec<u8> {
    [head(3, s.len()), s.as_bytes().to_vec()].concat()
}

fn map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = head(5, entries.len());
    for (k, v) in entries {
        out.extend_from_slice(k);
        out.extend_from_slice(v);
    }
    out
}

fn sha256(b: &[u8]) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b).as_ref().to_vec()
}

/// The `publicKey` member of a ceremony's options (or the options themselves).
fn public_key(options: &Value) -> &Value {
    options.get("publicKey").unwrap_or(options)
}

impl Default for SoftPasskey {
    fn default() -> Self {
        Self::new()
    }
}

impl SoftPasskey {
    pub fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
        let mut cred_id = vec![0u8; 16];
        aws_lc_rs::rand::fill(&mut cred_id).unwrap();
        Self { key, cred_id, user_handle: None, flags: 0x05, counter: 0, counterless: false }
    }

    fn client_data(kind: &str, options: &Value, origin: &str) -> Vec<u8> {
        let challenge = public_key(options)["challenge"].as_str().expect("challenge");
        json!({"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false}).to_string().into_bytes()
    }

    /// Answers registration options (`navigator.credentials.create`).
    pub fn register(&mut self, options: &Value, origin: &str) -> Value {
        let pk = public_key(options);
        let rp_id = pk["rp"]["id"].as_str().expect("rp.id");
        self.user_handle = pk["user"]["id"].as_str().map(str::to_owned);
        let point = self.key.public_key().as_ref();
        let cose = map(&[(int(1), int(2)), (int(3), int(-7)), (int(-1), int(1)), (int(-2), bytes(&point[1..33])), (int(-3), bytes(&point[33..65]))]);
        // UP | UV | AT; a zero AAGUID and sign count.
        let mut auth_data = sha256(rp_id.as_bytes());
        auth_data.push(0x45);
        auth_data.extend_from_slice(&[0, 0, 0, 0]);
        auth_data.extend_from_slice(&[0u8; 16]);
        auth_data.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.cred_id);
        auth_data.extend_from_slice(&cose);
        let attestation = map(&[(text("fmt"), text("none")), (text("attStmt"), map(&[])), (text("authData"), bytes(&auth_data))]);
        let id = B64.encode(&self.cred_id);
        json!({
            "id": id, "rawId": id, "type": "public-key", "extensions": {},
            "response": {"attestationObject": B64.encode(attestation), "clientDataJSON": B64.encode(Self::client_data("webauthn.create", options, origin))},
        })
    }

    /// Answers authentication options (`navigator.credentials.get`).
    pub fn authenticate(&mut self, options: &Value, origin: &str) -> Value {
        let rp_id = public_key(options)["rpId"].as_str().expect("rpId");
        if !self.counterless {
            self.counter += 1;
        }
        let mut auth_data = sha256(rp_id.as_bytes());
        auth_data.push(self.flags);
        auth_data.extend_from_slice(&self.counter.to_be_bytes());
        let client_data = Self::client_data("webauthn.get", options, origin);
        let signed = [auth_data.clone(), sha256(&client_data)].concat();
        let sig = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        let id = B64.encode(&self.cred_id);
        json!({
            "id": id, "rawId": id, "type": "public-key", "extensions": {},
            "response": {
                "authenticatorData": B64.encode(&auth_data), "clientDataJSON": B64.encode(&client_data),
                "signature": B64.encode(sig.as_ref()), "userHandle": self.user_handle,
            },
        })
    }
}
