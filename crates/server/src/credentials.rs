//! Credential helpers shared by the login flow and self-service: TOTP seed
//! sealing, recovery codes, the passkey relying party of a host, and
//! one-time-code delivery.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use oauthz_authn::otp::{Channel, CodeHasher, OtpChallenge, OtpPolicy, Purpose};
use oauthz_authn::passkey::{Passkey, PasskeyService};
use oauthz_authn::sender::{EmailMessage, SmsMessage};
use oauthz_authn::totp::Totp;
use oauthz_domain::User;
use oauthz_store::credentials::{self, Credential, Kind};
use oauthz_store::otp::NewChallenge;
use oauthz_zid::{FlowId, OtpId, TenantId, UserId};
use rand::RngCore;
use serde_json::{Value, json};

use crate::error::ApiError;
use crate::state::AppState;
use crate::tenancy::Tenancy;

// ---------------------------------------------------------------------------
// TOTP
// ---------------------------------------------------------------------------

fn totp_context(user_id: UserId) -> String {
    format!("totp:{user_id}")
}

/// Credential data for a TOTP authenticator: the seed, sealed.
pub fn seal_totp(s: &AppState, user_id: UserId, totp: &Totp) -> Value {
    let plain = serde_json::to_vec(totp).expect("serializable");
    json!({"sealed": STANDARD.encode(s.sealer.seal(&totp_context(user_id), &plain))})
}

pub fn open_totp(s: &AppState, c: &Credential) -> Result<Totp, ApiError> {
    let sealed =
        c.data.get("sealed").and_then(Value::as_str).and_then(|b| STANDARD.decode(b).ok()).ok_or_else(|| ApiError::internal("totp credential without seed"))?;
    let plain = s.sealer.open(&totp_context(c.user_id), &sealed).map_err(|e| ApiError::internal(e.to_string()))?;
    serde_json::from_slice(&plain).map_err(|e| ApiError::internal(e.to_string()))
}

/// Checks a TOTP code against a credential and records the step (replay
/// protection: a step is accepted at most once, even concurrently).
pub async fn verify_totp(s: &AppState, c: &Credential, code: &str) -> Result<bool, ApiError> {
    let totp = open_totp(s, c)?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp().max(0) as u64;
    let Some(step) = totp.verify(code.trim(), now, c.totp_last_step.map(|v| v.max(0) as u64)) else { return Ok(false) };
    let mut conn = s.db.acquire().await?;
    Ok(credentials::use_totp(&mut conn, c.id, step as i64).await?)
}

// ---------------------------------------------------------------------------
// Recovery codes
// ---------------------------------------------------------------------------

pub const RECOVERY_CODES: usize = 10;

fn normalize_recovery(code: &str) -> String {
    code.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).collect()
}

pub fn recovery_hash(s: &AppState, user_id: UserId, code: &str) -> String {
    use hmac::Mac;
    let key = s.sealer.derive_key("recovery-codes");
    let mut m = hmac::Hmac::<sha2::Sha256>::new_from_slice(&key).expect("any key length");
    m.update(user_id.to_string().as_bytes());
    m.update(b":");
    m.update(normalize_recovery(code).as_bytes());
    hex::encode(m.finalize().into_bytes())
}

/// Generates a new set of recovery codes; returns the plaintext codes (shown
/// once) and the credential data holding their hashes.
pub fn new_recovery_codes(s: &AppState, user_id: UserId) -> (Vec<String>, Value) {
    let alphabet = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut rng = rand::rng();
    let codes: Vec<String> = (0..RECOVERY_CODES)
        .map(|_| {
            let mut b = [0u8; 10];
            rng.fill_bytes(&mut b);
            let chars: String = b.iter().map(|x| alphabet[*x as usize % alphabet.len()] as char).collect();
            format!("{}-{}", &chars[..5], &chars[5..])
        })
        .collect();
    let hashes: Vec<String> = codes.iter().map(|c| recovery_hash(s, user_id, c)).collect();
    (codes, json!({"hashes": hashes}))
}

// ---------------------------------------------------------------------------
// Passkeys
// ---------------------------------------------------------------------------

/// The relying party for the host the user is on (its issuer origin).
pub async fn passkey_service(s: &AppState, t: &Tenancy) -> Result<PasskeyService, ApiError> {
    let origin = url::Url::parse(&t.issuer).map_err(|e| ApiError::internal(e.to_string()))?;
    let host = origin.host_str().unwrap_or_default().to_owned();
    let name = oauthz_store::tenants::get(&s.db, t.tenant_id).await.map(|t| t.name).unwrap_or_else(|_| "oauthz".into());
    let shared = oauthz_store::tenants::settings(&s.db, t.tenant_id).await?.passkey_rp_id;
    match shared {
        // One RP ID across the tenant's hosts (related origins).
        Some(rp) if rp != host => PasskeyService::with_related_origin(&rp, &t.issuer, &name),
        _ => PasskeyService::new(&host, &t.issuer, &name),
    }
    .map_err(|e| ApiError::internal(e.to_string()))
}

/// Every origin a tenant is served on: its own host, its root orgs' hosts
/// and its verified custom domains, as `(host, origin)`.
pub async fn tenant_origins(s: &AppState, tenant_id: TenantId, tenant_slug: &str) -> Result<Vec<(String, String)>, ApiError> {
    let u = &s.config.public_url;
    let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
    let base = s.config.base_domain();
    let host = format!("{tenant_slug}.{base}");
    let mut out = vec![(host.clone(), format!("{}://{host}{port}", u.scheme()))];
    // The default tenant is also served on the public URL's own host.
    if tenant_slug == s.config.default_tenant_slug
        && let Some(h) = u.host_str()
    {
        out.insert(0, (h.to_owned(), format!("{}://{h}{port}", u.scheme())));
    }
    for o in oauthz_store::orgs::list(&s.db, tenant_id, None, oauthz_store::Keyset::ALL).await? {
        if o.parent_id.is_none() {
            let h = format!("{}.{host}", o.slug);
            out.push((h.clone(), format!("{}://{h}{port}", u.scheme())));
        }
    }
    for d in oauthz_store::domains::list(&s.db, tenant_id, None).await? {
        if d.status == oauthz_domain::DomainStatus::Verified {
            out.push((d.hostname.clone(), format!("https://{}", d.hostname)));
        }
    }
    Ok(out)
}

pub fn passkey_of(c: &Credential) -> Result<Passkey, ApiError> {
    serde_json::from_value(c.data.get("passkey").cloned().unwrap_or_default()).map_err(|e| ApiError::internal(format!("stored passkey: {e}")))
}

pub fn passkey_data(p: &Passkey) -> Value {
    json!({"passkey": p})
}

pub fn passkey_lookup(cred_id: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(cred_id)
}

pub async fn user_passkeys(s: &AppState, tenant_id: TenantId, user_id: UserId) -> Result<Vec<(Credential, Passkey)>, ApiError> {
    credentials::of_user(&s.db, tenant_id, user_id, Some(Kind::Passkey)).await?.into_iter().map(|c| passkey_of(&c).map(|p| (c, p))).collect()
}

/// WebAuthn user handle of a user: its zid's UUID.
pub fn user_handle(user_id: UserId) -> oauthz_authn::passkey::Uuid {
    let z: oauthz_zid::Zid = user_id.into();
    oauthz_authn::passkey::Uuid::from_u128(z.raw_id())
}

// ---------------------------------------------------------------------------
// One-time codes
// ---------------------------------------------------------------------------

pub fn code_hasher(s: &AppState) -> CodeHasher {
    CodeHasher::new(s.sealer.derive_key("otp-codes").to_vec())
}

fn purpose_str(p: Purpose) -> &'static str {
    match p {
        Purpose::Login => "login",
        Purpose::VerifyEmail => "verify_email",
        Purpose::VerifyPhone => "verify_phone",
        Purpose::Recovery => "recovery",
        Purpose::MfaSetup => "mfa_setup",
    }
}

/// Maximum codes sent to one destination per 10 minutes.
pub const MAX_CODES_PER_WINDOW: i64 = 5;
/// Per-destination send limits: a 30 s cooldown, 5 codes per 10 minutes
/// per tenant and 20 per hour across tenants (one address used to bomb
/// someone through many tenants).
pub const SEND_LIMITS: oauthz_store::otp::SendLimits =
    oauthz_store::otp::SendLimits { cooldown_secs: 30, per_window: MAX_CODES_PER_WINDOW, window_secs: 600, global_per_hour: 20 };

/// Issues a challenge and sends the code. With `user = None` (unknown
/// login) the challenge is recorded but nothing is sent, so responses do
/// not reveal whether an account exists.
#[allow(clippy::too_many_arguments)]
pub async fn send_code(
    s: &AppState,
    t: &Tenancy,
    user: Option<&User>,
    channel: Channel,
    purpose: Purpose,
    destination: &str,
    flow: Option<FlowId>,
    link: Option<&str>,
) -> Result<OtpId, ApiError> {
    let oid = OtpId::generate();
    let policy = OtpPolicy::default();
    let now = time::OffsetDateTime::now_utc();
    let ch = match channel {
        Channel::Email => "email",
        Channel::Sms => "sms",
    };
    let (challenge, code) = OtpChallenge::issue(oid.to_string(), channel, purpose, destination.to_owned(), &policy, &code_hasher(s), now);
    let throttled = oauthz_store::otp::insert_throttled(
        &s.db,
        NewChallenge {
            id: oid,
            tenant_id: t.tenant_id,
            user_id: user.map(|u| u.id),
            channel: ch,
            purpose: purpose_str(purpose),
            destination,
            code_hash: &challenge.code_hash,
            max_attempts: policy.max_attempts as i32,
            expires_at: challenge.expires_at,
            flow_id: flow,
        },
        SEND_LIMITS,
    )
    .await?;
    match throttled {
        Ok(()) => {}
        Err(oauthz_store::otp::Throttled::Cooldown) => {
            return Err(ApiError::new(
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                "too_many_codes",
                "a code was just sent; wait a moment before asking for another",
            ));
        }
        Err(oauthz_store::otp::Throttled::Window) => {
            return Err(ApiError::new(axum::http::StatusCode::TOO_MANY_REQUESTS, "too_many_codes", "too many codes requested; wait a few minutes"));
        }
    }
    if user.is_none() {
        return Ok(oid);
    }
    let brand = crate::routes::effective_branding(s, t).await.ok().and_then(|b| b.display_name).unwrap_or_else(|| "oauthz".into());
    let what = match purpose {
        Purpose::Login | Purpose::MfaSetup => "sign-in",
        Purpose::VerifyEmail | Purpose::VerifyPhone => "verification",
        Purpose::Recovery => "account recovery",
    };
    let minutes = policy.ttl.whole_minutes();
    match channel {
        Channel::Email => {
            // Magic link: the same code, in a link back to the flow.
            let url = link.map(|l| format!("{l}?code={code}"));
            let (link_text, link_html) = match &url {
                Some(u) => (
                    format!("\n\nOr sign in with this link, in the browser where you started:\n{u}"),
                    format!("<p><a href=\"{0}\">Sign in</a> (open it in the browser where you started)</p>", crate::oauth::authorize::html_escape(u)),
                ),
                None => (String::new(), String::new()),
            };
            let msg = EmailMessage {
                to: destination.to_owned(),
                subject: format!("Your {brand} {what} code: {code}"),
                text: format!(
                    "Your {brand} {what} code is {code}{link_text}\n\nIt expires in {minutes} minutes. If you did not request it, ignore this email."
                ),
                html: Some(format!(
                    "<p>Your {brand} {what} code is</p><p style=\"font-size:28px;font-weight:600;letter-spacing:4px\">{code}</p>{link_html}\
                     <p>It expires in {minutes} minutes. If you did not request it, ignore this email.</p>",
                    brand = crate::oauth::authorize::html_escape(&brand)
                )),
            };
            crate::providers::send_email(s, t.tenant_id, &msg).await?;
        }
        Channel::Sms => {
            let msg = SmsMessage { to: destination.to_owned(), text: format!("{code} is your {brand} {what} code. It expires in {minutes} minutes.") };
            crate::providers::send_sms(s, t.tenant_id, &msg).await?;
        }
    }
    let audit = oauthz_store::AuditCtx { tenant_id: t.tenant_id, actor: oauthz_store::Actor::system(), meta: Default::default() };
    oauthz_store::audit::record(
        &s.db,
        audit,
        [oauthz_store::Event::new(oauthz_store::EventType::OtpSent)
            .resource(user.map(|u| u.id).expect("checked"))
            .data(json!({"channel": ch, "purpose": purpose_str(purpose), "otp_id": oid}))],
    )
    .await?;
    Ok(oid)
}

/// Verifies a code against a challenge. Returns the challenge's user and
/// purpose on success. Attempts are counted under a row lock.
pub async fn verify_code(s: &AppState, t: &Tenancy, oid: OtpId, code: &str) -> Result<Option<(Option<UserId>, String, String)>, ApiError> {
    let mut tx = s.db.begin().await?;
    let Some(c) = oauthz_store::otp::lock(&mut tx, t.tenant_id, oid).await? else { return Ok(None) };
    let mut ch = OtpChallenge {
        id: c.id.to_string(),
        channel: if c.channel == "sms" { Channel::Sms } else { Channel::Email },
        purpose: Purpose::Login,
        destination: c.destination.clone(),
        code_hash: c.code_hash,
        attempts: c.attempts.max(0) as u32,
        max_attempts: c.max_attempts.max(0) as u32,
        expires_at: c.expires_at,
        consumed: c.consumed,
    };
    let verdict = ch.verify(code, &code_hasher(s), time::OffsetDateTime::now_utc());
    oauthz_store::otp::save_state(&mut tx, oid, ch.attempts as i32, ch.consumed).await?;
    tx.commit().await?;
    Ok((verdict == oauthz_authn::otp::Verdict::Accepted && c.user_id.is_some()).then_some((c.user_id, c.purpose, c.channel)))
}
