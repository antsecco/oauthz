//! Authentication steps of the login flow.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use oauthz_authn::captcha::Expectation;
use oauthz_authn::otp::{Channel, Purpose};
use oauthz_authn::passkey::{DiscoverableAuthentication, PasskeyAuthentication, PublicKeyCredential};
use oauthz_authn::totp::Totp;
use oauthz_domain::{AuthMethod, User, UserState};
use oauthz_store::credentials::{self, Kind, NewCredential};
use oauthz_store::{Actor, ActorKind, AuditCtx, AuditedTx};
use oauthz_zid::OtpId;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{FlowCtx, Reply, StageName, advance, assess, begin_attempt, fail_step, load, refuse_if_locked, step_done};
use crate::auth::Meta;
use crate::credentials as creds;
use crate::error::ApiError;
use crate::error::Internal as _;
use crate::state::AppState;
use crate::tenancy::Tenancy;

macro_rules! tri {
    ($s:expr, $reply:expr, $id:expr, $e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return $reply.error(&$s, &$id, ApiError::from(e)),
        }
    };
}

fn host_of(t: &Tenancy) -> Option<String> {
    url::Url::parse(&t.issuer).ok().and_then(|u| u.host_str().map(str::to_owned))
}

async fn captcha(s: &AppState, t: &Tenancy, ctx: &FlowCtx, token: Option<&str>, meta: &oauthz_store::RequestMeta, action: &str) -> Result<(), ApiError> {
    // CAPTCHAs guard only the unauthenticated first step.
    if ctx.user.is_some() {
        return Ok(());
    }
    let host = host_of(t);
    crate::providers::check_captcha(
        s,
        t.tenant_id,
        ctx.settings.login.captcha,
        token,
        Expectation { remote_ip: meta.ip, hostname: host.as_deref(), action: Some(action) },
    )
    .await
}

fn method_enabled(_ctx: &FlowCtx, enabled: bool) -> Result<(), ApiError> {
    if enabled { Ok(()) } else { Err(ApiError::new(StatusCode::BAD_REQUEST, "method_disabled", "this sign-in method is not enabled")) }
}

/// Is `method` one the flow currently offers?
async fn offered(s: &AppState, t: &Tenancy, ctx: &FlowCtx, meta: &oauthz_store::RequestMeta, m: super::Method) -> Result<(), ApiError> {
    let a = assess(s, t, ctx, meta).await?;
    if a.methods.contains(&m) {
        Ok(())
    } else if a.stage == StageName::Complete {
        Err(ApiError::new(StatusCode::CONFLICT, "nothing_to_do", "no further verification is needed"))
    } else {
        Err(ApiError::new(StatusCode::BAD_REQUEST, "method_not_offered", "this method cannot be used at this step"))
    }
}

// ---------------------------------------------------------------------------
// Password
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct PasswordStep {
    /// Ignored once the flow has identified the user.
    #[serde(default)]
    username: String,
    password: String,
    captcha_token: Option<String>,
}

pub async fn password(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let reply = Reply::from_headers(&headers);
    let step: PasswordStep = tri!(s, reply, id, reply.parse(&body));
    let ctx = tri!(s, reply, id, load(&s, &t, &headers, &id).await);
    tri!(s, reply, id, method_enabled(&ctx, ctx.settings.login.password));
    if ctx.user.is_some() {
        tri!(s, reply, id, offered(&s, &t, &ctx, &meta, super::Method::Password).await);
    }
    tri!(s, reply, id, captcha(&s, &t, &ctx, step.captcha_token.as_deref(), &meta, "login").await);

    // Resolve the account: the flow's user, or the typed login name.
    let (user, phc) = match &ctx.user {
        Some(u) => (Some(u.clone()), tri!(s, reply, id, oauthz_store::users::password_hash(&s.db, u.id).await)),
        None => match tri!(s, reply, id, oauthz_store::users::find_for_password_login(&s.db, t.tenant_id, step.username.trim()).await) {
            Some((u, p)) => (Some(u), p),
            None => (None, None),
        },
    };
    tri!(s, reply, id, begin_attempt(&s, &t, &ctx, &meta, user.as_ref(), "password").await);
    let pw = step.password.clone();
    let phc2 = phc.clone();
    // Always hash (dummy hash for unknown users) so timing does not reveal accounts.
    let ok = s.verify_password(pw, phc2).await;
    let user = match user {
        Some(u) if ok && u.state == UserState::Active => u,
        other => {
            // LDAP directories offered on this flow, with the same password.
            let login = match &ctx.user {
                Some(u) => u.username.as_deref().or(u.email.as_deref()).unwrap_or_default().to_owned(),
                None => step.username.trim().to_owned(),
            };
            match ldap_sign_in(&s, &t, &ctx, &meta, &login, &step.password).await {
                Ok(true) => return advance(&s, &t, &id, &headers, &meta, reply, None).await,
                Ok(false) => {}
                Err(e) => return reply.error(&s, &id, e),
            }
            let reason = match &other {
                None => "unknown_user",
                Some(_) if !ok => "bad_password",
                Some(_) => "inactive_user",
            };
            return reply.error(&s, &id, fail_step(&s, &t, &ctx, &meta, other.as_ref(), "password", reason).await);
        }
    };
    let used_email = ctx.user.is_none() && step.username.contains('@');
    tri!(s, reply, id, super::register::password_step_done(&s, &t, &ctx, &user, used_email).await);
    advance(&s, &t, &id, &headers, &meta, reply, None).await
}

/// Tries the flow's LDAP directories in turn. `Ok(true)`: a directory
/// accepted the password and the sign-in step is done. Directory errors
/// are logged and the next directory is tried; account rules (linking,
/// confinement) end the attempt with their error.
async fn ldap_sign_in(s: &AppState, t: &Tenancy, ctx: &FlowCtx, meta: &oauthz_store::RequestMeta, login: &str, password: &str) -> Result<bool, ApiError> {
    for idp in super::federation::directories(s, t, ctx.target.org_id()).await? {
        let service = super::federation::client_secret(s, &idp)?;
        match super::ldap::authenticate(s, &idp, service.as_deref(), login, password).await {
            Ok(Some(ext)) => {
                super::federation::finish(s, t, meta, ctx, &idp, &ext).await?;
                return Ok(true);
            }
            Ok(None) => {}
            Err(e) => tracing::warn!(idp = %idp.id, error = %e.detail, "LDAP directory unavailable"),
        }
    }
    Ok(false)
}

// ---------------------------------------------------------------------------
// Email / SMS one-time codes
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct OtpSend {
    channel: Channel,
    /// Login name, when the flow has not identified the user yet.
    login: Option<String>,
    captcha_token: Option<String>,
}

pub async fn otp_send(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let reply = Reply::from_headers(&headers);
    let step: OtpSend = tri!(s, reply, id, reply.parse(&body));
    let ctx = tri!(s, reply, id, load(&s, &t, &headers, &id).await);
    let l = &ctx.settings.login;
    let verify_email = step.channel == Channel::Email && ctx.flow.state.get("verify_email").and_then(Value::as_bool) == Some(true);
    let email_available = if step.channel == Channel::Email { tri!(s, reply, id, crate::providers::email(&s, t.tenant_id).await).is_some() } else { true };
    tri!(
        s,
        reply,
        id,
        method_enabled(
            &ctx,
            match step.channel {
                Channel::Email => (l.email_otp || verify_email) && email_available,
                Channel::Sms => l.sms_otp,
            }
        )
    );
    if ctx.user.is_some() && !verify_email {
        let m = match step.channel {
            Channel::Email => super::Method::EmailOtp,
            Channel::Sms => super::Method::SmsOtp,
        };
        tri!(s, reply, id, offered(&s, &t, &ctx, &meta, m).await);
    }
    if !verify_email {
        tri!(s, reply, id, captcha(&s, &t, &ctx, step.captcha_token.as_deref(), &meta, "login").await);
    }

    let user = match &ctx.user {
        Some(u) => Some(u.clone()),
        None => tri!(s, reply, id, oauthz_store::users::find_by_login(&s.db, t.tenant_id, step.login.as_deref().unwrap_or_default().trim()).await),
    };
    // Where to send: only verified addresses (except for email verification itself).
    let destination = user.as_ref().and_then(|u| match step.channel {
        Channel::Email if u.email_verified || verify_email => u.email.clone(),
        Channel::Sms if u.phone_verified => u.phone.clone(),
        _ => None,
    });
    let active = user.as_ref().is_some_and(|u| u.state == UserState::Active);
    let (send_to, dest) = match (destination, active) {
        (Some(d), true) => (user.as_ref(), d),
        // Unknown account or no verified address: record a dead challenge.
        _ => (None, step.login.clone().unwrap_or_default()),
    };
    let purpose = if verify_email { Purpose::VerifyEmail } else { Purpose::Login };
    let link = (purpose == Purpose::Login && step.channel == Channel::Email && l.magic_link).then(|| {
        s.config.routes.public_url(&t.issuer, &format!("/login/flows/{}/otp/link", url::form_urlencoded::byte_serialize(id.as_bytes()).collect::<String>()))
    });
    let oid = tri!(s, reply, id, creds::send_code(&s, &t, send_to, step.channel, purpose, &dest, Some(ctx.flow.id), link.as_deref()).await);
    let mut state = ctx.flow.state.clone();
    state["otp"] = json!(oid);
    tri!(s, reply, id, oauthz_store::oauth::set_flow_state(&s.db, ctx.flow.id, &state).await);
    match reply {
        Reply::Form => axum::response::Redirect::to(
            &s.config.routes.public(&format!("/login?flow={}&otp=sent", url::form_urlencoded::byte_serialize(id.as_bytes()).collect::<String>())),
        )
        .into_response(),
        Reply::Json => axum::Json(json!({"status": "code_sent", "channel": step.channel})).into_response(),
    }
}

#[derive(Deserialize)]
struct CodeStep {
    code: String,
}

pub async fn otp_verify(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let reply = Reply::from_headers(&headers);
    let step: CodeStep = tri!(s, reply, id, reply.parse(&body));
    verify_otp(&s, &t, &meta, &headers, &id, &step.code, reply, false).await
}

#[derive(Deserialize)]
pub struct LinkQuery {
    code: Option<String>,
}

/// Magic link: the emailed sign-in link. It carries the code of the flow's
/// current email challenge and completes the step only in the browser
/// holding the flow cookie (a forwarded link, or a mail scanner fetching
/// it, gets nowhere and uses no attempt).
pub async fn otp_link(
    State(s): State<AppState>,
    t: Tenancy,
    Meta(meta): Meta,
    headers: HeaderMap,
    Path(id): Path<String>,
    axum::extract::Query(q): axum::extract::Query<LinkQuery>,
) -> Response {
    let reply = Reply::Form;
    verify_otp(&s, &t, &meta, &headers, &id, q.code.as_deref().unwrap_or_default(), reply, true).await
}

#[allow(clippy::too_many_arguments)]
async fn verify_otp(
    s: &AppState,
    t: &Tenancy,
    meta: &oauthz_store::RequestMeta,
    headers: &HeaderMap,
    id: &str,
    code: &str,
    reply: Reply,
    link: bool,
) -> Response {
    let (s, t, id) = (s.clone(), t.clone(), id.to_owned());
    let ctx = tri!(s, reply, id, load(&s, &t, headers, &id).await);
    if link {
        let email_available = tri!(s, reply, id, crate::providers::email(&s, t.tenant_id).await).is_some();
        tri!(s, reply, id, method_enabled(&ctx, ctx.settings.login.email_otp && ctx.settings.login.magic_link && email_available));
    }
    let Some(oid) = ctx.flow.state.get("otp").and_then(Value::as_str).and_then(|o| o.parse::<OtpId>().ok()) else {
        return reply.error(&s, &id, ApiError::bad_request("request a code first"));
    };
    tri!(s, reply, id, begin_attempt(&s, &t, &ctx, meta, ctx.user.as_ref(), "email_otp").await);
    let verified = tri!(s, reply, id, creds::verify_code(&s, &t, oid, code).await);
    let allowed = |p: &str| if link { p == "login" } else { p == "login" || p == "verify_email" };
    let Some((Some(uid), purpose, channel)) = verified.filter(|(_, p, c)| allowed(p) && (!link || c == "email")) else {
        let e = fail_step(&s, &t, &ctx, meta, ctx.user.as_ref(), "otp", "bad_code").await;
        return reply.error(&s, &id, e);
    };
    let user = tri!(s, reply, id, oauthz_store::users::get(&s.db, t.tenant_id, uid).await);
    if user.state != UserState::Active || ctx.user.as_ref().is_some_and(|u| u.id != user.id) {
        let e = fail_step(&s, &t, &ctx, meta, Some(&user), "otp", "inactive_or_mismatch").await;
        return reply.error(&s, &id, e);
    }
    // A first step learns the account from the code: the lock applies now.
    if ctx.user.is_none() {
        tri!(s, reply, id, refuse_if_locked(&s, &t, &ctx, meta, &user, "email_otp").await);
    }
    if purpose == "verify_email" {
        let audit = AuditCtx {
            tenant_id: t.tenant_id,
            actor: Actor { kind: ActorKind::User, id: Some(user.id.into()), cred_id: None, impersonator: None },
            meta: meta.clone(),
        };
        let r = async {
            let mut tx = AuditedTx::begin(&s.db, audit).await?;
            oauthz_store::users::set_verified(&mut tx, user.id, true, false).await?;
            tx.commit().await?;
            Ok::<_, oauthz_store::StoreError>(())
        }
        .await;
        tri!(s, reply, id, r);
    }
    let method = match (link, channel.as_str()) {
        (true, _) => AuthMethod::MagicLink,
        (false, "sms") => AuthMethod::SmsOtp,
        _ => AuthMethod::EmailOtp,
    };
    tri!(s, reply, id, step_done(&s, &ctx, &user, method, None).await);
    advance(&s, &t, &id, headers, meta, reply, None).await
}

// ---------------------------------------------------------------------------
// TOTP (and in-flow enrollment)
// ---------------------------------------------------------------------------

/// Starts TOTP enrollment when the flow requires MFA and the user has no
/// second factor. Returns the secret and `otpauth://` URI (shown once).
pub async fn totp_enroll(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let reply = Reply::Json;
    let ctx = tri!(s, reply, id, load(&s, &t, &headers, &id).await);
    let a = tri!(s, reply, id, assess(&s, &t, &ctx, &meta).await);
    let Some(user) = ctx.user.clone().filter(|_| a.stage == StageName::EnrollTotp) else {
        return ApiError::bad_request("enrollment is not offered at this step").into_response();
    };
    let totp = Totp::generate();
    let audit = AuditCtx {
        tenant_id: t.tenant_id,
        actor: Actor { kind: ActorKind::User, id: Some(user.id.into()), cred_id: None, impersonator: None },
        meta: meta.clone(),
    };
    let data = creds::seal_totp(&s, user.id, &totp);
    let r = async {
        let mut tx = AuditedTx::begin(&s.db, audit).await?;
        let cid = credentials::add(
            &mut tx,
            NewCredential { user_id: user.id, kind: Kind::Totp, name: Some("Authenticator app"), lookup_key: None, data, confirmed: false },
        )
        .await?;
        tx.commit().await?;
        Ok::<_, oauthz_store::StoreError>(cid)
    }
    .await;
    let cid = tri!(s, reply, id, r);
    let mut state = ctx.flow.state.clone();
    state["enroll_totp"] = json!(cid);
    tri!(s, reply, id, oauthz_store::oauth::set_flow_state(&s.db, ctx.flow.id, &state).await);
    let issuer = crate::routes::effective_branding(&s, &t).await.ok().and_then(|b| b.display_name).unwrap_or_else(|| t.tenant_slug.clone());
    let account = user.email.clone().or(user.username.clone()).unwrap_or_default();
    axum::Json(json!({"secret": totp.secret_base32(), "uri": totp.provisioning_uri(&issuer, &account)})).into_response()
}

pub async fn totp(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let reply = Reply::from_headers(&headers);
    let step: CodeStep = tri!(s, reply, id, reply.parse(&body));
    let ctx = tri!(s, reply, id, load(&s, &t, &headers, &id).await);
    let Some(user) = ctx.user.clone() else { return reply.error(&s, &id, ApiError::bad_request("identify first")) };
    tri!(s, reply, id, begin_attempt(&s, &t, &ctx, &meta, Some(&user), "totp").await);

    // Enrollment confirmation?
    let pending = ctx.flow.state.get("enroll_totp").and_then(Value::as_str).and_then(|c| c.parse().ok());
    let mut extra = None;
    if let Some(cid) = pending {
        let c = tri!(s, reply, id, credentials::get(&s.db, t.tenant_id, cid).await);
        if c.user_id != user.id || c.confirmed {
            return reply.error(&s, &id, ApiError::bad_request("no pending enrollment"));
        }
        let totp = tri!(s, reply, id, creds::open_totp(&s, &c));
        let now = time::OffsetDateTime::now_utc().unix_timestamp().max(0) as u64;
        let Some(step_no) = totp.verify(step.code.trim(), now, None) else {
            let e = fail_step(&s, &t, &ctx, &meta, Some(&user), "totp", "bad_code").await;
            return reply.error(&s, &id, e);
        };
        let audit = AuditCtx {
            tenant_id: t.tenant_id,
            actor: Actor { kind: ActorKind::User, id: Some(user.id.into()), cred_id: None, impersonator: None },
            meta: meta.clone(),
        };
        let with_codes = ctx.settings.login.recovery_codes;
        let r = async {
            let mut tx = AuditedTx::begin(&s.db, audit).await?;
            credentials::confirm(&mut tx, user.id, cid, Some(step_no as i64)).await?;
            let mut codes = None;
            if with_codes && credentials::of_user(&s.db, t.tenant_id, user.id, Some(Kind::RecoveryCodes)).await?.is_empty() {
                let (plain, data) = creds::new_recovery_codes(&s, user.id);
                credentials::add(&mut tx, NewCredential { user_id: user.id, kind: Kind::RecoveryCodes, name: None, lookup_key: None, data, confirmed: true })
                    .await?;
                codes = Some(plain);
            }
            tx.commit().await?;
            Ok::<_, oauthz_store::StoreError>(codes)
        }
        .await;
        if let Some(codes) = tri!(s, reply, id, r) {
            extra = Some(json!({"recovery_codes": codes}));
        }
    } else {
        tri!(s, reply, id, offered(&s, &t, &ctx, &meta, super::Method::Totp).await);
        let list = tri!(s, reply, id, credentials::of_user(&s.db, t.tenant_id, user.id, Some(Kind::Totp)).await);
        let mut ok = false;
        for c in &list {
            if tri!(s, reply, id, creds::verify_totp(&s, c, &step.code).await) {
                ok = true;
                break;
            }
        }
        if !ok {
            let e = fail_step(&s, &t, &ctx, &meta, Some(&user), "totp", "bad_code").await;
            return reply.error(&s, &id, e);
        }
    }
    tri!(s, reply, id, step_done(&s, &ctx, &user, AuthMethod::Totp, None).await);
    advance(&s, &t, &id, &headers, &meta, reply, extra).await
}

// ---------------------------------------------------------------------------
// Recovery codes
// ---------------------------------------------------------------------------

pub async fn recovery(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let reply = Reply::from_headers(&headers);
    let step: CodeStep = tri!(s, reply, id, reply.parse(&body));
    let ctx = tri!(s, reply, id, load(&s, &t, &headers, &id).await);
    let Some(user) = ctx.user.clone() else { return reply.error(&s, &id, ApiError::bad_request("identify first")) };
    tri!(s, reply, id, offered(&s, &t, &ctx, &meta, super::Method::RecoveryCode).await);
    tri!(s, reply, id, begin_attempt(&s, &t, &ctx, &meta, Some(&user), "recovery").await);
    let h = creds::recovery_hash(&s, user.id, &step.code);
    let mut conn = tri!(s, reply, id, s.db.acquire().await);
    if !tri!(s, reply, id, credentials::use_recovery_code(&mut conn, user.id, &h).await) {
        let e = fail_step(&s, &t, &ctx, &meta, Some(&user), "recovery_code", "bad_code").await;
        return reply.error(&s, &id, e);
    }
    drop(conn);
    tri!(s, reply, id, step_done(&s, &ctx, &user, AuthMethod::RecoveryCode, None).await);
    advance(&s, &t, &id, &headers, &meta, reply, None).await
}

// ---------------------------------------------------------------------------
// Passkeys
// ---------------------------------------------------------------------------

/// WebAuthn request options: discoverable (usernameless) before the user is
/// known, else restricted to the user's passkeys.
pub async fn passkey_options(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let reply = Reply::Json;
    let ctx = tri!(s, reply, id, load(&s, &t, &headers, &id).await);
    tri!(s, reply, id, method_enabled(&ctx, ctx.settings.login.passkey));
    let svc = tri!(s, reply, id, creds::passkey_service(&s, &t).await);
    let mut state = ctx.flow.state.clone();
    let options = match &ctx.user {
        None => {
            let (opts, st) = tri!(s, reply, id, svc.start_discoverable().internal());
            state["passkey_discoverable"] = serde_json::to_value(&st).unwrap_or_default();
            opts
        }
        Some(u) => {
            tri!(s, reply, id, offered(&s, &t, &ctx, &meta, super::Method::Passkey).await);
            let keys: Vec<_> = tri!(s, reply, id, creds::user_passkeys(&s, t.tenant_id, u.id).await).into_iter().map(|(_, p)| p).collect();
            let (opts, st) = tri!(s, reply, id, svc.start_login(&keys).internal());
            state["passkey"] = serde_json::to_value(&st).unwrap_or_default();
            opts
        }
    };
    tri!(s, reply, id, oauthz_store::oauth::set_flow_state(&s.db, ctx.flow.id, &state).await);
    axum::Json(json!(options)).into_response()
}

#[derive(Deserialize)]
struct PasskeyStep {
    credential: PublicKeyCredential,
}

pub async fn passkey(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let reply = Reply::Json;
    let step: PasskeyStep = tri!(s, reply, id, reply.parse(&body));
    let ctx = tri!(s, reply, id, load(&s, &t, &headers, &id).await);
    tri!(s, reply, id, method_enabled(&ctx, ctx.settings.login.passkey));
    let svc = tri!(s, reply, id, creds::passkey_service(&s, &t).await);
    tri!(s, reply, id, begin_attempt(&s, &t, &ctx, &meta, None, "passkey").await);

    let fail = |user: Option<User>, reason: &'static str| {
        let (s, t, ctx, meta) = (&s, &t, &ctx, &meta);
        async move { fail_step(s, t, ctx, meta, user.as_ref(), "passkey", reason).await }
    };

    let (user, cred, result) = match &ctx.user {
        None => {
            let Some(st) = ctx.flow.state.get("passkey_discoverable").cloned().and_then(|v| serde_json::from_value::<DiscoverableAuthentication>(v).ok())
            else {
                return reply.error(&s, &id, ApiError::bad_request("request passkey options first"));
            };
            let (handle, cred_id) = match svc.identify(&step.credential) {
                Ok(v) => v,
                Err(_) => return reply.error(&s, &id, fail(None, "bad_assertion").await),
            };
            let lookup = creds::passkey_lookup(cred_id);
            let Some(cred) = tri!(s, reply, id, credentials::passkey_by_lookup(&s.db, t.tenant_id, &lookup).await) else {
                return reply.error(&s, &id, fail(None, "unknown_passkey").await);
            };
            if creds::user_handle(cred.user_id) != handle {
                return reply.error(&s, &id, fail(None, "handle_mismatch").await);
            }
            let user = tri!(s, reply, id, oauthz_store::users::get(&s.db, t.tenant_id, cred.user_id).await);
            let pk = tri!(s, reply, id, creds::passkey_of(&cred));
            match svc.finish_discoverable(&step.credential, st, &pk) {
                Ok(r) => (user, cred, r),
                Err(_) => return reply.error(&s, &id, fail(Some(user), "bad_assertion").await),
            }
        }
        Some(u) => {
            let Some(st) = ctx.flow.state.get("passkey").cloned().and_then(|v| serde_json::from_value::<PasskeyAuthentication>(v).ok()) else {
                return reply.error(&s, &id, ApiError::bad_request("request passkey options first"));
            };
            let r = match svc.finish_login(&step.credential, &st) {
                Ok(r) => r,
                Err(_) => return reply.error(&s, &id, fail(Some(u.clone()), "bad_assertion").await),
            };
            let lookup = creds::passkey_lookup(&r.credential_id);
            let Some(cred) = tri!(s, reply, id, credentials::passkey_by_lookup(&s.db, t.tenant_id, &lookup).await).filter(|c| c.user_id == u.id) else {
                return reply.error(&s, &id, fail(Some(u.clone()), "unknown_passkey").await);
            };
            (u.clone(), cred, r)
        }
    };
    if user.state != UserState::Active {
        return reply.error(&s, &id, fail(Some(user), "inactive_user").await);
    }
    // Persist counter / backup-state changes.
    let mut data = None;
    if result.needs_update {
        let mut pk = tri!(s, reply, id, creds::passkey_of(&cred));
        pk.update_credential(&result.raw);
        data = Some(creds::passkey_data(&pk));
    }
    let mut conn = tri!(s, reply, id, s.db.acquire().await);
    tri!(s, reply, id, credentials::touch(&mut conn, cred.id, data.as_ref()).await);
    drop(conn);
    tri!(s, reply, id, step_done(&s, &ctx, &user, AuthMethod::Passkey, None).await);
    advance(&s, &t, &id, &headers, &meta, reply, None).await
}

// ---------------------------------------------------------------------------
// Forgotten password: a code to the verified email, then a new password
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ForgotStep {
    login: String,
    captcha_token: Option<String>,
}

/// Sends a reset code to the account's verified email. Answers the same
/// whether or not the account exists.
pub async fn password_forgot(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let reply = Reply::Json;
    let step: ForgotStep = tri!(s, reply, id, reply.parse(&body));
    let ctx = tri!(s, reply, id, load(&s, &t, &headers, &id).await);
    tri!(s, reply, id, method_enabled(&ctx, ctx.settings.login.password));
    tri!(s, reply, id, captcha(&s, &t, &ctx, step.captcha_token.as_deref(), &meta, "login").await);
    let login = step.login.trim();
    let user = tri!(s, reply, id, oauthz_store::users::find_by_login(&s.db, t.tenant_id, login).await)
        .filter(|u| u.state == UserState::Active && u.email_verified && u.email.is_some());
    let dest = user.as_ref().and_then(|u| u.email.clone()).unwrap_or_else(|| login.to_owned());
    let oid = tri!(s, reply, id, creds::send_code(&s, &t, user.as_ref(), Channel::Email, Purpose::Recovery, &dest, Some(ctx.flow.id), None).await);
    let mut state = ctx.flow.state.clone();
    state["reset_otp"] = json!(oid);
    tri!(s, reply, id, oauthz_store::oauth::set_flow_state(&s.db, ctx.flow.id, &state).await);
    axum::Json(json!({"status": "code_sent"})).into_response()
}

#[derive(Deserialize)]
struct ResetStep {
    code: String,
    password: String,
}

/// Sets a new password with a reset code. Every session and refresh token
/// of the account ends, the lock is cleared, and the user then signs in
/// with the new password (second factors still apply).
pub async fn password_reset(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let reply = Reply::Json;
    let step: ResetStep = tri!(s, reply, id, reply.parse(&body));
    let ctx = tri!(s, reply, id, load(&s, &t, &headers, &id).await);
    tri!(s, reply, id, method_enabled(&ctx, ctx.settings.login.password));
    let Some(oid) = ctx.flow.state.get("reset_otp").and_then(Value::as_str).and_then(|o| o.parse::<OtpId>().ok()) else {
        return reply.error(&s, &id, ApiError::bad_request("request a reset code first"));
    };
    tri!(s, reply, id, crate::passwords::check(&s, t.tenant_id, &step.password).await);
    tri!(s, reply, id, begin_attempt(&s, &t, &ctx, &meta, None, "password_reset").await);
    let verified = tri!(s, reply, id, creds::verify_code(&s, &t, oid, &step.code).await);
    let Some((Some(uid), _, _)) = verified.filter(|(_, p, _)| p == "recovery") else {
        return reply.error(&s, &id, fail_step(&s, &t, &ctx, &meta, None, "password_reset", "bad_code").await);
    };
    let user = tri!(s, reply, id, oauthz_store::users::get(&s.db, t.tenant_id, uid).await);
    if user.state != UserState::Active {
        return reply.error(&s, &id, fail_step(&s, &t, &ctx, &meta, None, "password_reset", "inactive_user").await);
    }
    let phc = tri!(s, reply, id, s.hash_password(step.password).await);
    let audit = AuditCtx {
        tenant_id: t.tenant_id,
        actor: Actor { kind: ActorKind::User, id: Some(user.id.into()), cred_id: None, impersonator: None },
        meta: meta.clone(),
    };
    let r = async {
        let mut tx = AuditedTx::begin(&s.db, audit).await?;
        oauthz_store::users::set_password(&mut tx, user.id, &phc).await?;
        oauthz_store::users::end_all_sessions(&mut tx, user.id).await?;
        sqlx::query("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1").bind(user.id.to_string()).execute(tx.conn()).await?;
        tx.record(oauthz_store::Event::new(oauthz_store::EventType::PasswordReset).resource(user.id).data(json!({"flow_id": ctx.flow.id})));
        tx.commit().await?;
        Ok::<_, oauthz_store::StoreError>(())
    }
    .await;
    tri!(s, reply, id, r);
    let mut state = ctx.flow.state.clone();
    let _ = state.as_object_mut().and_then(|m| m.remove("reset_otp"));
    tri!(s, reply, id, oauthz_store::oauth::set_flow_state(&s.db, ctx.flow.id, &state).await);
    axum::Json(json!({"status": "password_reset"})).into_response()
}
