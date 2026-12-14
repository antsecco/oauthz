//! The interactive, multi-step login flow.
//!
//! A flow is started by `/oauth/authorize` (target: an authorization
//! request) or by `/login/start` (target: a page of the hosted UI). It is
//! bound to the browser that started it by a random cookie (only its hash
//! is stored), which also defeats cross-site form posts: the cookie is
//! `SameSite=Lax` and scoped to `/login`.
//!
//! Each step (password, passkey, one-time code, TOTP, recovery code,
//! federated login) appends an [`AuthEvent`] to the flow. After every step
//! the flow is assessed ([`assess`]): which stage it is in is decided by the
//! model-checked [`oauthz_logic::login::stage`], from the tenant's MFA mode,
//! the org's membership policy and the client's `max_age`. When nothing is
//! outstanding, the flow completes: a session is created (or, for step-up,
//! the existing session gains the new events) and the user is sent on.
//!
//! The JSON endpoints drive the hosted UI; the built-in HTML page
//! ([`page`]) is a no-JavaScript fallback for password, TOTP, recovery and
//! email codes.

mod factors;
pub mod federation;
mod invite;
pub mod ldap;
mod page;
mod register;
pub mod risk;
pub mod saml_sp;
pub mod social;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use oauthz_authz::ObjectRef;
use oauthz_domain::{AuthEvent, AuthMethod, MfaMode, SessionContext, TenantSettings, Unmet, User, UserState};
use oauthz_logic::login::{Facts, Stage};
use oauthz_logic::mfa;
use oauthz_oidc::{OAuthError, OAuthErrorCode};
use oauthz_store::credentials::{self, Kind};
use oauthz_store::oauth::{self as store, Flow, NewFlow, NewSession, Session};
use oauthz_store::{Actor, ActorKind, AuditCtx, AuditedTx, Event, EventType, RequestMeta};
use oauthz_zid::{FlowId, OrgId};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::auth::Meta;
use crate::error::ApiError;
use crate::error::Internal as _;
use crate::oauth::authorize::{Finish, error_redirect, finish};
use crate::oauth::{AuthRequest, FLOW_TTL_SECS, MAX_FLOW_ATTEMPTS, SESSION_COOKIE, cookie, hash, now, random_token, set_cookie};
use crate::state::AppState;
use crate::tenancy::Tenancy;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/login", get(page::page))
        .route("/login/start", get(start_local))
        .route("/login/logout", post(logout))
        .route("/login/flows/{id}", get(describe_flow))
        .route("/login/flows/{id}/password", post(factors::password))
        .route("/login/flows/{id}/otp/send", post(factors::otp_send))
        .route("/login/flows/{id}/otp/verify", post(factors::otp_verify))
        .route("/login/flows/{id}/otp/link", get(factors::otp_link))
        .route("/login/flows/{id}/totp", post(factors::totp))
        .route("/login/flows/{id}/totp/enroll", post(factors::totp_enroll))
        .route("/login/flows/{id}/recovery", post(factors::recovery))
        .route("/login/flows/{id}/passkey/options", post(factors::passkey_options))
        .route("/login/flows/{id}/passkey", post(factors::passkey))
        .route("/login/flows/{id}/register", post(register::register))
        .route("/login/flows/{id}/password/forgot", post(factors::password_forgot))
        .route("/login/flows/{id}/password/reset", post(factors::password_reset))
        .route("/login/flows/{id}/cancel", post(cancel))
        .route("/login/flows/{id}/continue", post(continue_flow))
        .route("/login/flows/{id}/resume", get(resume).post(resume_confirmed))
        .route("/login/flows/{id}/consent", post(consent))
        .route("/login/flows/{id}/idp/{idp}", get(federation::start))
        .route("/login/callback", get(federation::callback).post(federation::callback_form_post))
        .route("/login/saml/acs", post(federation::saml_acs))
        .route("/login/saml/continue", get(federation::saml_continue))
        .route("/login/saml/{idp}/metadata", get(federation::saml_metadata))
        .route("/login/saml/{idp}/slo", get(saml_sp::slo))
        .route("/login/invitations/accept", post(invite::accept))
}

/// Where a completed flow sends the user.
#[derive(Debug, Clone)]
pub enum Target {
    Authorize(Box<AuthRequest>),
    /// A same-origin path of the hosted UI (validated: starts with `/`,
    /// not `//`, no backslashes).
    Local {
        return_to: String,
    },
}

impl Target {
    pub fn org_id(&self) -> Option<OrgId> {
        match self {
            Target::Authorize(r) => r.org_id.as_deref().and_then(|o| o.parse().ok()),
            Target::Local { .. } => None,
        }
    }
}

/// A flow loaded for a request, with everything assessment needs.
pub struct FlowCtx {
    pub flow: Flow,
    pub target: Target,
    pub settings: TenantSettings,
    pub user: Option<User>,
    /// Events of the session being stepped up (if any).
    pub session_events: Vec<AuthEvent>,
    /// Hash of the browser's device cookie ([`risk::DEVICE_COOKIE`]).
    pub device: Option<[u8; 32]>,
}

impl FlowCtx {
    pub fn id(&self) -> String {
        self.flow.id.to_string()
    }

    pub fn all_events(&self) -> Vec<AuthEvent> {
        self.session_events.iter().chain(self.flow.events.iter()).cloned().collect()
    }

    pub fn attempts_remaining(&self) -> i32 {
        (MAX_FLOW_ATTEMPTS - self.flow.attempts).max(0)
    }
}

pub fn flow_cookie_name(flow_id: &str) -> String {
    // zids contain ':' which is not a valid cookie-name character.
    format!("oauthz_flow_{}", flow_id.rsplit(':').next().unwrap_or_default())
}

/// Validates a same-origin return path (open-redirect protection).
pub fn safe_return_to(p: &str) -> Option<String> {
    let ok = p.starts_with('/') && !p.starts_with("//") && !p.contains('\\') && !p.chars().any(|c| c.is_control()) && p.len() <= 1024;
    ok.then(|| p.to_owned())
}

/// The header a tenant's custom login page (`custom_login_url`) sends, on
/// another origin, in place of the binding cookie it cannot read or send.
pub const FLOW_HANDLE_HEADER: &str = "x-oauthz-flow-handle";

/// A flow's handle: an HMAC of the flow and its binding under a key derived
/// from the deployment secret, so it needs no storage, every replica agrees
/// and it cannot outlive the flow.
pub fn flow_handle(s: &AppState, flow_id: &str, binding_hash: &[u8; 32]) -> String {
    use base64::Engine as _;
    use hmac::Mac as _;
    let key = s.sealer.derive_key("login_flow_handle");
    let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::Mac>::new_from_slice(&key).expect("any key length");
    mac.update(flow_id.as_bytes());
    mac.update(b"\0");
    mac.update(binding_hash);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

/// The tenant's custom login page, if it has one. Orgs cannot set one
/// (see `effective_branding`).
pub async fn custom_login_page(s: &AppState, t: &Tenancy) -> Option<String> {
    crate::routes::effective_branding(s, t).await.ok()?.custom_login_url
}

/// The custom login page's address for a flow: the flow id and issuer in the
/// query, the handle in the fragment, which browsers send to no server (not
/// in a Referer either).
pub fn custom_login_url(s: &AppState, t: &Tenancy, page: &str, flow_id: &str, binding_hash: &[u8; 32]) -> Option<String> {
    let mut u = url::Url::parse(&t.issuer).ok()?.join(page).ok()?;
    u.query_pairs_mut().append_pair("flow", flow_id).append_pair("issuer", &t.issuer);
    u.set_fragment(Some(&format!("handle={}", flow_handle(s, flow_id, binding_hash))));
    Some(u.into())
}

/// Starts a flow and returns the response that sends the browser to the
/// login page with the binding cookie set.
pub async fn start_flow(s: &AppState, t: &Tenancy, target: Target, step_up: Option<&Session>) -> Response {
    let binding = random_token();
    let (kind, request, org) = match &target {
        Target::Authorize(r) => ("authorize", serde_json::to_value(r).unwrap_or_default(), r.org_id.clone()),
        Target::Local { return_to } => ("local", json!({"return_to": return_to}), None),
    };
    let flow = match store::create_flow(
        &s.db,
        NewFlow {
            tenant_id: t.tenant_id,
            kind,
            org_id: org,
            binding_hash: &hash(&binding),
            request: &request,
            ttl_secs: FLOW_TTL_SECS,
            user_id: step_up.map(|s| s.user_id),
            session_id: step_up.map(|s| s.id),
        },
    )
    .await
    {
        Ok(f) => f,
        Err(e) => return ApiError::from(e).into_response(),
    };
    let cookie = set_cookie(s, &flow_cookie_name(&flow.to_string()), &binding, s.config.routes.get("login"), FLOW_TTL_SECS);
    let custom = match custom_login_page(s, t).await {
        Some(page) => custom_login_url(s, t, &page, &flow.to_string(), &hash(&binding)),
        None => None,
    };
    let page = custom.unwrap_or_else(|| login_page_url(s, &flow.to_string()));
    ([(header::SET_COOKIE, cookie)], Redirect::to(&page)).into_response()
}

/// The hosted UI's login page if it is installed, else the built-in page.
pub fn login_page_url(s: &AppState, flow: &str) -> String {
    let flow = url::form_urlencoded::byte_serialize(flow.as_bytes()).collect::<String>();
    let internal = if s.config.ui_dir.is_some() { format!("/ui/login?flow={flow}") } else { format!("/login?flow={flow}") };
    s.config.routes.public(&internal)
}

#[derive(Deserialize)]
pub struct StartQuery {
    return_to: Option<String>,
    /// `login` forces a fresh sign-in even with a session.
    prompt: Option<String>,
}

/// First-party sign-in to the hosted UI (console, account pages).
async fn start_local(State(s): State<AppState>, t: Tenancy, headers: HeaderMap, Query(q): Query<StartQuery>) -> Response {
    let return_to = q.return_to.as_deref().and_then(safe_return_to).unwrap_or_else(|| s.config.routes.public("/ui/account"));
    if q.prompt.as_deref() != Some("login") && crate::oauth::authorize::current_session(&s, &t, &headers).await.is_some() {
        return Redirect::to(&return_to).into_response();
    }
    start_flow(&s, &t, Target::Local { return_to }, None).await
}

/// Loads a flow bound to this browser, still open.
pub async fn load(s: &AppState, t: &Tenancy, headers: &HeaderMap, id: &str) -> Result<FlowCtx, ApiError> {
    let fid: FlowId = id.parse().map_err(|_| ApiError::not_found("unknown login flow"))?;
    let mut flow = store::get_flow(&s.db, t.tenant_id, fid).await.map_err(|_| ApiError::not_found("unknown login flow"))?;
    let by_cookie =
        cookie(s, headers, &flow_cookie_name(id), s.config.routes.get("login")).is_some_and(|c| oauthz_logic::pkce::ct_eq(&hash(c), &flow.binding_hash));
    let via_handle = !by_cookie
        && headers
            .get(FLOW_HANDLE_HEADER)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|h| oauthz_logic::pkce::ct_eq(h.as_bytes(), flow_handle(s, &flow.id.to_string(), &flow.binding_hash).as_bytes()));
    if !by_cookie && !via_handle {
        return Err(ApiError::forbidden("this login flow was started in another browser"));
    }
    if flow.completed || flow.expired {
        return Err(ApiError::new(StatusCode::GONE, "flow_expired", "this login flow has expired; start again"));
    }
    if via_handle && !flow.handle_used {
        // Before the step runs: from now on no completion skips the
        // account confirmation (see `complete`).
        store::mark_flow_handle_used(&s.db, flow.id).await?;
        flow.handle_used = true;
    }
    let target = if flow.kind == "local" {
        let rt = flow.request.get("return_to").and_then(Value::as_str).and_then(safe_return_to).unwrap_or_else(|| s.config.routes.public("/ui/account"));
        Target::Local { return_to: rt }
    } else {
        Target::Authorize(Box::new(serde_json::from_value(flow.request.clone()).internal()?))
    };
    let settings = oauthz_store::tenants::settings(&s.db, t.tenant_id).await?;
    let user = match flow.user_id {
        Some(u) => Some(oauthz_store::users::get(&s.db, t.tenant_id, u).await?),
        None => None,
    };
    let session_events = match flow.session_id {
        Some(sid) => {
            let mut conn = s.db.acquire().await?;
            match store::live_session(&mut conn, t.tenant_id, sid).await? {
                Some(sess) => sess.auth_events,
                None => return Err(ApiError::new(StatusCode::GONE, "flow_expired", "the session being re-verified has ended; sign in again")),
            }
        }
        None => Vec::new(),
    };
    let device = cookie(s, headers, risk::DEVICE_COOKIE, "/").map(hash);
    Ok(FlowCtx { flow, target, settings, user, session_events, device })
}

/// Login methods, as named in the API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    Password,
    Passkey,
    EmailOtp,
    SmsOtp,
    Totp,
    RecoveryCode,
}

impl Method {
    fn bit(self) -> u16 {
        match self {
            Method::Password => mfa::PASSWORD,
            Method::Passkey => mfa::PASSKEY,
            Method::EmailOtp => mfa::EMAIL,
            Method::SmsOtp => mfa::SMS,
            Method::Totp => mfa::TOTP,
            Method::RecoveryCode => mfa::RECOVERY,
        }
    }
    const ALL: [Method; 6] = [Method::Password, Method::Passkey, Method::EmailOtp, Method::SmsOtp, Method::Totp, Method::RecoveryCode];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StageName {
    Identify,
    StepUp,
    EnrollTotp,
    VerifyEmail,
    /// The client requires the user to grant the requested scopes.
    Consent,
    Denied,
    Complete,
}

/// The result of assessing a flow.
#[derive(Debug, Clone, Serialize)]
pub struct Assessment {
    pub stage: StageName,
    pub methods: Vec<Method>,
    /// Federation is offered (identify, or SSO step-up).
    pub idps: Vec<federation::IdpInfo>,
    pub reasons: Vec<Unmet>,
    pub message: Option<String>,
}

/// Methods this user can complete in this tenant (bits).
async fn available_for_user(s: &AppState, tenant_id: oauthz_zid::TenantId, settings: &TenantSettings, user: &User) -> Result<u16, ApiError> {
    let kinds = credentials::kinds(&s.db, user.id).await?;
    let l = &settings.login;
    let mut bits = 0;
    if l.password && kinds.contains(&Kind::Password) {
        bits |= mfa::PASSWORD;
    }
    if l.passkey && kinds.contains(&Kind::Passkey) {
        bits |= mfa::PASSKEY;
    }
    if l.totp && kinds.contains(&Kind::Totp) {
        bits |= mfa::TOTP;
    }
    if l.recovery_codes && kinds.contains(&Kind::RecoveryCodes) {
        bits |= mfa::RECOVERY;
    }
    if l.email_otp && crate::providers::email(s, tenant_id).await?.is_some() && user.email.is_some() && user.email_verified {
        bits |= mfa::EMAIL;
    }
    if l.sms_otp && user.phone.is_some() && user.phone_verified {
        bits |= mfa::SMS;
    }
    Ok(bits)
}

fn methods_of(bits: u16) -> Vec<Method> {
    Method::ALL.into_iter().filter(|m| bits & m.bit() != 0).collect()
}

/// Has the user enrolled a second factor (TOTP or passkey)?
fn has_enrolled_mfa(available: u16) -> bool {
    available & (mfa::TOTP | mfa::PASSKEY) != 0
}

/// Decides what the flow needs next.
pub async fn assess(s: &AppState, t: &Tenancy, ctx: &FlowCtx, meta: &RequestMeta) -> Result<Assessment, ApiError> {
    let l = &ctx.settings.login;
    let deny = |msg: &str| Assessment { stage: StageName::Denied, methods: vec![], idps: vec![], reasons: vec![], message: Some(msg.into()) };

    let Some(user) = &ctx.user else {
        // Identify: every enabled first factor.
        let email_enabled = l.email_otp && crate::providers::email(s, t.tenant_id).await?.is_some();
        let enabled = [(l.password, mfa::PASSWORD), (l.passkey, mfa::PASSKEY), (email_enabled, mfa::EMAIL), (l.sms_otp, mfa::SMS)];
        let bits = enabled.into_iter().filter(|(on, _)| *on).fold(0, |b, (_, bit)| b | bit);
        let idps = federation::offered(s, t, ctx.target.org_id(), None).await?;
        return Ok(Assessment { stage: StageName::Identify, methods: methods_of(bits), idps, reasons: vec![], message: None });
    };
    if user.state != UserState::Active {
        return Ok(deny("this account is not active"));
    }
    if ctx.flow.state.get("verify_email").and_then(Value::as_bool) == Some(true) && !user.email_verified {
        return Ok(Assessment {
            stage: StageName::VerifyEmail,
            methods: vec![Method::EmailOtp],
            idps: vec![],
            reasons: vec![],
            message: Some(
                if ctx.flow.state.get("otp").is_some() {
                    "enter the code we sent to your email address"
                } else {
                    "request a code to verify your email address"
                }
                .into(),
            ),
        });
    }

    let risky = risk::assess(s, t, ctx, user, meta).await?.action;
    if risky == oauthz_logic::risk::Action::Block {
        return Ok(deny(risk::BLOCKED));
    }
    let risk_mfa = risky == oauthz_logic::risk::Action::Mfa;

    let events = ctx.all_events();
    let now = now();
    let available = available_for_user(s, t.tenant_id, &ctx.settings, user).await?;
    let methods_done = AuthMethod::bits(&events);

    // Org requirements: membership and the effective membership policy.
    let mut reasons = Vec::new();
    let mut fatal = false;
    if let Some(org) = ctx.target.org_id() {
        let member = s.authz(t.tenant_id).check(&ObjectRef::from_zid(org), "member", &ObjectRef::from_zid(user.id).subject()).await?;
        if !member {
            return Ok(deny("you are not a member of this organization"));
        }
        let policy = crate::oauth::authorize::effective_policy(s, t, org).await?;
        reasons = policy.evaluate(&SessionContext { events: &events, email: user.email.as_deref(), email_verified: user.email_verified, ip: meta.ip, now });
        fatal = reasons.iter().any(|u| !u.is_step_up());
    }
    // The client's max_age: some step must be recent enough.
    if let Target::Authorize(req) = &ctx.target
        && let Some(max_age) = req.max_age
        && !events.iter().any(|e| oauthz_logic::time_window::not_expired(now.unix_timestamp(), e.at.unix_timestamp().saturating_add(max_age), 0))
    {
        reasons.push(Unmet::Reauthenticate { max_age_secs: max_age.max(0) as u64, sso: false });
    }

    let tenant_mfa = match l.mfa {
        MfaMode::Off => false,
        MfaMode::Enrolled => has_enrolled_mfa(available),
        MfaMode::Required => true,
    };
    let policy_mfa = reasons.iter().any(|u| matches!(u, Unmet::Mfa));
    let step_up_reasons: Vec<&Unmet> = reasons.iter().filter(|u| u.is_step_up() && !matches!(u, Unmet::Mfa)).collect();
    let facts = Facts {
        identified: true,
        mfa_required: tenant_mfa || policy_mfa || risk_mfa,
        methods: methods_done,
        policy_fatal: fatal,
        policy_step_up: !step_up_reasons.is_empty(),
    };
    match oauthz_logic::login::stage(facts) {
        // `Identify` cannot follow an identified user; fail closed.
        Stage::Identify | Stage::Denied => {
            let detail = serde_json::to_string(&reasons).unwrap_or_default();
            Ok(Assessment {
                stage: StageName::Denied,
                methods: vec![],
                idps: vec![],
                message: Some(format!("organization policy not satisfied: {detail}")),
                reasons,
            })
        }
        Stage::Complete => {
            // Consent given in this flow settles it (also for prompt=consent).
            let consented = ctx.flow.state.get("consented").and_then(Value::as_bool) == Some(true);
            if let Target::Authorize(req) = &ctx.target
                && !consented
                && crate::oauth::authorize::needs_consent(s, t, req, user.id).await?
            {
                return Ok(Assessment { stage: StageName::Consent, methods: vec![], idps: vec![], reasons, message: None });
            }
            Ok(Assessment { stage: StageName::Complete, methods: vec![], idps: vec![], reasons, message: None })
        }
        Stage::StepUp => {
            let mut offer = 0u16;
            let mut idps = Vec::new();
            if facts.mfa_required && !mfa::satisfied(methods_done) {
                offer |= mfa::completing(methods_done, available);
            }
            for r in &step_up_reasons {
                // Each step-up reason offers methods or providers (Mfa is
                // handled above; the others are not step-up reasons).
                offer |= match r {
                    Unmet::Method { allowed } => available & allowed.iter().fold(0, |a, m| a | m.mfa_bit()),
                    Unmet::Reauthenticate { sso: false, .. } => available,
                    _ => 0,
                };
                let sso = match r {
                    Unmet::Sso { idps: only } => Some(only.as_deref()),
                    Unmet::Reauthenticate { sso: true, .. } => Some(None),
                    _ => None,
                };
                if let Some(only) = sso {
                    idps = federation::offered(s, t, ctx.target.org_id(), only).await?;
                }
            }
            let methods = methods_of(offer);
            if methods.is_empty() && idps.is_empty() {
                // MFA demanded but nothing enrolled: enroll TOTP in-flow. Not
                // on a risky sign-in: whoever is signing in could then enroll
                // their own authenticator.
                if facts.mfa_required && l.totp && !has_enrolled_mfa(available) && step_up_reasons.is_empty() && !risk_mfa {
                    return Ok(Assessment {
                        stage: StageName::EnrollTotp,
                        methods: vec![Method::Totp],
                        idps,
                        reasons,
                        message: Some("set up an authenticator app to continue".into()),
                    });
                }
                return Ok(Assessment {
                    stage: StageName::Denied,
                    methods: vec![],
                    idps,
                    message: Some("additional verification is required but no suitable method is available; contact your administrator".into()),
                    reasons,
                });
            }
            Ok(Assessment { stage: StageName::StepUp, methods, idps, reasons, message: None })
        }
    }
}

/// A short, privacy-preserving label for the identified user.
fn mask_user(u: &User) -> String {
    if let Some(e) = &u.email
        && let Some((l, d)) = e.split_once('@')
    {
        let first: String = l.chars().take(1).collect();
        return format!("{first}***@{d}");
    }
    u.username.clone().unwrap_or_else(|| "your account".into())
}

/// Flow description for the hosted UI.
pub async fn describe(s: &AppState, t: &Tenancy, ctx: &FlowCtx, meta: &RequestMeta) -> Result<Value, ApiError> {
    let a = assess(s, t, ctx, meta).await?;
    let (client, org) = match &ctx.target {
        Target::Authorize(req) => {
            let app = match req.client_id.parse() {
                Ok(a) => oauthz_store::apps::get(&s.db, t.tenant_id, a).await.ok(),
                Err(_) => None,
            };
            let org = match ctx.target.org_id() {
                Some(o) => oauthz_store::orgs::get(&s.db, t.tenant_id, o).await.ok().map(|o| json!({"id": o.id, "name": o.name})),
                None => None,
            };
            (app.map(|a| json!({"id": a.app.id, "name": a.app.name})), org)
        }
        Target::Local { .. } => (None, None),
    };
    let captcha = if ctx.settings.login.captcha && ctx.user.is_none() {
        crate::providers::captcha(s, t.tenant_id).await?.map(|c| {
            let v = serde_json::to_value(&c).unwrap_or_default();
            json!({"provider": v.get("provider"), "site_key": c.site_key()})
        })
    } else {
        None
    };
    let login_hint = match &ctx.target {
        Target::Authorize(r) => r.login_hint.clone(),
        _ => None,
    };
    Ok(json!({
        "id": ctx.flow.id,
        "kind": ctx.flow.kind,
        "client": client,
        "org": org,
        "stage": a.stage,
        "methods": a.methods,
        "idps": a.idps,
        "reasons": a.reasons,
        "message": a.message,
        "user": ctx.user.as_ref().map(|u| json!({"display": mask_user(u)})),
        "step_up": ctx.flow.session_id.is_some(),
        "captcha": captcha,
        "registration": ctx.settings.login.registration && ctx.user.is_none(),
        "login_hint": login_hint,
        "attempts_remaining": ctx.attempts_remaining(),
        "otp_sent": ctx.flow.state.get("otp").is_some(),
        "scopes": match &ctx.target {
            Target::Authorize(r) if a.stage == StageName::Consent => json!(r.scopes),
            _ => Value::Null,
        },
        "authorization_details": match &ctx.target {
            Target::Authorize(r) if a.stage == StageName::Consent => json!(consent_details(&ctx.settings, &r.authorization_details)),
            _ => Value::Null,
        },
    }))
}

/// The authorization details to consent to, each with its type's
/// description (a type undeclared since the request shows its name).
pub fn consent_details(settings: &oauthz_domain::TenantSettings, details: &[Value]) -> Vec<Value> {
    details
        .iter()
        .map(|d| {
            let kind = d.get("type").and_then(Value::as_str).unwrap_or_default();
            let description = settings.detail_type(kind).map_or(kind, |t| t.description.as_str());
            json!({"type": kind, "description": description, "detail": d})
        })
        .collect()
}

async fn describe_flow(
    State(s): State<AppState>,
    t: Tenancy,
    Meta(meta): Meta,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<axum::Json<Value>, ApiError> {
    let ctx = load(&s, &t, &headers, &id).await?;
    Ok(axum::Json(describe(&s, &t, &ctx, &meta).await?))
}

/// How a step's outcome is returned: JSON for the hosted UI, a redirect for
/// the built-in form page.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    Json,
    Form,
}

impl Reply {
    pub fn from_headers(h: &HeaderMap) -> Self {
        let form = h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|c| c.starts_with("application/x-www-form-urlencoded"));
        if form { Reply::Form } else { Reply::Json }
    }

    /// Parses a step body (form or JSON).
    pub fn parse<T: serde::de::DeserializeOwned>(self, body: &[u8]) -> Result<T, ApiError> {
        match self {
            Reply::Form => serde_urlencoded::from_bytes(body).map_err(|e| ApiError::bad_request(e.to_string())),
            Reply::Json if body.is_empty() => serde_json::from_slice(b"{}").map_err(|e| ApiError::bad_request(e.to_string())),
            Reply::Json => serde_json::from_slice(body).map_err(|e| ApiError::bad_request(e.to_string())),
        }
    }

    pub fn error(self, s: &AppState, flow_id: &str, e: ApiError) -> Response {
        match self {
            Reply::Json => e.into_response(),
            Reply::Form => {
                let msg = url::form_urlencoded::byte_serialize(e.detail.as_bytes()).collect::<String>();
                let id = url::form_urlencoded::byte_serialize(flow_id.as_bytes()).collect::<String>();
                Redirect::to(&s.config.routes.public(&format!("/login?flow={id}&error={msg}"))).into_response()
            }
        }
    }
}

/// After a successful step: complete the flow if nothing is outstanding,
/// else describe what comes next.
pub async fn advance(s: &AppState, t: &Tenancy, id: &str, headers: &HeaderMap, meta: &RequestMeta, reply: Reply, extra: Option<Value>) -> Response {
    advance_as(s, t, id, headers, meta, reply, extra, false).await
}

/// [`advance`], where `confirmed` says the browser holding the binding
/// cookie has just confirmed the account ([`resume_confirmed`]).
#[allow(clippy::too_many_arguments)]
async fn advance_as(
    s: &AppState,
    t: &Tenancy,
    id: &str,
    headers: &HeaderMap,
    meta: &RequestMeta,
    reply: Reply,
    extra: Option<Value>,
    confirmed: bool,
) -> Response {
    let ctx = match load(s, t, headers, id).await {
        Ok(c) => c,
        Err(e) => return reply.error(s, id, e),
    };
    let a = match assess(s, t, &ctx, meta).await {
        Ok(a) => a,
        Err(e) => return reply.error(s, id, e),
    };
    match a.stage {
        StageName::Complete => complete(s, t, ctx, meta, reply, extra, confirmed).await,
        StageName::Denied => {
            let message = a.message.as_deref().unwrap_or("access denied");
            if message == risk::BLOCKED
                && let Some(u) = &ctx.user
            {
                let audit = AuditCtx { tenant_id: t.tenant_id, actor: Actor::anonymous(), meta: meta.clone() };
                let ev = Event::new(EventType::LoginFailed)
                    .resource(u.id)
                    .data(json!({"reason": "risk_blocked", "flow_id": ctx.flow.id, "step_up": ctx.flow.session_id.is_some()}));
                // Best effort, like the denial itself.
                let _ = oauthz_store::audit::record(&s.db, audit, vec![ev]).await;
            }
            deny(s, t, &ctx, reply, message).await
        }
        _ => match reply {
            Reply::Form => {
                Redirect::to(&s.config.routes.public(&format!("/login?flow={}", url::form_urlencoded::byte_serialize(id.as_bytes()).collect::<String>())))
                    .into_response()
            }
            Reply::Json => match describe(s, t, &ctx, meta).await {
                Ok(mut d) => {
                    if let Some(x) = extra {
                        d["extra"] = x;
                    }
                    axum::Json(json!({"status": "continue", "flow": d})).into_response()
                }
                Err(e) => e.into_response(),
            },
        },
    }
}

fn redirect_reply(reply: Reply, url: &str, cookies: Vec<String>, extra: Option<Value>) -> Response {
    let mut headers = HeaderMap::new();
    headers.extend(cookies.iter().filter_map(|c| c.parse().ok()).map(|v| (header::SET_COOKIE, v)));
    match reply {
        Reply::Form => (headers, Redirect::to(url)).into_response(),
        Reply::Json => (headers, axum::Json(json!({"status": "complete", "redirect_to": url, "extra": extra}))).into_response(),
    }
}

/// Ends a flow the user cannot complete: back to the client with an error.
async fn deny(s: &AppState, t: &Tenancy, ctx: &FlowCtx, reply: Reply, message: &str) -> Response {
    // Best effort: the user is sent back either way, and a flow left open
    // is denied again (and expires).
    let _: Result<_, oauthz_store::StoreError> = async { store::complete_flow(&mut *s.db.acquire().await?, ctx.flow.id).await }.await;

    let clear = set_cookie(s, &flow_cookie_name(&ctx.id()), "", s.config.routes.get("login"), 0);
    match &ctx.target {
        Target::Authorize(req) => {
            let r = error_redirect(&req.redirect_uri, req.state.as_deref(), &t.issuer, &OAuthError::new(OAuthErrorCode::AccessDenied, message));
            redirect_reply(reply, &location(&r), vec![clear], None)
        }
        Target::Local { .. } => match reply {
            Reply::Json => ([(header::SET_COOKIE, clear)], ApiError::forbidden(message)).into_response(),
            Reply::Form => (
                [(header::SET_COOKIE, clear)],
                crate::oauth::authorize::error_page(StatusCode::FORBIDDEN, &OAuthError::new(OAuthErrorCode::AccessDenied, message)),
            )
                .into_response(),
        },
    }
}

/// Creates (or steps up) the session and sends the user on.
async fn complete(s: &AppState, t: &Tenancy, ctx: FlowCtx, meta: &RequestMeta, reply: Reply, extra: Option<Value>, confirmed: bool) -> Response {
    if ctx.flow.handle_used && !confirmed {
        // A custom login page drove the flow. The session is created on
        // oauthz instead, after the browser holding the binding cookie
        // confirms the account ([`resume`]): so a stolen handle can neither
        // sign anyone in nor choose the account a browser signs in to, and
        // the session cookie is set first-party. This holds on every path
        // that reaches here, the cookie-only ones too (`/continue`, a
        // factor posted from the hosted page): `SameSite=Lax` lets a
        // same-site page post a form with the cookie, so only the
        // same-origin confirmation counts.
        let id = url::form_urlencoded::byte_serialize(ctx.id().as_bytes()).collect::<String>();
        return redirect_reply(reply, &s.config.routes.public_url(&t.issuer, &format!("/login/flows/{id}/resume")), Vec::new(), extra);
    }
    let Some(user) = ctx.user.clone() else { return ApiError::internal("complete without user").into_response() };
    let audit = AuditCtx {
        tenant_id: t.tenant_id,
        actor: Actor { kind: ActorKind::User, id: Some(user.id.into()), cred_id: None, impersonator: None },
        meta: meta.clone(),
    };
    let ttl = ctx.settings.session_ttl_secs;
    let methods: Vec<&str> = ctx.flow.events.iter().map(|e| e.method.amr()).collect();
    let result = async {
        let risk = risk::assess(s, t, &ctx, &user, meta).await?;
        let mut tx = AuditedTx::begin(&s.db, audit).await?;
        let (device_cookie, new_device) = risk::remember(s, &mut tx, &ctx, &user, &risk, meta).await?;
        if !store::complete_flow(tx.conn(), ctx.flow.id).await? {
            return Err(ApiError::new(StatusCode::GONE, "flow_expired", "this login flow was already used"));
        }
        let (session, token) = match ctx.flow.session_id {
            Some(sid) => {
                let sess = store::add_session_events(tx.conn(), sid, &ctx.flow.events)
                    .await?
                    .ok_or_else(|| ApiError::new(StatusCode::GONE, "flow_expired", "the session being re-verified has ended"))?;
                (sess, None)
            }
            None => {
                let token = random_token();
                let expires_at = now() + time::Duration::seconds(ttl);
                let sid = store::create_session(
                    tx.conn(),
                    NewSession {
                        tenant_id: t.tenant_id,
                        user_id: user.id,
                        token_hash: &hash(&token),
                        auth_events: &ctx.flow.events,
                        ip: meta.ip,
                        user_agent: meta.user_agent.as_deref(),
                        expires_at,
                        idle_timeout_secs: ctx.settings.session_idle_timeout_secs,
                    },
                )
                .await?;
                (
                    Session {
                        id: sid,
                        tenant_id: t.tenant_id,
                        user_id: user.id,
                        auth_events: ctx.flow.events.clone(),
                        expires_at,
                        impersonation_id: None,
                        workspace: Default::default(),
                    },
                    Some(token),
                )
            }
        };
        saml_sp::attach_to_session(tx.conn(), &ctx.flow.id.to_string(), session.id).await?;
        oauthz_store::users::record_success(tx.conn(), user.id).await?;
        let client_id = match &ctx.target {
            Target::Authorize(r) => Some(r.client_id.clone()),
            Target::Local { .. } => None,
        };
        tx.record(Event::new(EventType::LoginSucceeded).resource(user.id).org_opt(ctx.target.org_id()).data(json!({
            "session_id": session.id,
            "methods": methods,
            "client_id": client_id,
            "step_up": ctx.flow.session_id.is_some(),
            "risk_score": risk.score,
            "new_device": new_device,
        })));
        tx.commit().await?;
        Ok::<_, ApiError>((session, token, device_cookie, new_device, risk))
    }
    .await;
    let (session, token, device_cookie, new_device, risk) = match result {
        Ok(v) => v,
        Err(e) => return reply.error(s, &ctx.id(), e),
    };
    let mut cookies = vec![set_cookie(s, &flow_cookie_name(&ctx.id()), "", s.config.routes.get("login"), 0)];
    if let Some(token) = &token {
        cookies.push(set_cookie(s, SESSION_COOKIE, token, "/", ttl));
    }
    cookies.extend(device_cookie);
    if new_device {
        risk::notify_new_device(s, t, &ctx, &user, &risk, meta).await;
    }
    let url = match &ctx.target {
        Target::Local { return_to } => return_to.clone(),
        Target::Authorize(req) => match finish(s, t, &consent_settled(req, &ctx.flow.state), &session, meta).await {
            Ok(url) => url,
            Err(Finish::Internal(e)) => return e.into_response(),
            Err(Finish::Denied(e)) => location(&error_redirect(&req.redirect_uri, req.state.as_deref(), &t.issuer, &e)),
            Err(Finish::Reauthenticate | Finish::StepUp(_) | Finish::Consent) => location(&error_redirect(
                &req.redirect_uri,
                req.state.as_deref(),
                &t.issuer,
                &OAuthError::new(OAuthErrorCode::AccessDenied, "authentication does not satisfy requirements"),
            )),
        },
    };
    redirect_reply(reply, &url, cookies, extra)
}

/// The request as `finish` should see it: consent given in this flow
/// answers `prompt=consent`, so it is not asked for again.
fn consent_settled(req: &AuthRequest, state: &Value) -> AuthRequest {
    let mut req = req.clone();
    if state.get("consented").and_then(Value::as_bool) == Some(true) {
        req.force_consent = false;
        req.consented = true;
    }
    req
}

pub fn location(r: &Response) -> String {
    r.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()).unwrap_or_default().to_owned()
}

/// The user abandons the flow: back to the client with `access_denied`.
async fn cancel(State(s): State<AppState>, t: Tenancy, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let reply = Reply::from_headers(&headers);
    match load(&s, &t, &headers, &id).await {
        Ok(ctx) => deny(&s, &t, &ctx, reply, "the user cancelled the sign-in").await,
        Err(e) => reply.error(&s, &id, e),
    }
}

/// Completes a flow that needs no further step (e.g. after consent on the
/// built-in page).
async fn continue_flow(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let reply = Reply::from_headers(&headers);
    advance(&s, &t, &id, &headers, &meta, reply, None).await
}

/// Where a custom login page sends the browser when its flow is done. Only
/// the binding cookie counts here, never a handle: this is the browser that
/// started the flow, so the session is created for it. A flow with steps
/// left goes back to the login page.
///
/// A finished flow is not completed on this GET: whoever holds the handle
/// chose the account, and a leaked handle could otherwise sign this browser
/// in to the holder's account (login CSRF) by luring it here. The user
/// confirms the account with a same-origin POST ([`resume_confirmed`]).
async fn resume(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, mut headers: HeaderMap, Path(id): Path<String>) -> Response {
    headers.remove(FLOW_HANDLE_HEADER);
    let ctx = match load(&s, &t, &headers, &id).await {
        Ok(c) => c,
        Err(e) => return Reply::Form.error(&s, &id, e),
    };
    match (assess(&s, &t, &ctx, &meta).await, &ctx.user) {
        (Ok(a), Some(user)) if a.stage == StageName::Complete => page::confirm_account(&s, &t, &id, &mask_user(user)).into_response(),
        _ => advance(&s, &t, &id, &headers, &meta, Reply::Form, None).await,
    }
}

/// The user confirmed the account on the resume page: complete the flow.
async fn resume_confirmed(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, mut headers: HeaderMap, Path(id): Path<String>) -> Response {
    if !same_origin_form(&t, &headers) {
        return ApiError::forbidden("cross-site request refused").into_response();
    }
    headers.remove(FLOW_HANDLE_HEADER);
    advance_as(&s, &t, &id, &headers, &meta, Reply::Form, None, true).await
}

#[derive(Deserialize)]
struct ConsentDecision {
    #[serde(default, deserialize_with = "bool_or_string")]
    approve: bool,
}

fn bool_or_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Bool(b) => b,
        Value::String(s) => s == "true" || s == "on" || s == "1",
        _ => false,
    })
}

/// The user grants (or refuses) the requested scopes to the client.
async fn consent(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Path(id): Path<String>, body: axum::body::Bytes) -> Response {
    let reply = Reply::from_headers(&headers);
    let r = async {
        let d: ConsentDecision = reply.parse(&body)?;
        let ctx = load(&s, &t, &headers, &id).await?;
        let a = assess(&s, &t, &ctx, &meta).await?;
        let (Target::Authorize(req), Some(user)) = (&ctx.target, &ctx.user) else {
            return Err(ApiError::bad_request("no consent is pending"));
        };
        if a.stage != StageName::Consent {
            return Err(ApiError::bad_request("no consent is pending"));
        }
        if !d.approve {
            return Ok(Some(ctx));
        }
        // Consent is the user's own decision; an impersonator cannot give it.
        if crate::oauth::authorize::current_session(&s, &t, &headers).await.is_some_and(|x| x.impersonation_id.is_some()) {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "impersonation_restricted", "consent cannot be granted while impersonating; the user must approve this app themselves"));
        }
        let audit = AuditCtx { tenant_id: t.tenant_id, actor: Actor { kind: ActorKind::User, id: Some(user.id.into()), cred_id: None, impersonator: None }, meta: meta.clone() };
        let mut tx = AuditedTx::begin(&s.db, audit).await?;
        sqlx::query(
            "INSERT INTO consents (tenant_id, user_id, app_id, scopes) VALUES ($1, $2, $3, $4)
             ON CONFLICT (user_id, app_id) DO UPDATE SET scopes = (SELECT array_agg(DISTINCT x) FROM unnest(consents.scopes || EXCLUDED.scopes) x), granted_at = now()",
        )
        .bind(t.tenant_id.to_string())
        .bind(user.id.to_string())
        .bind(&req.client_id)
        .bind(&req.scopes)
        .execute(tx.conn())
        .await?;
        tx.record(Event::new(EventType::ConsentGranted).resource(user.id).data(json!({
            "client_id": req.client_id, "scopes": req.scopes, "authorization_details": req.authorization_details,
        })));
        tx.commit().await?;
        let mut state = ctx.flow.state.clone();
        state["consented"] = json!(true);
        store::set_flow_state(&s.db, ctx.flow.id, &state).await?;
        Ok::<_, ApiError>(None)
    }
    .await;
    match r {
        Ok(None) => advance(&s, &t, &id, &headers, &meta, reply, None).await,
        Ok(Some(ctx)) => deny(&s, &t, &ctx, reply, "the user denied access").await,
        Err(e) => reply.error(&s, &id, e),
    }
}

/// A same-origin top-level form submission (the hosted UI's sign-out
/// button), told apart from cross-site posts by the browser's fetch
/// metadata or `Origin`.
fn same_origin_form(t: &Tenancy, headers: &HeaderMap) -> bool {
    let form = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|v| v.starts_with("application/x-www-form-urlencoded"));
    let site = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok());
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let issuer_origin = url::Url::parse(&t.issuer).map(|u| u.origin().ascii_serialization()).unwrap_or_default();
    form && match site {
        Some(s) => s == "same-origin" && origin.is_none_or(|o| o == issuer_origin),
        None => origin == Some(issuer_origin.as_str()),
    }
}

/// Ends the browser session (hosted UI sign-out). Accepts a fetch with the
/// CSRF header (answered with 204), or a same-origin form POST, answered
/// with the front-channel logout page of the apps the session signed in to
/// (OIDC Front-Channel Logout), which then continues to the hosted UI.
async fn logout(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap) -> Response {
    let page = same_origin_form(&t, &headers);
    if !page && !crate::auth::has_csrf_header(&headers) {
        return ApiError::forbidden("missing CSRF header").into_response();
    }
    let mut cookies = vec![set_cookie(&s, SESSION_COOKIE, "", "/", 0)];
    let mut frames = Vec::new();
    let home = s.config.routes.public_url(&t.issuer, "/ui/");
    let mut saml_next = None;
    if let Some(sess) = crate::oauth::authorize::current_session(&s, &t, &headers).await {
        frames = crate::oauth::userinfo::frontchannel_frames(&s, &t, &sess).await;
        if page {
            saml_next = saml_sp::logout_start(&s, &t, sess.id, Some(&home)).await;
        }
        // Signing out of an impersonation ends it and gives the impersonator
        // their own session back.
        let imp = match sess.impersonation_id {
            Some(i) => oauthz_store::impersonation::get(&s.db, i).await.ok(),
            None => None,
        };
        if let Err(e) = crate::oauth::end_session(&s, &t, &sess, &meta).await {
            return e.into_response();
        }
        if let Some(i) = imp {
            cookies = crate::impersonation::restore_cookies(&s, &t, &headers, &i).await;
        }
    }
    let mut resp = if !page {
        StatusCode::NO_CONTENT.into_response()
    } else if frames.is_empty() {
        Redirect::to(saml_next.as_deref().unwrap_or(&s.config.routes.public("/ui/"))).into_response()
    } else {
        let next = url::Url::parse(saml_next.as_deref().unwrap_or(&home)).ok();
        let mut r = crate::oauth::userinfo::frontchannel_page(&t.issuer, &frames, next.as_ref(), String::new());
        r.headers_mut().remove(header::SET_COOKIE);
        r
    };
    resp.headers_mut().extend(cookies.iter().filter_map(|c| c.parse().ok()).map(|v| (header::SET_COOKIE, v)));
    resp
}

/// Shared failure handling for a credential step: counts the attempt on
/// the flow and (for an identified user) towards account lockout, and
/// audits the failure.
pub async fn fail_step(s: &AppState, t: &Tenancy, ctx: &FlowCtx, meta: &RequestMeta, user: Option<&User>, method: &str, reason: &str) -> ApiError {
    // Only guessable secrets count towards the lock: a failed passkey
    // assertion is not a guess, and must not let anyone lock a user out.
    let failures = match user {
        Some(u) if method != "passkey" => oauthz_store::users::record_failure(&s.db, u.id, oauthz_logic::lockout::lock_secs).await.ok(),
        _ => None,
    };
    let audit = AuditCtx { tenant_id: t.tenant_id, actor: Actor::anonymous(), meta: meta.clone() };
    let mut ev =
        Event::new(EventType::LoginFailed).data(json!({"reason": reason, "flow_id": ctx.flow.id, "method": method, "step_up": ctx.flow.session_id.is_some()}));
    let mut events = Vec::with_capacity(2);
    if let Some(u) = user {
        ev = ev.resource(u.id);
    }
    events.push(ev);
    // The failure that (re)locks the account is audited as such.
    if let (Some(u), Some(n)) = (user, failures) {
        let secs = oauthz_logic::lockout::lock_secs(n);
        if secs > 0 {
            events.push(Event::new(EventType::UserLocked).resource(u.id).data(json!({"failures": n, "locked_for_secs": secs, "temporary": true})));
        }
    }
    if let Err(e) = oauthz_store::audit::record(&s.db, audit, events).await {
        return e.into();
    }
    failed(ctx, method)
}

/// The error of a failed credential step. A locked account gets the same
/// answer, so the response does not reveal that an account exists.
fn failed(ctx: &FlowCtx, method: &str) -> ApiError {
    let left = (ctx.attempts_remaining() - 1).max(0);
    let what = if method == "password" { "invalid username or password" } else { "verification failed" };
    ApiError::new(StatusCode::UNAUTHORIZED, "login_failed", format!("{what} ({left} attempts left)"))
}

/// Gate before any credential check: the flow's attempt budget (counted
/// atomically, so parallel requests cannot exceed it) and the account lock.
///
/// A locked account answers like a wrong credential, after the same work
/// (a password hash), and the failure does not extend the lock. Passkey
/// steps pass `user = None`: a lock earned by password guessing must not
/// block the phishing-resistant way in.
pub async fn begin_attempt(s: &AppState, t: &Tenancy, ctx: &FlowCtx, meta: &RequestMeta, user: Option<&User>, method: &str) -> Result<(), ApiError> {
    if ctx.flow.attempts >= MAX_FLOW_ATTEMPTS || store::flow_attempt(&s.db, ctx.flow.id).await? > MAX_FLOW_ATTEMPTS {
        return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "too_many_attempts", "too many attempts; start again"));
    }
    match user {
        Some(u) => refuse_if_locked(s, t, ctx, meta, u, method).await,
        None => Ok(()),
    }
}

/// Answers a locked account like a wrong credential. Also for a step that
/// learns who the user is only from the credential itself (a code sent to
/// a login name), once it has.
pub async fn refuse_if_locked(s: &AppState, t: &Tenancy, ctx: &FlowCtx, meta: &RequestMeta, u: &User, method: &str) -> Result<(), ApiError> {
    let (_, locked_until) = oauthz_store::users::lockout_state(&s.db, u.id).await?;
    if oauthz_logic::lockout::may_attempt(now().unix_timestamp(), locked_until.map(|l| l.unix_timestamp())) {
        return Ok(());
    }
    if method == "password" {
        let _ = s.verify_password("locked".into(), None).await;
    }
    let audit = AuditCtx { tenant_id: t.tenant_id, actor: Actor::anonymous(), meta: meta.clone() };
    let ev = Event::new(EventType::LoginFailed)
        .resource(u.id)
        .data(json!({"reason": "account_locked", "flow_id": ctx.flow.id, "method": method, "step_up": ctx.flow.session_id.is_some()}));
    oauthz_store::audit::record(&s.db, audit, vec![ev]).await?;
    Err(failed(ctx, method))
}

/// Records a completed step on the flow.
pub async fn step_done(s: &AppState, ctx: &FlowCtx, user: &User, method: AuthMethod, idp: Option<oauthz_zid::IdpId>) -> Result<(), ApiError> {
    finish_step(s, ctx, user, method, idp, false).await
}

async fn finish_step(s: &AppState, ctx: &FlowCtx, user: &User, method: AuthMethod, idp: Option<oauthz_zid::IdpId>, verify_email: bool) -> Result<(), ApiError> {
    let ev = AuthEvent { method, idp_id: idp, at: now() };
    if !store::flow_step_done(&s.db, ctx.flow.id, user.id, &ev, verify_email).await? {
        return Err(ApiError::forbidden("this sign-in belongs to another account"));
    }
    Ok(())
}
