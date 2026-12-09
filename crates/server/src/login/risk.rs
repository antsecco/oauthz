//! Sign-in risk signals: known devices, new networks and recent failures
//! ([`oauthz_logic::risk`]), the tenant's policy for risky sign-ins, the
//! device cookie and the "new sign-in" email.

use oauthz_authn::sender::EmailMessage;
use oauthz_domain::User;
use oauthz_logic::risk::{self, Action, Signals};
use oauthz_store::known_devices::{self, Familiarity};
use oauthz_store::{AuditedTx, RequestMeta};

use super::FlowCtx;
use crate::error::ApiError;
use crate::oauth::authorize::html_escape;
use crate::oauth::{hash, random_token, set_cookie};
use crate::state::AppState;
use crate::tenancy::Tenancy;

/// The device cookie: random, long-lived, on every path; only its hash is
/// stored. It survives sign-out, so the browser stays known.
pub const DEVICE_COOKIE: &str = "oauthz_device";
/// 400 days, the longest lifetime browsers honour.
const DEVICE_COOKIE_SECS: i64 = 400 * 24 * 3600;

/// Why a sign-in is denied by the risk policy (also the audit reason).
pub const BLOCKED: &str = "this sign-in looks unusual and was blocked; contact your administrator";

/// A sign-in's risk, as the tenant's policy sees it.
#[derive(Debug, Clone)]
pub struct Risk {
    pub score: u8,
    pub action: Action,
    pub familiar: Familiarity,
    pub network: Option<String>,
}

/// Assesses the risk of `user` signing in from this browser and network.
pub async fn assess(s: &AppState, t: &Tenancy, ctx: &FlowCtx, user: &User, meta: &RequestMeta) -> Result<Risk, ApiError> {
    let network = meta.ip.map(risk::network);
    let familiar = known_devices::familiarity(&s.db, t.tenant_id, user.id, ctx.device.as_ref(), network.as_deref()).await?;
    let (failed_logins, _) = oauthz_store::users::lockout_state(&s.db, user.id).await?;
    let score = risk::score(Signals {
        has_known_devices: familiar.any,
        new_device: !familiar.device,
        new_network: network.is_some() && !familiar.network,
        failed_logins,
    });
    let policy = &ctx.settings.risk;
    Ok(Risk { score, action: risk::decide(score, policy.threshold, policy.action.logic()), familiar, network })
}

/// Records this browser as a known device of `user` in the sign-in's
/// transaction. Returns the `Set-Cookie` for a browser without a device
/// cookie, and whether the device is new.
pub async fn remember(
    s: &AppState,
    tx: &mut AuditedTx,
    ctx: &FlowCtx,
    user: &User,
    risk: &Risk,
    meta: &RequestMeta,
) -> Result<(Option<String>, bool), ApiError> {
    let (cookie_hash, set) = match ctx.device {
        Some(h) => (h, None),
        None => {
            let token = random_token();
            (hash(&token), Some(set_cookie(s, DEVICE_COOKIE, &token, "/", DEVICE_COOKIE_SECS)))
        }
    };
    let new = known_devices::remember(tx, user.id, &cookie_hash, risk.network.as_deref(), meta.user_agent.as_deref()).await?;
    Ok((set, new))
}

/// Emails the user about a sign-in from a new device, where the tenant asks
/// for it. Not on the first device: that is the account's first sign-in.
/// Best effort: a mail failure must not undo a completed sign-in.
pub async fn notify_new_device(s: &AppState, t: &Tenancy, ctx: &FlowCtx, user: &User, risk: &Risk, meta: &RequestMeta) {
    if !(ctx.settings.risk.notify_new_device && risk.familiar.any) {
        return;
    }
    let Some(to) = user.email.as_deref().filter(|_| user.email_verified) else { return };
    let brand = crate::routes::effective_branding(s, t).await.ok().and_then(|b| b.display_name).unwrap_or_else(|| "oauthz".into());
    let when = crate::oauth::now().format(&time::format_description::well_known::Rfc2822).unwrap_or_default();
    let device = meta.user_agent.as_deref().unwrap_or("an unknown browser");
    let network = risk.network.as_deref().unwrap_or("an unknown network");
    let account = s.config.routes.public_url(&t.issuer, "/ui/account");
    let msg = EmailMessage {
        to: to.to_owned(),
        subject: format!("New sign-in to your {brand} account"),
        text: format!(
            "Your {brand} account was signed in to from a new device.\n\nWhen: {when}\nDevice: {device}\nNetwork: {network}\n\n\
             If this was you, there is nothing to do. If not, change your password now and remove the device in your account: {account}"
        ),
        html: Some(format!(
            "<p>Your {b} account was signed in to from a new device.</p><ul><li>When: {w}</li><li>Device: {d}</li><li>Network: {n}</li></ul>\
             <p>If this was you, there is nothing to do. If not, change your password now and remove the device in \
             <a href=\"{a}\">your account</a>.</p>",
            b = html_escape(&brand),
            w = html_escape(&when),
            d = html_escape(device),
            n = html_escape(network),
            a = html_escape(&account),
        )),
    };
    if let Err(e) = crate::providers::send_email(s, t.tenant_id, &msg).await {
        tracing::warn!(error = %e.detail, "new sign-in email not sent");
    }
}
