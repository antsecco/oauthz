//! Built-in, JavaScript-free login page: the fallback when the hosted UI is
//! not installed (and for clients without JavaScript). Supports password,
//! email/SMS codes, TOTP (including enrollment confirmation) and recovery
//! codes; passkeys need the hosted UI.

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Deserialize;

use super::{Method, StageName, assess, load, login_page_url};
use crate::auth::Meta;
use crate::oauth::authorize::html_escape;
use crate::state::AppState;
use crate::tenancy::Tenancy;

#[derive(Deserialize)]
pub struct PageQuery {
    flow: Option<String>,
    error: Option<String>,
    otp: Option<String>,
}

fn shell(title: &str, body: &str) -> Html<String> {
    Html(format!(
        "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">\
         <title>{title}</title><style>body{{font-family:system-ui,sans-serif;background:#f6f7f9;margin:0}}\
         main{{max-width:24rem;margin:4rem auto;background:#fff;padding:2rem;border-radius:12px;box-shadow:0 1px 3px #0002}}\
         input,button{{width:100%;box-sizing:border-box;padding:.6rem;margin:.25rem 0 .9rem;font-size:1rem}}\
         button{{background:#2563eb;color:#fff;border:0;border-radius:6px;cursor:pointer}}\
         .alt{{background:#e5e7eb;color:#111}}hr{{border:0;border-top:1px solid #e5e7eb;margin:1.5rem 0}}\
         .err{{color:#b91c1c}}a{{color:#2563eb}}</style><main>{body}</main></html>"
    ))
}

/// The resume page of a flow a custom login page drove: the user confirms
/// the account before the session is created (see `super::resume`).
pub fn confirm_account(s: &AppState, t: &Tenancy, flow: &str, who: &str) -> Html<String> {
    let id = url::form_urlencoded::byte_serialize(flow.as_bytes()).collect::<String>();
    let action = html_escape(&s.config.routes.public_url(&t.issuer, &format!("/login/flows/{id}/resume")));
    let cancel = html_escape(&s.config.routes.public_url(&t.issuer, &format!("/login/flows/{id}/cancel")));
    shell(
        "Continue signing in",
        &format!(
            "<h1>Continue signing in</h1><p>Continue as <strong>{}</strong>?</p>{}\
             <form method=post action=\"{cancel}\"><button type=submit class=alt>This isn't me</button></form>",
            html_escape(who),
            form(&action, "", "Continue"),
        ),
    )
}

fn form(action: &str, fields: &str, button: &str) -> String {
    format!("<form method=post action=\"{action}\">{fields}<button type=submit>{button}</button></form>")
}

pub async fn page(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Query(q): Query<PageQuery>) -> Response {
    let Some(flow) = q.flow else {
        return Redirect::to(&s.config.routes.public("/login/start")).into_response();
    };
    // A tenant's custom login page comes first, for the browser that holds
    // the flow (errors stay on the fallback page).
    if q.error.is_none()
        && let Some(page) = super::custom_login_page(&s, &t).await
        && let Ok(ctx) = load(&s, &t, &headers, &flow).await
        && let Some(url) = super::custom_login_url(&s, &t, &page, &ctx.id(), &ctx.flow.binding_hash)
    {
        return Redirect::to(&url).into_response();
    }
    // Prefer the hosted UI when installed (keep errors on the fallback).
    if s.config.ui_dir.is_some() && q.error.is_none() {
        return Redirect::to(&login_page_url(&s, &flow)).into_response();
    }
    let r = async {
        let ctx = load(&s, &t, &headers, &flow).await?;
        let a = assess(&s, &t, &ctx, &meta).await?;
        Ok::<_, crate::error::ApiError>((ctx, a))
    }
    .await;
    let (ctx, a) = match r {
        Ok(v) => v,
        Err(e) => return shell("Sign in", &format!("<h1>Sign in</h1><p class=err>{}</p>", html_escape(&e.detail))).into_response(),
    };
    let (hint, client, scopes, details) = match &ctx.target {
        super::Target::Authorize(r) => {
            let client = match a.stage {
                StageName::Consent => oauthz_store::apps::get(&s.db, t.tenant_id, r.client_id.parse().unwrap_or_else(|_| oauthz_zid::AppId::generate()))
                    .await
                    .map(|a| a.app.name)
                    .unwrap_or_default(),
                _ => String::new(),
            };
            (r.login_hint.clone().unwrap_or_default(), client, r.scopes.clone(), super::consent_details(&ctx.settings, &r.authorization_details))
        }
        _ => (String::new(), String::new(), vec![], vec![]),
    };
    let view = View {
        base: s.config.routes.public(&format!("/login/flows/{}", url::form_urlencoded::byte_serialize(flow.as_bytes()).collect::<String>())),
        error: q.error.as_deref(),
        otp_sent: q.otp.as_deref() == Some("sent") || ctx.flow.state.get("otp").is_some(),
        user: ctx.user.as_ref().map(super::mask_user),
        hint: &hint,
        client: &client,
        scopes: &scopes,
        details: &details,
        a: &a,
    };
    shell("Sign in", &render(&view)).into_response()
}

/// Everything the page shows, gathered by `page`.
struct View<'a> {
    /// The flow's step URL prefix (not yet escaped).
    base: String,
    error: Option<&'a str>,
    otp_sent: bool,
    /// The identified user, masked.
    user: Option<String>,
    /// The client's `login_hint`.
    hint: &'a str,
    /// The client's name and requested scopes (consent).
    client: &'a str,
    scopes: &'a [String],
    /// The authorization details (RFC 9396), as `consent_details` gives them.
    details: &'a [serde_json::Value],
    a: &'a super::Assessment,
}

fn render(v: &View) -> String {
    let a = v.a;
    let base = html_escape(&v.base);
    let mut body = String::from("<h1>Sign in</h1>");
    body.push_str(&v.error.map(|e| format!("<p role=alert class=err>{}</p>", html_escape(e))).unwrap_or_default());
    body.push_str(&a.message.as_ref().map(|m| format!("<p>{}</p>", html_escape(m))).unwrap_or_default());
    let otp_sent = v.otp_sent;
    let code_field = "<label>Code<br><input name=code inputmode=numeric autocomplete=one-time-code required autofocus></label>";
    match a.stage {
        StageName::Identify => {
            if a.methods.contains(&Method::Password) {
                body.push_str(&form(
                    &format!("{base}/password"),
                    &format!(
                        "<label>Username or email<br><input name=username autocomplete=username required value=\"{}\"></label>\
                         <label>Password<br><input name=password type=password autocomplete=current-password required></label>",
                        html_escape(v.hint)
                    ),
                    "Continue",
                ));
            }
            if a.methods.contains(&Method::EmailOtp) {
                body.push_str("<hr>");
                if otp_sent {
                    body.push_str("<p>If an account exists, we sent it a code.</p>");
                    body.push_str(&form(&format!("{base}/otp/verify"), code_field, "Verify code"));
                } else {
                    body.push_str(&form(
                        &format!("{base}/otp/send"),
                        "<input type=hidden name=channel value=email><label>Email<br><input name=login type=email autocomplete=email required></label>",
                        "Email me a code",
                    ));
                }
            }
            for i in &a.idps {
                body.push_str(&format!("<p><a href=\"{base}/idp/{}\">{}</a></p>", html_escape(&i.id.to_string()), html_escape(&i.label)));
            }
        }
        StageName::StepUp | StageName::VerifyEmail => {
            body.push_str(&v.user.as_ref().map(|u| format!("<p>Signing in as <b>{}</b></p>", html_escape(u))).unwrap_or_default());
            if a.methods.contains(&Method::Totp) {
                body.push_str(&form(&format!("{base}/totp"), code_field, "Verify authenticator code"));
            }
            for (m, ch, label) in [(Method::EmailOtp, "email", "Email me a code"), (Method::SmsOtp, "sms", "Text me a code")] {
                if a.methods.contains(&m) {
                    if otp_sent {
                        body.push_str(&form(&format!("{base}/otp/verify"), code_field, "Verify code"));
                    } else {
                        body.push_str(&form(&format!("{base}/otp/send"), &format!("<input type=hidden name=channel value={ch}>"), label));
                    }
                }
            }
            if a.methods.contains(&Method::Password) {
                body.push_str(&form(
                    &format!("{base}/password"),
                    "<label>Password<br><input name=password type=password autocomplete=current-password required></label>",
                    "Confirm password",
                ));
            }
            if a.methods.contains(&Method::RecoveryCode) {
                body.push_str("<hr>");
                body.push_str(&form(&format!("{base}/recovery"), "<label>Recovery code<br><input name=code required></label>", "Use recovery code"));
            }
            if a.methods.contains(&Method::Passkey) {
                body.push_str("<p>Passkeys need the full sign-in page with JavaScript.</p>");
            }
            for i in &a.idps {
                body.push_str(&format!("<p><a href=\"{base}/idp/{}\">{}</a></p>", html_escape(&i.id.to_string()), html_escape(&i.label)));
            }
        }
        StageName::EnrollTotp => {
            body.push_str("<p>Your organization requires two-step verification. Use the hosted sign-in page to set up an authenticator app.</p>");
        }
        StageName::Denied => {
            body.push_str(&form(&format!("{base}/cancel"), "", "Back to the application"));
        }
        StageName::Consent => {
            let scopes = v.scopes.iter().map(|x| format!("<li>{}</li>", html_escape(x))).collect::<String>();
            body.push_str(&format!("<p><b>{}</b> would like to access:</p><ul>{scopes}</ul>", html_escape(v.client)));
            if !v.details.is_empty() {
                body.push_str("<p>and to be allowed to:</p><ul>");
                for d in v.details {
                    let desc = d["description"].as_str().unwrap_or_default();
                    let detail = serde_json::to_string_pretty(&d["detail"]).unwrap_or_default();
                    body.push_str(&format!("<li><b>{}</b><pre>{}</pre></li>", html_escape(desc), html_escape(&detail)));
                }
                body.push_str("</ul>");
            }
            body.push_str(&form(&format!("{base}/consent"), "<input type=hidden name=approve value=true>", "Allow"));
            body.push_str(&form(&format!("{base}/consent"), "<input type=hidden name=approve value=false>", "Deny"));
        }
        StageName::Complete => {
            body.push_str(&form(&format!("{base}/continue"), "", "Continue"));
        }
    }
    if !matches!(a.stage, StageName::Denied) {
        body.push_str(&format!("<form method=post action=\"{base}/cancel\"><button class=alt type=submit>Cancel</button></form>"));
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::login::Assessment;
    use crate::login::federation::IdpInfo;

    fn show(stage: StageName, methods: &[Method], otp_sent: bool) -> String {
        oauthz_zid::init_region("test1").unwrap();
        let idp = IdpInfo {
            id: oauthz_zid::IdpId::generate(),
            kind: "oidc".into(),
            name: "Corp".into(),
            label: "Continue with <Corp>".into(),
            org_id: None,
            email_domains: vec![],
        };
        let a = Assessment { stage, methods: methods.to_vec(), idps: vec![idp], reasons: vec![], message: Some("note & more".into()) };
        let scopes = ["openid".to_owned(), "email".to_owned()];
        let details = [serde_json::json!({"type": "payment", "description": "Pay <once>", "detail": {"type": "payment", "amount": "<9>"}})];
        render(&View {
            base: "/login/flows/f\"1".into(),
            error: Some("<bad>"),
            otp_sent,
            user: Some("a***@example.com".into()),
            hint: "ann@example.com",
            client: "Portal & Co",
            scopes: &scopes,
            // Consent shows authorization details unless `otp_sent` (which
            // consent ignores) asks for a consent without them.
            details: if stage == StageName::Consent && !otp_sent { &details } else { &[] },
            a: &a,
        })
    }

    #[test]
    fn every_stage_renders_its_forms() {
        use Method::*;
        let all = [Password, Passkey, EmailOtp, SmsOtp, Totp, RecoveryCode];
        let id = show(StageName::Identify, &all, false);
        for want in
            ["&lt;bad&gt;", "note &amp; more", "value=\"ann@example.com\"", "Email me a code", "Continue with &lt;Corp&gt;", "/login/flows/f&quot;1/cancel"]
        {
            assert!(id.contains(want), "{want}: {id}");
        }
        assert!(show(StageName::Identify, &all, true).contains("we sent it a code"));
        let up = show(StageName::StepUp, &all, false);
        for want in
            ["a***@example.com", "authenticator code", "Text me a code", "Confirm password", "Use recovery code", "need the full sign-in page", "Continue with"]
        {
            assert!(up.contains(want), "{want}: {up}");
        }
        assert!(!show(StageName::StepUp, &[Totp], false).contains("/otp/"));
        assert_eq!(show(StageName::VerifyEmail, &[EmailOtp, SmsOtp], true).matches("Verify code").count(), 2);
        assert!(show(StageName::EnrollTotp, &[], false).contains("authenticator app"));
        let denied = show(StageName::Denied, &[], false);
        assert!(denied.contains("Back to the application") && !denied.contains("class=alt"));
        let consent = show(StageName::Consent, &[], false);
        assert!(consent.contains("<b>Portal &amp; Co</b>") && consent.contains("<li>email</li>") && consent.contains("value=false"), "{consent}");
        assert!(consent.contains("<li><b>Pay &lt;once&gt;</b><pre>") && consent.contains("&quot;amount&quot;: &quot;&lt;9&gt;&quot;"), "{consent}");
        assert!(!show(StageName::Identify, &all, false).contains("and to be allowed to"));
        let plain = show(StageName::Consent, &[], true);
        assert!(plain.contains("<li>email</li>") && !plain.contains("and to be allowed to"), "{plain}");
        assert!(show(StageName::Complete, &[], false).contains("/continue"));
        // Nothing offered: only the cancel button.
        assert!(!show(StageName::Identify, &[], false).contains("/password"));
    }
}
