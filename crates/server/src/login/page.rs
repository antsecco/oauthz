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

fn form(action: &str, fields: &str, button: &str) -> String {
    format!("<form method=post action=\"{action}\">{fields}<button type=submit>{button}</button></form>")
}

pub async fn page(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Query(q): Query<PageQuery>) -> Response {
    let Some(flow) = q.flow else {
        return Redirect::to(&s.config.routes.public("/login/start")).into_response();
    };
    // Prefer the hosted UI when installed (keep errors on the fallback).
    if s.config.ui_dir.is_some() && q.error.is_none() {
        return Redirect::to(&login_page_url(&s, &flow)).into_response();
    }
    let ctx = match load(&s, &t, &headers, &flow).await {
        Ok(c) => c,
        Err(e) => return shell("Sign in", &format!("<h1>Sign in</h1><p class=err>{}</p>", html_escape(&e.detail))).into_response(),
    };
    let a = match assess(&s, &t, &ctx, &meta).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let base = html_escape(&s.config.routes.public(&format!("/login/flows/{}", url::form_urlencoded::byte_serialize(flow.as_bytes()).collect::<String>())));
    let mut body = String::from("<h1>Sign in</h1>");
    if let Some(e) = &q.error {
        body.push_str(&format!("<p role=alert class=err>{}</p>", html_escape(e)));
    }
    if let Some(m) = &a.message {
        body.push_str(&format!("<p>{}</p>", html_escape(m)));
    }
    let hint = match &ctx.target {
        super::Target::Authorize(r) => r.login_hint.clone().unwrap_or_default(),
        _ => String::new(),
    };
    let otp_sent = q.otp.as_deref() == Some("sent") || ctx.flow.state.get("otp").is_some();
    let code_field = "<label>Code<br><input name=code inputmode=numeric autocomplete=one-time-code required autofocus></label>";
    match a.stage {
        StageName::Identify => {
            if a.methods.contains(&Method::Password) {
                body.push_str(&form(
                    &format!("{base}/password"),
                    &format!(
                        "<label>Username or email<br><input name=username autocomplete=username required value=\"{}\"></label>\
                         <label>Password<br><input name=password type=password autocomplete=current-password required></label>",
                        html_escape(&hint)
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
            if let Some(u) = &ctx.user {
                body.push_str(&format!("<p>Signing in as <b>{}</b></p>", html_escape(&super::mask_user(u))));
            }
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
            let client = match &ctx.target {
                super::Target::Authorize(r) => {
                    oauthz_store::apps::get(&s.db, t.tenant_id, r.client_id.parse().unwrap_or_else(|_| oauthz_zid::AppId::generate()))
                        .await
                        .map(|a| a.app.name)
                        .unwrap_or_default()
                }
                _ => String::new(),
            };
            let scopes = match &ctx.target {
                super::Target::Authorize(r) => r.scopes.iter().map(|x| format!("<li>{}</li>", html_escape(x))).collect::<String>(),
                _ => String::new(),
            };
            body.push_str(&format!("<p><b>{}</b> would like to access:</p><ul>{scopes}</ul>", html_escape(&client)));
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
    shell("Sign in", &body).into_response()
}
