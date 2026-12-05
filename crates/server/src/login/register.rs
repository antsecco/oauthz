//! Self-registration on the hosted login page (when the tenant enables it).
//! The new account must verify its email with a one-time code before the
//! flow completes.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use oauthz_authn::captcha::Expectation;
use oauthz_authn::otp::{Channel, Purpose};
use oauthz_domain::AuthMethod;
use oauthz_store::users::NewUser;
use oauthz_store::{Actor, AuditCtx, AuditedTx, Event, EventType};
use serde::Deserialize;
use serde_json::json;

use super::{Reply, advance, load, step_done};
use crate::auth::Meta;
use crate::error::ApiError;
use crate::state::AppState;
use crate::tenancy::Tenancy;

#[derive(Deserialize)]
struct Registration {
    email: String,
    password: String,
    username: Option<String>,
    given_name: Option<String>,
    family_name: Option<String>,
    captcha_token: Option<String>,
}

pub async fn register(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let reply = Reply::from_headers(&headers);
    let r = async {
        let reg: Registration = reply.parse(&body)?;
        let ctx = load(&s, &t, &headers, &id).await?;
        if !ctx.settings.login.registration || !ctx.settings.login.password {
            return Err(ApiError::forbidden("self-registration is not enabled"));
        }
        if ctx.user.is_some() {
            return Err(ApiError::bad_request("already signed in"));
        }
        let host = url::Url::parse(&t.issuer).ok().and_then(|u| u.host_str().map(str::to_owned));
        crate::providers::check_captcha(
            &s,
            t.tenant_id,
            ctx.settings.login.captcha,
            reg.captcha_token.as_deref(),
            Expectation { remote_ip: meta.ip, hostname: host.as_deref(), action: Some("register") },
        )
        .await?;
        oauthz_authn::password::check_policy(&reg.password).map_err(|e| ApiError::bad_request(e.to_string()))?;
        let email = reg.email.trim().to_ascii_lowercase();
        if oauthz_store::users::find_by_login(&s.db, t.tenant_id, &email).await?.is_some() {
            return Err(ApiError::new(StatusCode::CONFLICT, "account_exists", "an account with this email already exists; sign in instead"));
        }
        let pw = reg.password.clone();
        let phc = tokio::task::spawn_blocking(move || oauthz_authn::password::hash(&pw)).await.map_err(|e| ApiError::internal(e.to_string()))?;
        let audit = AuditCtx { tenant_id: t.tenant_id, actor: Actor::anonymous(), meta: meta.clone() };
        let mut tx = AuditedTx::begin(&s.db, audit).await?;
        let user = oauthz_store::users::create(
            &mut tx,
            &NewUser {
                username: reg.username.filter(|u| !u.trim().is_empty()),
                email: Some(email.clone()),
                email_verified: false,
                given_name: reg.given_name,
                family_name: reg.family_name,
                ..Default::default()
            },
            Some(&phc),
        )
        .await?;
        tx.record(Event::new(EventType::UserRegistered).resource(user.id).data(json!({"flow_id": ctx.flow.id})));
        tx.commit().await?;
        step_done(&s, &ctx, &user, AuthMethod::Password, None).await?;
        // Require email verification before the flow can complete.
        let oid = crate::credentials::send_code(&s, &t, Some(&user), Channel::Email, Purpose::VerifyEmail, &email, Some(ctx.flow.id)).await?;
        oauthz_store::oauth::set_flow_state(&s.db, ctx.flow.id, &json!({"verify_email": true, "otp": oid})).await?;
        Ok::<_, ApiError>(())
    }
    .await;
    match r {
        Ok(()) => advance(&s, &t, &id, &headers, &meta, reply, None).await,
        Err(e) => reply.error(&id, e),
    }
}
