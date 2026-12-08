//! The SAML service provider's own side: its key pair per IdP, and Single
//! Logout (HTTP-Redirect binding).
//!
//! - The key pair (RSA-2048, self-signed certificate) is generated on
//!   first use, stored sealed, and published in the SP metadata for
//!   signing and encryption. It signs every AuthnRequest, LogoutRequest
//!   and LogoutResponse, and decrypts encrypted assertions.
//! - A SAML sign-in records the IdP's NameID and SessionIndex against the
//!   login flow; completing the flow moves them to the session.
//! - SP-initiated: signing out of a session that came from an IdP offering
//!   SLO sends the browser to the IdP with a signed LogoutRequest (after
//!   the local session has ended); the IdP's LogoutResponse comes back to
//!   `/login/saml/{idp}/slo` and the browser continues where it was going.
//! - IdP-initiated: a LogoutRequest at `/login/saml/{idp}/slo`, which must
//!   carry a valid IdP signature and is accepted once, ends every matching
//!   session (with back- and front-channel logout of their apps), then
//!   answers the IdP with a signed LogoutResponse.

use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use oauthz_authn::saml::{self, slo};
use oauthz_zid::{IdpId, SessionId};
use serde_json::Value;

use super::FlowCtx;
use super::federation::{Idp, get_idp, saml_err, saml_sp};
use crate::auth::Meta;
use crate::error::ApiError;
use crate::error::Internal as _;
use crate::oauth::{SESSION_COOKIE, hash, now, random_token, set_cookie};
use crate::state::AppState;
use crate::tenancy::Tenancy;

fn sp_key_context(id: IdpId) -> String {
    format!("idp_sp_key:{id}")
}

/// This SP's Single Logout URL for an IdP.
pub fn slo_url(s: &AppState, t: &Tenancy, idp: IdpId) -> String {
    s.config.routes.public_url(&t.issuer, &format!("/login/saml/{idp}/slo"))
}

/// This SP's key pair for a SAML IdP, generated and stored on first use.
pub async fn sp_key(s: &AppState, t: &Tenancy, idp: IdpId) -> Result<saml::SpKey, ApiError> {
    let select = || {
        sqlx::query_as::<_, (Option<Vec<u8>>, Option<String>)>("SELECT sp_key_sealed, sp_certificate FROM identity_providers WHERE id = $1 AND tenant_id = $2")
            .bind(idp.to_string())
            .bind(t.tenant_id.to_string())
    };
    // Callers have loaded the IdP; a row deleted since is a plain not found.
    let row = select().fetch_one(&s.db).await.map_err(oauthz_store::StoreError::from)?;
    let (sealed, cert) = match row {
        (Some(k), Some(c)) => (k, c),
        _ => {
            // RSA key generation is CPU-bound. A blocking task fails to join
            // only if it panicked, so that panic propagates.
            let g = tokio::task::spawn_blocking(move || saml::SpKey::generate(&format!("oauthz SAML SP {idp}"), now()))
                .await
                .expect("SP key generation panicked")
                .map_err(saml_err)?;
            let sealed = s.sealer.seal(&sp_key_context(idp), &g.pkcs8);
            // Whoever stores a key first wins; a concurrent loser reads it.
            sqlx::query(
                "UPDATE identity_providers SET sp_key_sealed = $3, sp_certificate = $4
                  WHERE id = $1 AND tenant_id = $2 AND sp_key_sealed IS NULL",
            )
            .bind(idp.to_string())
            .bind(t.tenant_id.to_string())
            .bind(&sealed)
            .bind(STANDARD.encode(&g.certificate))
            .execute(&s.db)
            .await?;
            match select().fetch_optional(&s.db).await? {
                Some((Some(k), Some(c))) => (k, c),
                _ => return Err(ApiError::internal("SP key was not stored")),
            }
        }
    };
    let pkcs8 = s.sealer.open(&sp_key_context(idp), &sealed).internal()?;
    let cert = STANDARD.decode(cert).or_internal("stored SP certificate is not base64")?;
    saml::SpKey::from_parts(&pkcs8, cert).map_err(saml_err)
}

/// Records the IdP session (NameID, SessionIndex) of a SAML sign-in on its
/// login flow; completing the flow moves it to the session.
pub async fn remember_idp_session(s: &AppState, t: &Tenancy, ctx: &FlowCtx, idp: &Idp, raw: &Value) -> Result<(), ApiError> {
    let Some(name_id) = raw.get("name_id").and_then(Value::as_str) else { return Ok(()) };
    sqlx::query("INSERT INTO saml_sessions (tenant_id, idp_id, flow_id, name_id, name_id_format, session_index) VALUES ($1, $2, $3, $4, $5, $6)")
        .bind(t.tenant_id.to_string())
        .bind(idp.id.to_string())
        .bind(ctx.flow.id.to_string())
        .bind(name_id)
        .bind(raw.get("name_id_format").and_then(Value::as_str))
        .bind(raw.get("session_index").and_then(Value::as_str))
        .execute(&s.db)
        .await?;
    Ok(())
}

/// Moves the IdP sessions recorded on a login flow to the session it
/// created or stepped up.
pub async fn attach_to_session(conn: &mut sqlx::PgConnection, flow_id: &str, session_id: SessionId) -> Result<(), ApiError> {
    sqlx::query("UPDATE saml_sessions SET session_id = $1, flow_id = NULL WHERE flow_id = $2").bind(session_id.to_string()).bind(flow_id).execute(conn).await?;
    Ok(())
}

/// SP-initiated Single Logout: for a session that signed in through a SAML
/// IdP offering SLO, records the pending logout and returns the IdP URL to
/// send the browser to, with a signed LogoutRequest; the IdP's answer then
/// continues to `next` (or a signed-out page). Call it before ending the
/// session. Failures are logged and skip SLO: the local sign-out goes on.
pub async fn logout_start(s: &AppState, t: &Tenancy, session_id: SessionId, next: Option<&str>) -> Option<String> {
    let row: Option<(String, String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT idp_id, name_id, name_id_format, session_index FROM saml_sessions
          WHERE tenant_id = $1 AND session_id = $2 ORDER BY id DESC LIMIT 1",
    )
    .bind(t.tenant_id.to_string())
    .bind(session_id.to_string())
    .fetch_optional(&s.db)
    .await
    .ok()
    .flatten();
    let (idp_id, name_id, format, index) = row?;
    let r = async {
        let idp = get_idp(s, t.tenant_id, idp_id.parse().or_internal("bad idp id")?).await?;
        let Some(dest) = idp.config.saml_slo_url.clone().filter(|_| idp.enabled && idp.kind == "saml") else { return Ok(None) };
        let key = sp_key(s, t, idp.id).await?;
        let relay = random_token();
        let request_id = format!("_{}", random_token());
        sqlx::query(
            "INSERT INTO saml_logouts (state_hash, tenant_id, idp_id, request_id, next_url, expires_at)
             VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))",
        )
        .bind(hash(&relay).as_slice())
        .bind(t.tenant_id.to_string())
        .bind(idp.id.to_string())
        .bind(&request_id)
        .bind(next)
        .bind(slo::REQUEST_TTL_SECS as f64)
        .execute(&s.db)
        .await?;
        let (sp_entity, _) = saml_sp(s, t, idp.id);
        let xml = slo::logout_request(&request_id, &sp_entity, &dest, &name_id, format.as_deref(), index.as_deref(), now());
        Ok::<_, ApiError>(Some(saml::redirect_url(&dest, "SAMLRequest", &xml, Some(&relay), Some(&key)).map_err(saml_err)?))
    }
    .await;
    match r {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(error = %e.detail, "SAML single logout skipped");
            None
        }
    }
}

fn page(status: StatusCode, msg: &str) -> Response {
    (status, Html(format!("<!doctype html><meta charset=utf-8><title>Sign-out</title><p>{}</p>", crate::oauth::authorize::html_escape(msg)))).into_response()
}

/// Single Logout endpoint (HTTP-Redirect binding): LogoutRequests from the
/// IdP and LogoutResponses to this SP's own requests.
pub async fn slo(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Path(idp_id): Path<String>, RawQuery(q): RawQuery) -> Response {
    let idp = match idp_id.parse::<IdpId>() {
        Ok(id) => get_idp(&s, t.tenant_id, id).await.ok().filter(|i| i.kind == "saml"),
        Err(_) => None,
    };
    let Some(idp) = idp else { return ApiError::not_found("identity provider not found").into_response() };
    let keys = match idp.config.saml_certificates.iter().map(|c| saml::key_from_certificate(c)).collect::<Result<Vec<_>, _>>() {
        Ok(k) => k,
        Err(e) => return saml_err(e).into_response(),
    };
    let msg = match saml::read_redirect(q.as_deref().unwrap_or_default(), &keys, false) {
        Ok(m) => m,
        Err(e) => return page(StatusCode::BAD_REQUEST, &e.to_string()),
    };
    let entity = idp.config.saml_entity_id.clone().unwrap_or_default();
    let me = slo_url(&s, &t, idp.id);
    if msg.param == "SAMLResponse" {
        return logout_returned(&s, &t, &idp, &entity, &me, &msg).await;
    }
    if !msg.signed {
        return page(StatusCode::BAD_REQUEST, "the logout request is not signed");
    }
    let req = match slo::parse_logout_request(&msg.xml, &entity, &me, now()) {
        Ok(r) => r,
        Err(e) => return page(StatusCode::BAD_REQUEST, &e.to_string()),
    };
    match oauthz_store::oauth::use_jti(&s.db, &hash(&format!("saml-slo:{}:{}", idp.id, req.id)), req.expires_at).await {
        Ok(true) => {}
        Ok(false) => return page(StatusCode::BAD_REQUEST, "this logout request was already used"),
        Err(e) => return ApiError::from(e).into_response(),
    }
    let sids: Vec<String> = match sqlx::query_scalar(
        "SELECT DISTINCT ss.session_id FROM saml_sessions ss JOIN sessions se ON se.id = ss.session_id
          WHERE ss.tenant_id = $1 AND ss.idp_id = $2 AND ss.name_id = $3
            AND (cardinality($4::text[]) = 0 OR ss.session_index = ANY($4)) AND se.revoked_at IS NULL",
    )
    .bind(t.tenant_id.to_string())
    .bind(idp.id.to_string())
    .bind(&req.name_id)
    .bind(&req.session_indexes)
    .fetch_all(&s.db)
    .await
    {
        Ok(v) => v,
        Err(e) => return ApiError::from(e).into_response(),
    };
    let current = crate::oauth::authorize::current_session(&s, &t, &headers).await.map(|c| c.id);
    let (mut frames, mut partial, mut clear) = (Vec::new(), false, false);
    for sid in sids.iter().filter_map(|x| x.parse::<SessionId>().ok()) {
        let sess = async { oauthz_store::oauth::live_session(&mut *s.db.acquire().await.ok()?, t.tenant_id, sid).await.ok().flatten() }.await;
        let Some(sess) = sess else { continue };
        frames.extend(crate::oauth::userinfo::frontchannel_frames(&s, &t, &sess).await);
        // The browser's cookie is cleared only when its session really ended.
        match crate::oauth::end_session(&s, &t, &sess, &meta).await {
            Ok(()) => clear |= current == Some(sid),
            Err(_) => partial = true,
        }
    }
    let cookie = if clear { set_cookie(&s, SESSION_COOKIE, "", "/", 0) } else { String::new() };
    let status = if partial { slo::PARTIAL_LOGOUT } else { "urn:oasis:names:tc:SAML:2.0:status:Success" };
    let next = match idp.config.saml_slo_response_url.clone().or(idp.config.saml_slo_url.clone()) {
        Some(dest) => {
            let key = match sp_key(&s, &t, idp.id).await {
                Ok(k) => k,
                Err(e) => return e.into_response(),
            };
            let (sp_entity, _) = saml_sp(&s, &t, idp.id);
            let xml = slo::logout_response(&format!("_{}", random_token()), &sp_entity, &dest, &req.id, status, now());
            match saml::redirect_url(&dest, "SAMLResponse", &xml, msg.relay_state.as_deref(), Some(&key)) {
                Ok(u) => url::Url::parse(&u).ok(),
                Err(e) => return saml_err(e).into_response(),
            }
        }
        None => None,
    };
    finish(&t, &frames, next, cookie)
}

/// Continues after sign-out: the front-channel page when apps need it,
/// else a redirect (or a signed-out page).
fn finish(t: &Tenancy, frames: &[url::Url], next: Option<url::Url>, cookie: String) -> Response {
    if !frames.is_empty() {
        let mut r = crate::oauth::userinfo::frontchannel_page(&t.issuer, frames, next.as_ref(), cookie.clone());
        if cookie.is_empty() {
            r.headers_mut().remove(header::SET_COOKIE);
        }
        return r;
    }
    let mut r = match next {
        Some(u) => Redirect::to(u.as_str()).into_response(),
        None => Html(crate::oauth::userinfo::signed_out(&t.issuer)).into_response(),
    };
    if let Ok(v) = cookie.parse()
        && !cookie.is_empty()
    {
        r.headers_mut().append(header::SET_COOKIE, v);
    }
    r
}

/// The IdP's answer to an SP-initiated logout.
async fn logout_returned(s: &AppState, t: &Tenancy, idp: &Idp, entity: &str, me: &str, msg: &saml::RedirectMessage) -> Response {
    let Some(relay) = msg.relay_state.as_deref() else { return page(StatusCode::BAD_REQUEST, "missing RelayState") };
    let row: Option<(String, Option<String>)> = match sqlx::query_as(
        "UPDATE saml_logouts SET consumed_at = now()
          WHERE state_hash = $1 AND tenant_id = $2 AND idp_id = $3 AND consumed_at IS NULL AND expires_at > now()
          RETURNING request_id, next_url",
    )
    .bind(hash(relay).as_slice())
    .bind(t.tenant_id.to_string())
    .bind(idp.id.to_string())
    .fetch_optional(&s.db)
    .await
    {
        Ok(r) => r,
        Err(e) => return ApiError::from(e).into_response(),
    };
    let Some((request_id, next)) = row else { return page(StatusCode::BAD_REQUEST, "unknown or expired sign-out") };
    match slo::parse_logout_response(&msg.xml, entity, me, &request_id, now()) {
        Ok(status) if status == "urn:oasis:names:tc:SAML:2.0:status:Success" => {}
        Ok(status) => tracing::warn!(%status, idp = %idp.id, "the IdP did not fully complete single logout"),
        Err(e) => return page(StatusCode::BAD_REQUEST, &format!("you are signed out here, but the identity provider's answer was not valid: {e}")),
    }
    finish(t, &[], next.and_then(|n| url::Url::parse(&n).ok()), String::new())
}
