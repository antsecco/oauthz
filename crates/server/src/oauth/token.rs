//! Token, introspection (RFC 7662) and revocation (RFC 7009) endpoints.

use axum::Json;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use oauthz_authz::ObjectRef;
use oauthz_domain::UserState;
use oauthz_domain::token::{SecretKind, parse_secret_kind, verify_secret};
use oauthz_logic::grant::{CodeFacts, CodeOutcome, RefreshFacts, RefreshOutcome, redeem_code, redeem_refresh};
use oauthz_oidc::{OAuthError, OAuthErrorCode, pkce, scope};
use oauthz_store::apps::{self, AppRecord, is_confidential};
use oauthz_store::oauth as store;
use oauthz_store::{Actor, ActorKind, AuditCtx, AuditedTx, Event, EventType, RequestMeta};
use oauthz_zid::{AppId, OrgId, SessionId, UserId};
use serde::Deserialize;
use serde_json::{Value, json};

use super::issue::{Grant, issue};
use super::{hash, now};
use crate::auth::Meta;
use crate::state::AppState;
use crate::tenancy::Tenancy;

/// An OAuth error response (`Cache-Control: no-store`, RFC 6749 §5.2;
/// `WWW-Authenticate` on 401).
pub struct OAuthReply(pub OAuthError);

impl From<OAuthError> for OAuthReply {
    fn from(e: OAuthError) -> Self {
        Self(e)
    }
}

impl IntoResponse for OAuthReply {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.0.status()).unwrap_or(StatusCode::BAD_REQUEST);
        let mut r = (status, [(header::CACHE_CONTROL, "no-store")], Json(&self.0)).into_response();
        if status == StatusCode::UNAUTHORIZED {
            r.headers_mut().insert(header::WWW_AUTHENTICATE, header::HeaderValue::from_static("Basic realm=\"oauthz\""));
        }
        r
    }
}

fn db_error(e: impl std::fmt::Display) -> OAuthError {
    tracing::error!(error = %e, "token endpoint storage error");
    OAuthError::server_error("internal error")
}

#[derive(Debug, Default, Deserialize)]
pub struct TokenForm {
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    scope: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    token: Option<String>,
    #[allow(dead_code)]
    token_type_hint: Option<String>,
}

fn form_decode(s: &str) -> String {
    url::form_urlencoded::parse(format!("x={s}").as_bytes()).next().map(|(_, v)| v.into_owned()).unwrap_or_default()
}

/// Authenticates the client: `client_secret_basic`, `client_secret_post`,
/// or `none` for public clients. Exactly one method may be used.
pub async fn authenticate_client(s: &AppState, t: &Tenancy, headers: &HeaderMap, f: &TokenForm) -> Result<AppRecord, OAuthError> {
    let basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic ").or_else(|| v.strip_prefix("basic ")))
        .map(|b| {
            let raw = STANDARD.decode(b.trim()).ok().and_then(|d| String::from_utf8(d).ok()).ok_or(())?;
            // Client ids are zids (`zid:region:app:…`) and contain colons;
            // secrets never do, so split at the last one.
            let (id, secret) = raw.rsplit_once(':').ok_or(())?;
            Ok::<_, ()>((form_decode(id), form_decode(secret)))
        })
        .transpose()
        .map_err(|_| OAuthError::invalid_client("malformed Basic credentials"))?;
    if basic.is_some() && f.client_secret.is_some() {
        return Err(OAuthError::invalid_request("use only one client authentication method"));
    }
    let (client_id, secret) = match basic {
        Some((id, secret)) => {
            if f.client_id.as_deref().is_some_and(|c| c != id) {
                return Err(OAuthError::invalid_client("client_id mismatch"));
            }
            (id, Some(secret))
        }
        None => (f.client_id.clone().ok_or_else(|| OAuthError::invalid_client("client authentication required"))?, f.client_secret.clone()),
    };
    let unknown = || OAuthError::invalid_client("client authentication failed");
    let app_id: AppId = client_id.parse().map_err(|_| unknown())?;
    let app = apps::get(&s.db, t.tenant_id, app_id).await.map_err(|_| unknown())?;
    match (&app.secret_hash, secret) {
        (Some(h), Some(sec)) if parse_secret_kind(&sec) == Some(SecretKind::Cs) && verify_secret(&sec, h) => Ok(app),
        (None, None) if !is_confidential(app.app.app_type) => Ok(app),
        _ => Err(unknown()),
    }
}

fn audit_ctx(t: &Tenancy, app: &AppRecord, meta: RequestMeta) -> AuditCtx {
    AuditCtx { tenant_id: t.tenant_id, actor: Actor { kind: ActorKind::App, id: Some(app.app.id.into()), cred_id: None, impersonator: None }, meta }
}

fn reply(body: Value) -> Response {
    (StatusCode::OK, [(header::CACHE_CONTROL, "no-store"), (header::PRAGMA, "no-cache")], Json(body)).into_response()
}

pub async fn token(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Form(f): Form<TokenForm>) -> Response {
    match token_inner(&s, &t, meta, &headers, &f).await {
        Ok(body) => reply(body),
        Err(e) => OAuthReply(e).into_response(),
    }
}

async fn token_inner(s: &AppState, t: &Tenancy, meta: RequestMeta, headers: &HeaderMap, f: &TokenForm) -> Result<Value, OAuthError> {
    let app = authenticate_client(s, t, headers, f).await?;
    let grant_type = f.grant_type.as_deref().ok_or_else(|| OAuthError::invalid_request("grant_type is required"))?;
    if !app.app.grant_types.iter().any(|g| g == grant_type) {
        return Err(OAuthError::new(OAuthErrorCode::UnauthorizedClient, format!("client may not use {grant_type}")));
    }
    let ctx = audit_ctx(t, &app, meta);
    match grant_type {
        "authorization_code" => code_grant(s, t, ctx, &app, f).await,
        "refresh_token" => refresh_grant(s, t, ctx, &app, f).await,
        "client_credentials" => client_credentials(s, t, ctx, &app, f).await,
        other => Err(OAuthError::new(OAuthErrorCode::UnsupportedGrantType, format!("unsupported grant_type {other}"))),
    }
}

async fn active_user(s: &AppState, t: &Tenancy, id: &str) -> Option<oauthz_domain::User> {
    let uid: UserId = id.parse().ok()?;
    oauthz_store::users::get(&s.db, t.tenant_id, uid).await.ok().filter(|u| u.state == UserState::Active)
}

async fn still_member(s: &AppState, t: &Tenancy, org: Option<&str>, user: UserId) -> bool {
    let Some(org) = org else { return true };
    let Ok(org_id) = org.parse::<OrgId>() else { return false };
    s.authz(t.tenant_id).check(&ObjectRef::from_zid(org_id), "member", &ObjectRef::from_zid(user).subject()).await.unwrap_or(false)
}

async fn code_grant(s: &AppState, t: &Tenancy, ctx: AuditCtx, app: &AppRecord, f: &TokenForm) -> Result<Value, OAuthError> {
    let code = f.code.as_deref().ok_or_else(|| OAuthError::invalid_request("code is required"))?;
    let code_hash = hash(code);
    let mut tx = AuditedTx::begin(&s.db, ctx).await.map_err(db_error)?;
    let row = store::lock_code(tx.conn(), t.tenant_id, &code_hash).await.map_err(db_error)?;
    let facts = CodeFacts {
        found: row.is_some(),
        consumed: row.as_ref().is_some_and(|r| r.consumed_at.is_some()),
        expired: row.as_ref().is_none_or(|r| r.expires_at <= now()),
        client_matches: row.as_ref().is_some_and(|r| r.app_id == app.app.id.to_string()),
        redirect_matches: row.as_ref().is_some_and(|r| f.redirect_uri.as_deref() == Some(r.redirect_uri.as_str())),
        pkce_ok: row.as_ref().is_some_and(|r| f.code_verifier.as_deref().is_some_and(|v| pkce::verify(v, &r.code_challenge))),
    };
    match (redeem_code(facts), row) {
        (CodeOutcome::Issue, Some(row)) => {
            let user = active_user(s, t, &row.user_id).await.ok_or_else(|| OAuthError::invalid_grant("user is no longer active"))?;
            let sid: SessionId = row.session_id.parse().map_err(db_error)?;
            if store::live_session(tx.conn(), t.tenant_id, sid).await.map_err(db_error)?.is_none() {
                return Err(OAuthError::invalid_grant("the session has ended"));
            }
            if !still_member(s, t, row.org_id.as_deref(), user.id).await {
                return Err(OAuthError::invalid_grant("no longer a member of the organization"));
            }
            let family = uuid::Uuid::new_v4().to_string();
            let issued = issue(
                s,
                t,
                &mut tx,
                Grant {
                    app: &app.app,
                    grant_type: "authorization_code",
                    user: Some(&user),
                    scopes: row.scopes.clone(),
                    session_id: Some(row.session_id.clone()),
                    org_id: row.org_id.clone(),
                    auth_time: Some(row.auth_time),
                    amr: row.amr.clone(),
                    nonce: row.nonce.clone(),
                    refresh_family: Some(family.clone()),
                },
            )
            .await?;
            store::consume_code(tx.conn(), &code_hash, Some(&family), &issued.access_jti).await.map_err(db_error)?;
            store::note_session_client(tx.conn(), &row.session_id, &row.app_id).await.map_err(db_error)?;
            tx.commit().await.map_err(db_error)?;
            Ok(issued.body)
        }
        (CodeOutcome::Replay, Some(row)) => {
            // RFC 6749 §4.1.2: revoke what was issued from this code.
            if let Some(family) = &row.family_id {
                store::revoke_family(tx.conn(), t.tenant_id, family).await.map_err(db_error)?;
            }
            if let Some(jti) = &row.access_jti {
                // Long enough to outlive any access token issued from the code.
                let exp = now() + time::Duration::seconds(super::MAX_ACCESS_TTL_SECS);
                store::revoke_jti(tx.conn(), t.tenant_id, jti, exp).await.map_err(db_error)?;
            }
            tx.record(Event::new(EventType::CodeReplayDetected).data(json!({
                "client_id": app.app.id, "user_id": row.user_id, "refresh_family": row.family_id, "jti": row.access_jti,
            })));
            tx.commit().await.map_err(db_error)?;
            Err(OAuthError::invalid_grant("authorization code already used"))
        }
        _ => Err(OAuthError::invalid_grant("invalid, expired or mismatched authorization code")),
    }
}

async fn refresh_grant(s: &AppState, t: &Tenancy, ctx: AuditCtx, app: &AppRecord, f: &TokenForm) -> Result<Value, OAuthError> {
    let rt = f.refresh_token.as_deref().ok_or_else(|| OAuthError::invalid_request("refresh_token is required"))?;
    if parse_secret_kind(rt) != Some(SecretKind::Rt) {
        return Err(OAuthError::invalid_grant("malformed refresh token"));
    }
    let rt_hash = hash(rt);
    let mut tx = AuditedTx::begin(&s.db, ctx).await.map_err(db_error)?;
    let row = store::lock_refresh(tx.conn(), t.tenant_id, &rt_hash).await.map_err(db_error)?;
    let requested = match &f.scope {
        Some(sc) => Some(scope::parse(sc).map_err(OAuthError::invalid_scope)?),
        None => None,
    };
    let user = match &row {
        Some(r) => active_user(s, t, &r.subject_id).await,
        None => None,
    };
    let session_live = match row.as_ref().and_then(|r| r.session_id.as_deref()) {
        Some(sid) => match sid.parse::<SessionId>() {
            Ok(sid) => store::live_session(tx.conn(), t.tenant_id, sid).await.map_err(db_error)?.is_some(),
            Err(_) => false,
        },
        None => true,
    };
    let member = match (&row, &user) {
        (Some(r), Some(u)) => still_member(s, t, r.org_id.as_deref(), u.id).await,
        _ => false,
    };
    let facts = RefreshFacts {
        found: row.is_some(),
        used: row.as_ref().is_some_and(|r| r.used_at.is_some()),
        revoked: row.as_ref().is_some_and(|r| r.revoked_at.is_some()),
        expired: row.as_ref().is_none_or(|r| r.expires_at <= now()),
        client_matches: row.as_ref().is_some_and(|r| r.app_id == app.app.id.to_string()),
        scope_subset: match (&requested, &row) {
            (Some(req), Some(r)) => scope::is_subset(req, &r.scopes),
            _ => true,
        },
        subject_active: user.is_some() && session_live && member,
    };
    match (redeem_refresh(facts), row, user) {
        (RefreshOutcome::Rotate, Some(row), Some(user)) => {
            store::mark_refresh_used(tx.conn(), &rt_hash).await.map_err(db_error)?;
            let issued = issue(
                s,
                t,
                &mut tx,
                Grant {
                    app: &app.app,
                    grant_type: "refresh_token",
                    user: Some(&user),
                    scopes: requested.unwrap_or_else(|| row.scopes.clone()),
                    session_id: row.session_id.clone(),
                    org_id: row.org_id.clone(),
                    auth_time: row.auth_time,
                    amr: row.amr.clone(),
                    nonce: None,
                    refresh_family: Some(row.family_id.clone()),
                },
            )
            .await?;
            tx.commit().await.map_err(db_error)?;
            Ok(issued.body)
        }
        (RefreshOutcome::ReuseDetected, Some(row), _) => {
            let n = store::revoke_family(tx.conn(), t.tenant_id, &row.family_id).await.map_err(db_error)?;
            tx.record(Event::new(EventType::RefreshReuseDetected).data(json!({
                "client_id": app.app.id, "subject": row.subject_id, "refresh_family": row.family_id, "revoked": n,
            })));
            tx.commit().await.map_err(db_error)?;
            Err(OAuthError::invalid_grant("refresh token reuse detected; the grant has been revoked"))
        }
        (_, row, _) if row.is_some() && !facts.scope_subset => Err(OAuthError::invalid_scope("scope exceeds the original grant")),
        _ => Err(OAuthError::invalid_grant("invalid, expired or revoked refresh token")),
    }
}

async fn client_credentials(s: &AppState, t: &Tenancy, ctx: AuditCtx, app: &AppRecord, f: &TokenForm) -> Result<Value, OAuthError> {
    if !is_confidential(app.app.app_type) {
        return Err(OAuthError::new(OAuthErrorCode::UnauthorizedClient, "client_credentials requires a confidential client"));
    }
    let requested = scope::parse(f.scope.as_deref().unwrap_or_default()).map_err(OAuthError::invalid_scope)?;
    // No user, so no OIDC scopes.
    let scopes: Vec<String> = scope::grant(&requested, &app.app.allowed_scopes)
        .into_iter()
        .filter(|s| !["openid", "offline_access", "profile", "email", "phone"].contains(&s.as_str()))
        .collect();
    let mut tx = AuditedTx::begin(&s.db, ctx).await.map_err(db_error)?;
    let issued = issue(
        s,
        t,
        &mut tx,
        Grant {
            app: &app.app,
            grant_type: "client_credentials",
            user: None,
            scopes,
            session_id: None,
            org_id: None,
            auth_time: None,
            amr: Vec::new(),
            nonce: None,
            refresh_family: None,
        },
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(issued.body)
}

/// Is a verified access token still live (not revoked, session alive)?
pub async fn access_token_live(s: &AppState, t: &Tenancy, claims: &Value) -> bool {
    let Some(jti) = claims.get("jti").and_then(Value::as_str) else { return false };
    if store::is_jti_revoked(&s.db, t.tenant_id, jti).await.unwrap_or(true) {
        return false;
    }
    match claims.get("sid").and_then(Value::as_str) {
        Some(sid) => match (sid.parse::<SessionId>(), s.db.acquire().await) {
            (Ok(sid), Ok(mut c)) => store::live_session(&mut c, t.tenant_id, sid).await.ok().flatten().is_some(),
            _ => false,
        },
        None => true,
    }
}

pub async fn introspect(State(s): State<AppState>, t: Tenancy, headers: HeaderMap, Form(f): Form<TokenForm>) -> Response {
    let app = match authenticate_client(&s, &t, &headers, &f).await {
        Ok(a) => a,
        Err(e) => return OAuthReply(e).into_response(),
    };
    // Public clients cannot keep a secret, so anyone could introspect as
    // them: only confidential clients (resource servers, backends) may.
    if !oauthz_store::apps::is_confidential(app.app.app_type) {
        return OAuthReply(OAuthError::new(oauthz_oidc::error::OAuthErrorCode::UnauthorizedClient, "only confidential clients may introspect tokens"))
            .into_response();
    }
    let inactive = || reply(json!({"active": false}));
    let Some(token) = f.token.as_deref() else {
        return OAuthReply(OAuthError::invalid_request("token is required")).into_response();
    };
    if parse_secret_kind(token) == Some(SecretKind::Rt) {
        // Only the client a refresh token was issued to may introspect it.
        let Ok(mut c) = s.db.acquire().await else { return inactive() };
        let Ok(Some(r)) = store::lock_refresh(&mut c, t.tenant_id, &hash(token)).await else { return inactive() };
        let live = r.used_at.is_none() && r.revoked_at.is_none() && r.expires_at > now() && r.app_id == app.app.id.to_string();
        if !live {
            return inactive();
        }
        return reply(json!({
            "active": true, "token_type": "refresh_token", "client_id": r.app_id, "sub": r.subject_id,
            "scope": scope::join(&r.scopes), "exp": r.expires_at.unix_timestamp(), "iss": t.issuer,
            "tenant_id": t.tenant_id, "org_id": r.org_id,
        }));
    }
    match crate::signing::verify_access_token(&s, t.tenant_id, &t.issuer, token).await {
        Ok(claims) if access_token_live(&s, &t, &claims).await => {
            // Token claims for the resource server, without profile data
            // (that is what UserInfo, with its own consent, is for).
            const PROFILE: &[&str] = &[
                "email",
                "email_verified",
                "phone_number",
                "phone_number_verified",
                "name",
                "given_name",
                "family_name",
                "middle_name",
                "nickname",
                "preferred_username",
                "picture",
                "profile",
                "website",
                "gender",
                "birthdate",
                "zoneinfo",
                "locale",
                "address",
            ];
            let mut out = claims;
            if let Some(m) = out.as_object_mut() {
                m.retain(|k, _| !PROFILE.contains(&k.as_str()));
            }
            out["active"] = json!(true);
            out["token_type"] = json!("Bearer");
            reply(out)
        }
        _ => inactive(),
    }
}

pub async fn revoke(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Form(f): Form<TokenForm>) -> Response {
    let app = match authenticate_client(&s, &t, &headers, &f).await {
        Ok(a) => a,
        Err(e) => return OAuthReply(e).into_response(),
    };
    let Some(token) = f.token.as_deref() else {
        return OAuthReply(OAuthError::invalid_request("token is required")).into_response();
    };
    let result: Result<(), OAuthError> = async {
        let mut tx = AuditedTx::begin(&s.db, audit_ctx(&t, &app, meta)).await.map_err(db_error)?;
        if parse_secret_kind(token) == Some(SecretKind::Rt) {
            if let Some(r) = store::lock_refresh(tx.conn(), t.tenant_id, &hash(token)).await.map_err(db_error)?
                && r.app_id == app.app.id.to_string()
            {
                let n = store::revoke_family(tx.conn(), t.tenant_id, &r.family_id).await.map_err(db_error)?;
                tx.record(Event::new(EventType::TokenRevoked).data(json!({
                    "client_id": app.app.id, "token_type": "refresh_token", "refresh_family": r.family_id, "revoked": n,
                })));
                tx.commit().await.map_err(db_error)?;
            }
        } else if let Ok(claims) = crate::signing::verify_access_token(&s, t.tenant_id, &t.issuer, token).await
            && claims.get("client_id").and_then(Value::as_str) == Some(app.app.id.to_string().as_str())
            && let (Some(jti), Some(exp)) = (claims.get("jti").and_then(Value::as_str), claims.get("exp").and_then(Value::as_i64))
        {
            let exp = time::OffsetDateTime::from_unix_timestamp(exp).map_err(db_error)?;
            store::revoke_jti(tx.conn(), t.tenant_id, jti, exp).await.map_err(db_error)?;
            tx.record(Event::new(EventType::TokenRevoked).data(json!({"client_id": app.app.id, "token_type": "access_token", "jti": jti})));
            tx.commit().await.map_err(db_error)?;
        }
        Ok(())
    }
    .await;
    match result {
        // RFC 7009 §2.2: invalid or unknown tokens also get 200.
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => OAuthReply(e).into_response(),
    }
}
