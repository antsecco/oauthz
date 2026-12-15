//! Token, introspection (RFC 7662) and revocation (RFC 7009) endpoints.

use crate::client_cert::{ClientCert, Presented};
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
use oauthz_zid::{AppId, OrgId, ProjectId, UserId};
use serde::Deserialize;
use serde_json::{Value, json};

use super::issue::{Grant, prepare};
use super::{hash, now};
use crate::auth::Meta;
use crate::state::AppState;
use crate::tenancy::Tenancy;

/// An OAuth error response (`Cache-Control: no-store`, RFC 6749 §5.2;
/// `WWW-Authenticate` on 401).
pub struct OAuthReply(pub OAuthError);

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

pub(super) fn db_error(e: impl std::fmt::Display) -> OAuthError {
    tracing::error!(error = %e, "token endpoint storage error");
    OAuthError::server_error("internal error")
}

/// An unknown client fails authentication; a client that could not be read
/// is the server's fault, not the client's.
pub(super) fn client_lookup(e: oauthz_store::StoreError, unknown: OAuthError) -> OAuthError {
    match e {
        oauthz_store::StoreError::NotFound => unknown,
        e => db_error(e),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct TokenForm {
    pub(super) grant_type: Option<String>,
    pub(super) code: Option<String>,
    pub(super) redirect_uri: Option<String>,
    pub(super) code_verifier: Option<String>,
    pub(super) refresh_token: Option<String>,
    pub(super) scope: Option<String>,
    pub(super) client_id: Option<String>,
    pub(super) client_secret: Option<String>,
    pub(super) token: Option<String>,
    #[allow(dead_code)]
    pub(super) token_type_hint: Option<String>,
    /// Device authorization requests: the org context (like `/oauth/authorize`).
    pub(super) org_id: Option<String>,
    pub(super) client_assertion_type: Option<String>,
    pub(super) client_assertion: Option<String>,
    // Device authorization grant (RFC 8628).
    pub(super) device_code: Option<String>,
    // Token exchange (RFC 8693).
    pub(super) subject_token: Option<String>,
    pub(super) subject_token_type: Option<String>,
    pub(super) actor_token: Option<String>,
    pub(super) actor_token_type: Option<String>,
    pub(super) requested_token_type: Option<String>,
    pub(super) audience: Option<String>,
    pub(super) resource: Option<String>,
    /// RFC 9396: details for client_credentials, or a subset of those
    /// granted for authorization_code and refresh_token.
    pub(super) authorization_details: Option<String>,
    // Backchannel authentication (CIBA §7.1) and its grant (§10.1).
    pub(super) login_hint: Option<String>,
    pub(super) id_token_hint: Option<String>,
    pub(super) login_hint_token: Option<String>,
    pub(super) binding_message: Option<String>,
    pub(super) requested_expiry: Option<String>,
    pub(super) client_notification_token: Option<String>,
    pub(super) request: Option<String>,
    pub(super) auth_req_id: Option<String>,
}

fn form_decode(s: &str) -> String {
    url::form_urlencoded::parse(format!("x={s}").as_bytes()).next().map(|(_, v)| v.into_owned()).unwrap_or_default()
}

/// Authenticates the client: `client_secret_basic`, `client_secret_post`,
/// `private_key_jwt`, `tls_client_auth`, `self_signed_tls_client_auth`, or
/// `none` for public clients. Exactly one method may be used, and it must
/// be the one registered for the client, if any. `cert` is the TLS client
/// certificate of the request.
pub async fn authenticate_client(s: &AppState, t: &Tenancy, headers: &HeaderMap, f: &TokenForm, cert: Option<&ClientCert>) -> Result<AppRecord, OAuthError> {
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
    let methods = [basic.is_some(), f.client_secret.is_some(), f.client_assertion.is_some()].iter().filter(|m| **m).count();
    if methods > 1 {
        return Err(OAuthError::invalid_request("use only one client authentication method"));
    }
    let unknown = || OAuthError::invalid_client("client authentication failed");
    if let Some(assertion) = &f.client_assertion {
        if f.client_assertion_type.as_deref() != Some(oauthz_oidc::proof::CLIENT_ASSERTION_TYPE) {
            return Err(OAuthError::invalid_client("unsupported client_assertion_type"));
        }
        // The client is the assertion's subject (client_id may be omitted).
        let claimed = unverified_claim(assertion, "sub").ok_or_else(unknown)?;
        if f.client_id.as_deref().is_some_and(|c| c != claimed) {
            return Err(OAuthError::invalid_client("client_id mismatch"));
        }
        let app_id: AppId = claimed.parse().map_err(|_| unknown())?;
        let app = apps::get(&s.db, t.tenant_id, app_id).await.map_err(|e| client_lookup(e, unknown()))?;
        if app.app.token_endpoint_auth_method.as_deref() != Some("private_key_jwt") {
            return Err(unknown());
        }
        let keys: Vec<Value> = app.app.jwks.as_ref().and_then(|j| j.get("keys")).and_then(Value::as_array).cloned().unwrap_or_default();
        let base = t.issuer.trim_end_matches('/');
        // The endpoint URLs as advertised, and their internal aliases.
        let mut endpoints: Vec<String> = ["token", "par", "introspect", "revoke", "device_authorization"].iter().map(|e| format!("{base}/oauth/{e}")).collect();
        endpoints.extend(["token", "par", "introspect", "revoke", "device_authorization"].iter().map(|e| s.config.routes.url(base, e)));
        endpoints.dedup();
        let mut audiences: Vec<&str> = endpoints.iter().map(String::as_str).collect();
        audiences.push(&t.issuer);
        let verified = oauthz_oidc::proof::verify_client_assertion(assertion, &keys, &claimed, &audiences, now().unix_timestamp()).map_err(|e| {
            tracing::debug!(error = %e, "client assertion refused");
            unknown()
        })?;
        // `exp` is within minutes of now (verify_client_assertion).
        let exp = time::OffsetDateTime::from_unix_timestamp(verified.exp).ok().ok_or_else(unknown)?;
        if !store::use_jti(&s.db, &hash(&format!("client_assertion:{claimed}:{}", verified.jti)), exp).await.map_err(db_error)? {
            return Err(OAuthError::invalid_client("client assertion already used"));
        }
        return Ok(app);
    }
    let (client_id, secret, via_basic) = match basic {
        Some((id, secret)) => {
            if f.client_id.as_deref().is_some_and(|c| c != id) {
                return Err(OAuthError::invalid_client("client_id mismatch"));
            }
            (id, Some(secret), true)
        }
        None => (f.client_id.clone().ok_or_else(|| OAuthError::invalid_client("client authentication required"))?, f.client_secret.clone(), false),
    };
    let app_id: AppId = client_id.parse().map_err(|_| unknown())?;
    let app = apps::get(&s.db, t.tenant_id, app_id).await.map_err(|e| client_lookup(e, unknown()))?;
    let method_ok = match app.app.token_endpoint_auth_method.as_deref() {
        None => true,
        Some("client_secret_basic") => via_basic,
        Some("client_secret_post") => !via_basic,
        Some("none") => secret.is_none(),
        // RFC 8705 §2: the TLS certificate is the credential.
        Some(m @ ("tls_client_auth" | "self_signed_tls_client_auth")) => {
            return match (secret, cert) {
                (None, Some(cert)) if certificate_authenticates(s, &app.app, m, cert) => Ok(app),
                _ => Err(unknown()),
            };
        }
        Some(_) => false, // private_key_jwt needs an assertion
    };
    if !method_ok {
        return Err(unknown());
    }
    match (&app.secret_hash, secret) {
        (Some(h), Some(sec)) if parse_secret_kind(&sec) == Some(SecretKind::Cs) && verify_secret(&sec, h) => Ok(app),
        (None, None) if !is_confidential(app.app.app_type) => Ok(app),
        _ => Err(unknown()),
    }
}

/// RFC 8705 §2.1: the certificate chains to a trusted CA and names the
/// registered subject; §2.2: it is one of the client's registered ones.
fn certificate_authenticates(s: &AppState, app: &oauthz_domain::App, method: &str, cert: &ClientCert) -> bool {
    if method == "self_signed_tls_client_auth" {
        return app.jwks.as_ref().is_some_and(|jwks| oauthz_oidc::mtls::self_signed_matches(cert.leaf(), jwks));
    }
    let Some(verifier) = &s.client_cert_verifier else { return false };
    let Ok(Some((kind, value))) = apps::app_subject(app) else { return false };
    let now = oauthz_tls::rustls::pki_types::UnixTime::now();
    verifier.verify_client_cert(cert.leaf(), cert.intermediates(), now).is_ok() && oauthz_oidc::mtls::subject_matches(cert.leaf(), kind, &value)
}

/// A claim of a JWT read without verifying it (only to find the key).
fn unverified_claim(jwt: &str, claim: &str) -> Option<String> {
    let payload = jwt.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload).ok()?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    v.get(claim).and_then(Value::as_str).map(str::to_owned)
}

fn audit_ctx(t: &Tenancy, app: &AppRecord, meta: RequestMeta) -> AuditCtx {
    AuditCtx { tenant_id: t.tenant_id, actor: Actor { kind: ActorKind::App, id: Some(app.app.id.into()), cred_id: None, impersonator: None }, meta }
}

fn reply(body: Value) -> Response {
    (StatusCode::OK, [(header::CACHE_CONTROL, "no-store"), (header::PRAGMA, "no-cache")], Json(body)).into_response()
}

pub async fn token(
    State(s): State<AppState>,
    t: Tenancy,
    Meta(meta): Meta,
    Presented(cert): Presented,
    headers: HeaderMap,
    Form(f): Form<TokenForm>,
) -> Response {
    match token_inner(&s, &t, meta, &headers, &f, cert.as_ref()).await {
        Ok(body) => reply(body),
        Err(e) => OAuthReply(e).into_response(),
    }
}

async fn token_inner(s: &AppState, t: &Tenancy, meta: RequestMeta, headers: &HeaderMap, f: &TokenForm, cert: Option<&ClientCert>) -> Result<Value, OAuthError> {
    let app = authenticate_client(s, t, headers, f, cert).await?;
    let grant_type = f.grant_type.as_deref().ok_or_else(|| OAuthError::invalid_request("grant_type is required"))?;
    let kind =
        GrantKind::parse(grant_type).ok_or_else(|| OAuthError::new(OAuthErrorCode::UnsupportedGrantType, format!("unsupported grant_type {grant_type}")))?;
    if !apps::may_use_grant(&app.app, grant_type) {
        return Err(OAuthError::new(OAuthErrorCode::UnauthorizedClient, format!("client may not use {grant_type}")));
    }
    // RFC 9449: a proof binds the issued tokens to its key.
    let dpop = crate::dpop::proof(s, t, headers, &axum::http::Method::POST, &crate::dpop::request_url(s, t, "/oauth/token"), None)
        .await
        .map_err(crate::dpop::oauth_error)?;
    if app.app.require_dpop && dpop.is_none() {
        return Err(OAuthError::new(OAuthErrorCode::InvalidDpopProof, "this client must send a DPoP proof"));
    }
    if f.authorization_details.is_some() && matches!(kind, GrantKind::Device | GrantKind::Exchange | GrantKind::Ciba) {
        return Err(super::rar::unsupported());
    }
    let ctx = audit_ctx(t, &app, meta);
    // RFC 8705 §3: the client's certificate binds the tokens it asked to.
    let x5t = match (app.app.tls_client_certificate_bound_access_tokens, cert) {
        (true, Some(c)) => Some(c.thumbprint()),
        (true, None) => return Err(OAuthError::invalid_request("this client's tokens are bound to its TLS client certificate, and none was presented")),
        (false, _) => None,
    };
    let bind = super::issue::Binding { jkt: dpop.as_deref(), x5t };
    match kind {
        GrantKind::Code => code_grant(s, t, ctx, &app, f, bind).await,
        GrantKind::Refresh => refresh_grant(s, t, ctx, &app, f, bind, cert.map(ClientCert::thumbprint)).await,
        GrantKind::ClientCredentials => client_credentials(s, t, ctx, &app, f, bind).await,
        GrantKind::Device => super::device::device_grant(s, t, ctx, &app, f.device_code.as_deref(), bind).await,
        GrantKind::Ciba => super::ciba::ciba_grant(s, t, ctx, &app, f.auth_req_id.as_deref(), bind).await,
        GrantKind::Exchange => {
            super::exchange::exchange(
                s,
                t,
                ctx,
                &app,
                &super::exchange::Request {
                    subject_token: f.subject_token.as_deref(),
                    subject_token_type: f.subject_token_type.as_deref(),
                    actor_token: f.actor_token.as_deref(),
                    actor_token_type: f.actor_token_type.as_deref(),
                    requested_token_type: f.requested_token_type.as_deref(),
                    audience: f.audience.as_deref(),
                    resource: f.resource.as_deref(),
                    scope: f.scope.as_deref(),
                },
                bind,
            )
            .await
        }
    }
}

/// The grant types the token endpoint implements (`apps::GRANT_TYPES`).
enum GrantKind {
    Code,
    Refresh,
    ClientCredentials,
    Device,
    Exchange,
    Ciba,
}

impl GrantKind {
    fn parse(g: &str) -> Option<Self> {
        Some(match g {
            "authorization_code" => Self::Code,
            "refresh_token" => Self::Refresh,
            "client_credentials" => Self::ClientCredentials,
            apps::DEVICE_CODE => Self::Device,
            apps::TOKEN_EXCHANGE => Self::Exchange,
            apps::CIBA => Self::Ciba,
            _ => return None,
        })
    }
}

/// The user if they still exist and are active; a storage failure is an error,
/// not an inactive user.
async fn active_user(s: &AppState, t: &Tenancy, id: &str) -> Result<Option<oauthz_domain::User>, OAuthError> {
    let Ok(uid) = id.parse::<UserId>() else { return Ok(None) };
    match oauthz_store::users::get(&s.db, t.tenant_id, uid).await {
        Ok(u) => Ok(Some(u).filter(|u| u.state == UserState::Active)),
        Err(oauthz_store::StoreError::NotFound) => Ok(None),
        Err(e) => Err(db_error(e)),
    }
}

pub(crate) async fn project_allowed(s: &AppState, t: &Tenancy, org: OrgId, project: ProjectId, user: UserId) -> bool {
    oauthz_store::projects::get(&s.db, t.tenant_id, project).await.is_ok_and(|p| p.org_id == org)
        && s.authz(t.tenant_id).check(&ObjectRef::from_zid(project), "can_view", &ObjectRef::from_zid(user).subject()).await.unwrap_or(false)
}

pub(crate) async fn workspace_allowed(s: &AppState, t: &Tenancy, workspace: store::Workspace, user: UserId) -> bool {
    let Some(org) = workspace.org_id else { return workspace.project_id.is_none() };
    if !s.authz(t.tenant_id).check(&ObjectRef::from_zid(org), "member", &ObjectRef::from_zid(user).subject()).await.unwrap_or(false) {
        return false;
    }
    match workspace.project_id {
        Some(project) => project_allowed(s, t, org, project, user).await,
        None => true,
    }
}

pub(super) async fn grant_workspace_allowed(s: &AppState, t: &Tenancy, org: Option<&str>, project: Option<&str>, user: UserId) -> bool {
    let (Ok(org_id), Ok(project_id)) = (org.map(str::parse).transpose(), project.map(str::parse).transpose()) else { return false };
    workspace_allowed(s, t, store::Workspace { org_id, project_id }, user).await
}

/// How often a grant starts over when the code, token or request it read
/// changed before it could lock it (a concurrent redemption, decision or
/// revocation): the next read sees the change.
///
/// Each attempt reads its row without a lock, checks it and mints the
/// tokens ([`super::issue::prepare`]: database reads and Actions hooks, so
/// no transaction may be open), then locks the row and stores its writes
/// only if the row is unchanged. Minting can take a while, so the org and
/// project membership is checked again after it, and the expiry once the
/// lock is held; a failure to mint counts only once the row is found
/// unchanged (a concurrent redemption makes this one a replay).
pub(super) const REDEEM_ATTEMPTS: usize = 3;

/// The answer once every attempt found its row changed.
pub(super) fn changed() -> OAuthError {
    OAuthError::invalid_grant("the grant changed while it was being redeemed; try again")
}

async fn code_grant(s: &AppState, t: &Tenancy, ctx: AuditCtx, app: &AppRecord, f: &TokenForm, bind: super::issue::Binding<'_>) -> Result<Value, OAuthError> {
    let code = f.code.as_deref().ok_or_else(|| OAuthError::invalid_request("code is required"))?;
    let audience = resource_audience(s, t, f.resource.as_deref()).await?;
    let code_hash = hash(code);
    // Each attempt either settles the redemption (a body or an error) or
    // finds that the row changed after it was read and starts over.
    let mut issued = None;
    let mut attempts = 0;
    while issued.is_none() && attempts < REDEEM_ATTEMPTS {
        attempts += 1;
        let attempt: Result<Option<Value>, OAuthError> = {
            let row = store::code(&s.db, t.tenant_id, &code_hash).await.map_err(db_error)?;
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
                    if row.dpop_jkt.as_deref().is_some_and(|j| bind.jkt != Some(j)) {
                        return Err(OAuthError::new(OAuthErrorCode::InvalidDpopProof, "the authorization code is bound to another DPoP key (dpop_jkt)"));
                    }
                    let user = active_user(s, t, &row.user_id).await?.ok_or_else(|| OAuthError::invalid_grant("user is no longer active"))?;
                    if !store::session_live(&s.db, t.tenant_id, &row.session_id).await.map_err(db_error)? {
                        return Err(OAuthError::invalid_grant("the session has ended"));
                    }
                    if !grant_workspace_allowed(s, t, row.org_id.as_deref(), row.project_id.as_deref(), user.id).await {
                        return Err(OAuthError::invalid_grant("no longer a member of the organization or no longer able to access the project"));
                    }
                    let details = super::rar::narrow(f.authorization_details.as_deref(), &row.authorization_details)?;
                    let family = uuid::Uuid::new_v4().to_string();
                    let prepared = prepare(
                        s,
                        t,
                        Grant {
                            app: &app.app,
                            grant_type: "authorization_code",
                            user: Some(&user),
                            scopes: row.scopes.clone(),
                            session_id: Some(row.session_id.clone()),
                            org_id: row.org_id.clone(),
                            project_id: row.project_id.clone(),
                            auth_time: Some(row.auth_time),
                            amr: row.amr.clone(),
                            nonce: row.nonce.clone(),
                            refresh_family: Some(family.clone()),
                            dpop_jkt: bind.jkt.map(str::to_owned),
                            x5t_s256: bind.x5t.map(str::to_owned),
                            audience: audience.clone(),
                            act: None,
                            not_after: None,
                            authorization_details: details,
                            granted_details: row.authorization_details.0.clone(),
                        },
                    )
                    .await;
                    if !grant_workspace_allowed(s, t, row.org_id.as_deref(), row.project_id.as_deref(), user.id).await {
                        return Err(OAuthError::invalid_grant("no longer a member of the organization or no longer able to access the project"));
                    }
                    let mut tx = AuditedTx::begin(&s.db, ctx.clone()).await.map_err(db_error)?;
                    if store::lock_code(tx.conn(), t.tenant_id, &code_hash).await.map_err(db_error)?.as_ref() != Some(&row) {
                        continue;
                    }
                    if row.expires_at <= now() {
                        return Err(OAuthError::invalid_grant("invalid, expired or mismatched authorization code"));
                    }
                    let issued = prepared?.store(&mut tx, t.tenant_id).await?;
                    store::consume_code(tx.conn(), &code_hash, Some(&family), &issued.access_jti).await.map_err(db_error)?;
                    store::note_session_client(tx.conn(), &row.session_id, &row.app_id).await.map_err(db_error)?;
                    tx.commit().await.map_err(db_error)?;
                    Ok(Some(issued.body))
                }
                (CodeOutcome::Replay, Some(row)) => {
                    // RFC 6749 §4.1.2: revoke what was issued from this code (a
                    // consumed code always names both).
                    let (Some(family), Some(jti)) = (&row.family_id, &row.access_jti) else { return Err(db_error("consumed code without its grant")) };
                    let mut tx = AuditedTx::begin(&s.db, ctx.clone()).await.map_err(db_error)?;
                    if store::lock_code(tx.conn(), t.tenant_id, &code_hash).await.map_err(db_error)?.as_ref() != Some(&row) {
                        continue;
                    }
                    store::revoke_family(tx.conn(), t.tenant_id, family).await.map_err(db_error)?;
                    // Long enough to outlive any access token issued from the code.
                    let exp = now() + time::Duration::seconds(super::MAX_ACCESS_TTL_SECS);
                    store::revoke_jti(tx.conn(), t.tenant_id, jti, exp).await.map_err(db_error)?;
                    tx.record(Event::new(EventType::CodeReplayDetected).data(json!({
                        "client_id": app.app.id, "user_id": row.user_id, "refresh_family": row.family_id, "jti": row.access_jti,
                    })));
                    tx.commit().await.map_err(db_error)?;
                    Err(OAuthError::invalid_grant("authorization code already used"))
                }
                _ => Err(OAuthError::invalid_grant("invalid, expired or mismatched authorization code")),
            }
        };
        issued = attempt?;
    }
    issued.ok_or_else(changed)
}

/// `presented` is the thumbprint of the request's certificate, which a
/// certificate-bound refresh token needs even once the app stops binding new
/// tokens.
async fn refresh_grant(
    s: &AppState,
    t: &Tenancy,
    ctx: AuditCtx,
    app: &AppRecord,
    f: &TokenForm,
    bind: super::issue::Binding<'_>,
    presented: Option<&str>,
) -> Result<Value, OAuthError> {
    let rt = f.refresh_token.as_deref().ok_or_else(|| OAuthError::invalid_request("refresh_token is required"))?;
    if parse_secret_kind(rt) != Some(SecretKind::Rt) {
        return Err(OAuthError::invalid_grant("malformed refresh token"));
    }
    let rt_hash = hash(rt);
    let audience = resource_audience(s, t, f.resource.as_deref()).await?;
    let requested = match &f.scope {
        Some(sc) => Some(scope::parse(sc).map_err(OAuthError::invalid_scope)?),
        None => None,
    };
    // Each attempt either settles the redemption (a body or an error) or
    // finds that the row changed after it was read and starts over.
    let mut issued = None;
    let mut attempts = 0;
    while issued.is_none() && attempts < REDEEM_ATTEMPTS {
        attempts += 1;
        let attempt: Result<Option<Value>, OAuthError> = {
            let row = store::refresh(&s.db, t.tenant_id, &rt_hash).await.map_err(db_error)?;
            // A DPoP-bound refresh token only works with a proof of the same key
            // (checked before rotation, so a stolen token cannot burn the family).
            if let Some(bound) = row.as_ref().and_then(|r| r.dpop_jkt.as_deref())
                && row.as_ref().is_some_and(|r| r.app_id == app.app.id.to_string())
                && bind.jkt != Some(bound)
            {
                return Err(OAuthError::new(OAuthErrorCode::InvalidDpopProof, "the refresh token is bound to a different DPoP key"));
            }
            // Likewise a certificate-bound one (RFC 8705 §4).
            if let Some(bound) = row.as_ref().and_then(|r| r.x5t_s256.as_deref())
                && row.as_ref().is_some_and(|r| r.app_id == app.app.id.to_string())
                && presented != Some(bound)
            {
                return Err(OAuthError::invalid_grant("the refresh token is bound to a different TLS client certificate"));
            }
            let user = match &row {
                Some(r) => active_user(s, t, &r.subject_id).await?,
                None => None,
            };
            let session_live = match row.as_ref().and_then(|r| r.session_id.as_deref()) {
                Some(sid) => store::session_live(&s.db, t.tenant_id, sid).await.map_err(db_error)?,
                None => true,
            };
            let context_allowed = match (&row, &user) {
                (Some(r), Some(u)) => grant_workspace_allowed(s, t, r.org_id.as_deref(), r.project_id.as_deref(), u.id).await,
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
                subject_active: user.is_some() && session_live && context_allowed,
            };
            match (redeem_refresh(facts), row, user) {
                (RefreshOutcome::Rotate, Some(row), Some(user)) => {
                    let details = super::rar::narrow(f.authorization_details.as_deref(), &row.authorization_details)?;
                    let prepared = prepare(
                        s,
                        t,
                        Grant {
                            app: &app.app,
                            grant_type: "refresh_token",
                            user: Some(&user),
                            scopes: requested.clone().unwrap_or_else(|| row.scopes.clone()),
                            session_id: row.session_id.clone(),
                            org_id: row.org_id.clone(),
                            project_id: row.project_id.clone(),
                            auth_time: row.auth_time,
                            amr: row.amr.clone(),
                            nonce: None,
                            refresh_family: Some(row.family_id.clone()),
                            dpop_jkt: bind.jkt.map(str::to_owned),
                            x5t_s256: bind.x5t.map(str::to_owned),
                            audience: audience.clone(),
                            act: None,
                            not_after: None,
                            authorization_details: details,
                            granted_details: row.authorization_details.0.clone(),
                        },
                    )
                    .await;
                    if !grant_workspace_allowed(s, t, row.org_id.as_deref(), row.project_id.as_deref(), user.id).await {
                        return Err(OAuthError::invalid_grant("invalid, expired or revoked refresh token"));
                    }
                    let mut tx = AuditedTx::begin(&s.db, ctx.clone()).await.map_err(db_error)?;
                    if store::lock_refresh(tx.conn(), t.tenant_id, &rt_hash).await.map_err(db_error)?.as_ref() != Some(&row) {
                        continue;
                    }
                    if row.expires_at <= now() {
                        return Err(OAuthError::invalid_grant("invalid, expired or revoked refresh token"));
                    }
                    let prepared = prepared?;
                    store::mark_refresh_used(tx.conn(), &rt_hash).await.map_err(db_error)?;
                    let issued = prepared.store(&mut tx, t.tenant_id).await?;
                    tx.commit().await.map_err(db_error)?;
                    Ok(Some(issued.body))
                }
                (RefreshOutcome::ReuseDetected, Some(row), _) => {
                    let mut tx = AuditedTx::begin(&s.db, ctx.clone()).await.map_err(db_error)?;
                    if store::lock_refresh(tx.conn(), t.tenant_id, &rt_hash).await.map_err(db_error)?.as_ref() != Some(&row) {
                        continue;
                    }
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
        };
        issued = attempt?;
    }
    issued.ok_or_else(changed)
}

/// RFC 8707: a token requested for `resource` names it as its audience.
/// The resource must be the registered `resource_uri` of an app of the
/// tenant.
pub(super) async fn resource_audience(s: &AppState, t: &Tenancy, resource: Option<&str>) -> Result<Option<String>, OAuthError> {
    let Some(r) = resource else { return Ok(None) };
    let registered = apps::by_resource(&s.db, t.tenant_id, r).await.map_err(db_error)?;
    registered
        .map(|_| Some(r.to_owned()))
        .ok_or_else(|| OAuthError::new(OAuthErrorCode::InvalidTarget, "resource is not a registered resource indicator of this tenant"))
}

async fn client_credentials(
    s: &AppState,
    t: &Tenancy,
    ctx: AuditCtx,
    app: &AppRecord,
    f: &TokenForm,
    bind: super::issue::Binding<'_>,
) -> Result<Value, OAuthError> {
    // Confidential clients only: apps::may_use_grant.
    let requested = scope::parse(f.scope.as_deref().unwrap_or_default()).map_err(OAuthError::invalid_scope)?;
    // No user, so no OIDC scopes.
    let scopes: Vec<String> = scope::grant(&requested, &app.app.allowed_scopes)
        .into_iter()
        .filter(|s| !["openid", "offline_access", "profile", "email", "phone"].contains(&s.as_str()))
        .collect();
    let audience = resource_audience(s, t, f.resource.as_deref()).await?;
    let details = match f.authorization_details.as_deref() {
        Some(raw) => {
            let settings = oauthz_store::tenants::settings(&s.db, t.tenant_id).await.map_err(db_error)?;
            super::rar::parse(raw, &settings, &app.app.authorization_details_types)?
        }
        None => Vec::new(),
    };
    let prepared = prepare(
        s,
        t,
        Grant {
            app: &app.app,
            grant_type: "client_credentials",
            user: None,
            scopes,
            session_id: None,
            org_id: app.app.org_id.map(|org| t.org_id.unwrap_or(org).to_string()),
            project_id: None,
            auth_time: None,
            amr: Vec::new(),
            nonce: None,
            refresh_family: None,
            dpop_jkt: bind.jkt.map(str::to_owned),
            x5t_s256: bind.x5t.map(str::to_owned),
            audience,
            act: None,
            not_after: None,
            granted_details: details.clone(),
            authorization_details: details,
        },
    )
    .await?;
    let mut tx = AuditedTx::begin(&s.db, ctx).await.map_err(db_error)?;
    let issued = prepared.store(&mut tx, t.tenant_id).await?;
    tx.commit().await.map_err(db_error)?;
    Ok(issued.body)
}

/// Is a verified access token still live (not revoked, session alive)?
pub async fn access_token_live(s: &AppState, t: &Tenancy, claims: &Value) -> bool {
    let Some(jti) = claims.get("jti").and_then(Value::as_str) else { return false };
    if store::is_jti_revoked(&s.db, t.tenant_id, jti).await.unwrap_or(true) {
        return false;
    }
    if let Some(sid) = claims.get("sid").and_then(Value::as_str)
        && !store::session_live(&s.db, t.tenant_id, sid).await.unwrap_or(false)
    {
        return false;
    }
    let org = claims.get("org_id").and_then(Value::as_str);
    let project = claims.get("project_id").and_then(Value::as_str);
    match claims.get("sub").and_then(Value::as_str).and_then(|sub| sub.parse::<UserId>().ok()) {
        Some(user) => grant_workspace_allowed(s, t, org, project, user).await,
        None => project.is_none(),
    }
}

pub async fn introspect(State(s): State<AppState>, t: Tenancy, Presented(cert): Presented, headers: HeaderMap, Form(f): Form<TokenForm>) -> Response {
    let app = match authenticate_client(&s, &t, &headers, &f, cert.as_ref()).await {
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
        let Ok(Some(r)) = store::refresh(&s.db, t.tenant_id, &hash(token)).await else { return inactive() };
        let live = r.used_at.is_none() && r.revoked_at.is_none() && r.expires_at > now() && r.app_id == app.app.id.to_string();
        if !live {
            return inactive();
        }
        if r.org_id.is_some() || r.project_id.is_some() {
            let Ok(uid) = r.subject_id.parse::<UserId>() else { return inactive() };
            if !grant_workspace_allowed(&s, &t, r.org_id.as_deref(), r.project_id.as_deref(), uid).await {
                return inactive();
            }
        }
        let mut body = json!({
            "active": true, "token_type": "refresh_token", "client_id": r.app_id, "sub": r.subject_id,
            "scope": scope::join(&r.scopes), "exp": r.expires_at.unix_timestamp(), "iss": t.issuer,
            "tenant_id": t.tenant_id, "org_id": r.org_id,
        });
        if let Some(project) = r.project_id {
            body["project_id"] = json!(project);
        }
        if !r.authorization_details.is_empty() {
            body["authorization_details"] = json!(r.authorization_details.0);
        }
        return reply(body);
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
            // RFC 9449 §6.2: bound tokens report `cnf` (kept) and the scheme.
            let token_type = if crate::dpop::bound_jkt(&claims).is_some() { "DPoP" } else { "Bearer" };
            let Value::Object(mut out) = claims else { return inactive() };
            out.retain(|k, _| !PROFILE.contains(&k.as_str()));
            out.insert("active".into(), json!(true));
            out.insert("token_type".into(), json!(token_type));
            reply(Value::Object(out))
        }
        _ => inactive(),
    }
}

pub async fn revoke(
    State(s): State<AppState>,
    t: Tenancy,
    Meta(meta): Meta,
    Presented(cert): Presented,
    headers: HeaderMap,
    Form(f): Form<TokenForm>,
) -> Response {
    let app = match authenticate_client(&s, &t, &headers, &f, cert.as_ref()).await {
        Ok(a) => a,
        Err(e) => return OAuthReply(e).into_response(),
    };
    let Some(token) = f.token.as_deref() else {
        return OAuthReply(OAuthError::invalid_request("token is required")).into_response();
    };
    let result: Result<(), OAuthError> = async {
        if parse_secret_kind(token) == Some(SecretKind::Rt) {
            let mut tx = AuditedTx::begin(&s.db, audit_ctx(&t, &app, meta)).await.map_err(db_error)?;
            if let Some(r) = store::lock_refresh(tx.conn(), t.tenant_id, &hash(token)).await.map_err(db_error)?
                && r.app_id == app.app.id.to_string()
            {
                let n = store::revoke_family(tx.conn(), t.tenant_id, &r.family_id).await.map_err(db_error)?;
                tx.record(Event::new(EventType::TokenRevoked).data(json!({
                    "client_id": app.app.id, "token_type": "refresh_token", "refresh_family": r.family_id, "revoked": n,
                })));
                tx.commit().await.map_err(db_error)?;
            }
        } else if let Ok(claims) = crate::signing::verify_access_token(&s, t.tenant_id, &t.issuer, token).await.map(Ok).or_else(|e| match e {
            // Unknown to us, it cannot be revoked; unreadable, it might be ours.
            oauthz_oidc::jwt::JwtError::KeysUnavailable => Err(db_error(e)),
            e => Ok(Err(e)),
        })? && claims.get("client_id").and_then(Value::as_str) == Some(app.app.id.to_string().as_str())
            && let (Some(jti), Some(exp)) = (claims.get("jti").and_then(Value::as_str), claims.get("exp").and_then(Value::as_i64))
        {
            let exp = time::OffsetDateTime::from_unix_timestamp(exp).map_err(db_error)?;
            // Opened once the token is verified: verifying reads keys.
            let mut tx = AuditedTx::begin(&s.db, audit_ctx(&t, &app, meta)).await.map_err(db_error)?;
            store::revoke_jti(tx.conn(), t.tenant_id, jti, exp).await.map_err(db_error)?;
            tx.record(Event::new(EventType::TokenRevoked).data(json!({"client_id": app.app.id, "token_type": "access_token", "jti": jti})));
            tx.commit().await.map_err(db_error)?;
        }
        Ok(())
    }
    .await;
    // RFC 7009 §2.2: invalid or unknown tokens also get 200.
    result.map_or_else(|e| OAuthReply(e).into_response(), |()| StatusCode::OK.into_response())
}
