//! Dynamic client registration (RFC 7591) and its management protocol
//! (RFC 7592). Registering needs an initial access token, created in the
//! console for one project; the app lands in that project and follows the
//! same rules as one created there (ML-DSA keys only, no `oauthz:api`).

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use oauthz_domain::token::verify_secret;
use oauthz_domain::{App, AppType};

use oauthz_oidc::mtls::SubjectKind;
use oauthz_oidc::{OAuthError, OAuthErrorCode};
use oauthz_store::apps::{self, AppPatch, NewApp, is_confidential};
use oauthz_store::registration;
use oauthz_store::{Actor, ActorKind, AuditCtx, AuditedTx, StoreError};
use oauthz_zid::AppId;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::token::db_error;
use crate::api::projects::{dev_mode, logout_uri_problem};
use crate::auth::Meta;
use crate::state::AppState;
use crate::tenancy::Tenancy;

/// Client metadata (RFC 7591 §2, OIDC Registration §2, Back- and
/// Front-Channel Logout). Fields oauthz does not store are ignored, as §2
/// asks; those it cannot honour are refused.
#[derive(Debug, Default, Deserialize)]
struct Metadata {
    #[serde(default)]
    redirect_uris: Vec<String>,
    token_endpoint_auth_method: Option<String>,
    grant_types: Option<Vec<String>>,
    response_types: Option<Vec<String>>,
    client_name: Option<String>,
    scope: Option<String>,
    jwks: Option<Value>,
    jwks_uri: Option<String>,
    software_statement: Option<String>,
    application_type: Option<String>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    backchannel_logout_uri: Option<String>,
    frontchannel_logout_uri: Option<String>,
    /// RFC 9396 §10.
    #[serde(default)]
    authorization_details_types: Vec<String>,
    /// RFC 8705 §2.1.2: the certificate subject for `tls_client_auth`.
    tls_client_auth_subject_dn: Option<String>,
    tls_client_auth_san_dns: Option<String>,
    tls_client_auth_san_uri: Option<String>,
    tls_client_auth_san_ip: Option<String>,
    tls_client_auth_san_email: Option<String>,
    /// RFC 8705 §3.4.
    #[serde(default)]
    tls_client_certificate_bound_access_tokens: bool,
    /// CIBA §4.
    backchannel_token_delivery_mode: Option<String>,
    backchannel_client_notification_endpoint: Option<String>,
    #[serde(default)]
    backchannel_user_code_parameter: bool,
    /// RFC 7592 §2.2: an update repeats the client's id and may repeat its secret.
    client_id: Option<String>,
    client_secret: Option<String>,
    #[serde(flatten)]
    _ignored: Map<String, Value>,
}

/// Registration metadata, checked and mapped onto an app.
#[derive(Debug)]
struct Plan {
    name: String,
    app_type: AppType,
    redirect_uris: Vec<String>,
    post_logout_redirect_uris: Vec<String>,
    scopes: Vec<String>,
    grant_types: Vec<String>,
    auth_method: String,
    jwks: Option<Value>,
    backchannel_logout_uri: Option<String>,
    frontchannel_logout_uri: Option<String>,
    authorization_details_types: Vec<String>,
    tls_client_auth: Option<(SubjectKind, String)>,
    bound: bool,
    delivery_mode: Option<String>,
    notification_endpoint: Option<String>,
}

fn metadata_error(d: impl Into<String>) -> OAuthError {
    OAuthError::new(OAuthErrorCode::InvalidClientMetadata, d)
}

/// A registration error: 400 with the RFC 7591 §3.2.2 body, or 401 with a
/// Bearer challenge when the token is missing or not accepted.
fn reply(e: OAuthError) -> Response {
    let status = StatusCode::from_u16(e.status()).unwrap_or(StatusCode::BAD_REQUEST);
    let mut r = (status, [(header::CACHE_CONTROL, "no-store")], Json(&e)).into_response();
    if status == StatusCode::UNAUTHORIZED {
        let challenge = format!("Bearer error=\"invalid_token\", error_description=\"{}\"", e.error_description);
        r.headers_mut().extend(header::HeaderValue::from_str(&challenge).ok().map(|v| (header::WWW_AUTHENTICATE, v)));
    }
    r
}

fn invalid_token(d: &str) -> OAuthError {
    OAuthError::new(OAuthErrorCode::InvalidToken, d)
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token.trim())
}

fn parse(body: &[u8]) -> Result<Metadata, OAuthError> {
    serde_json::from_slice::<Metadata>(body).map_err(|e| metadata_error(format!("client metadata must be a JSON object: {e}")))
}

/// Checks registration metadata and maps it onto an oauthz app type.
fn plan(s: &AppState, settings: &oauthz_domain::TenantSettings, m: Metadata) -> Result<Plan, OAuthError> {
    if m.software_statement.is_some() {
        return Err(metadata_error("software statements are not supported"));
    }
    if m.jwks_uri.is_some() {
        return Err(metadata_error("jwks_uri is not supported; register the keys in jwks"));
    }
    let grant_types = m.grant_types.unwrap_or_else(|| vec!["authorization_code".into()]);
    let code = grant_types.iter().any(|g| g == "authorization_code");
    // Only the code flow exists, and it implies the code response type (§2.1).
    match m.response_types.as_deref() {
        None => {}
        Some(r) if r.iter().all(|t| t == "code") && (r.is_empty() != code) => {}
        Some(_) => return Err(metadata_error("response_types must be [\"code\"] with authorization_code, and empty without it")),
    }
    let auth_method = m.token_endpoint_auth_method.unwrap_or_else(|| "client_secret_basic".into());
    let public = auth_method == "none";
    let app_type = match (m.application_type.as_deref().unwrap_or("web"), public) {
        ("native", true) => AppType::Native,
        ("native", false) => return Err(metadata_error("native applications are public clients: use token_endpoint_auth_method none")),
        ("web", true) if !code && grant_types.iter().any(|g| g == apps::DEVICE_CODE) => AppType::Device,
        ("web", true) => AppType::Spa,
        ("web", false) if !code && grant_types.iter().all(|g| g == "client_credentials") => AppType::Service,
        ("web", false) => AppType::Web,
        (other, _) => return Err(metadata_error(format!("unknown application_type {other:?}"))),
    };
    for uri in &m.redirect_uris {
        oauthz_oidc::redirect::validate_registration(uri, dev_mode(s)).map_err(|e| OAuthError::new(OAuthErrorCode::InvalidRedirectUri, e))?;
    }
    for uri in &m.post_logout_redirect_uris {
        oauthz_oidc::redirect::validate_registration(uri, dev_mode(s)).map_err(|e| metadata_error(format!("post_logout_redirect_uris: {e}")))?;
    }
    if m.backchannel_user_code_parameter {
        return Err(metadata_error("backchannel_user_code_parameter is not supported"));
    }
    for (field, uri) in [
        ("backchannel_logout_uri", &m.backchannel_logout_uri),
        ("frontchannel_logout_uri", &m.frontchannel_logout_uri),
        ("backchannel_client_notification_endpoint", &m.backchannel_client_notification_endpoint),
    ] {
        if let Some(u) = uri {
            logout_uri_problem(s, field, u).map_err(metadata_error)?;
        }
    }
    let scopes = oauthz_oidc::scope::parse(m.scope.as_deref().unwrap_or_default()).map_err(metadata_error)?;
    // Tokens with this scope act on the management API: tenant
    // administrators grant it in the console, never a registration.
    if scopes.iter().any(|x| x == crate::auth::API_SCOPE) {
        return Err(metadata_error(format!("the {} scope cannot be registered", crate::auth::API_SCOPE)));
    }
    if let Some(t) = m.authorization_details_types.iter().find(|t| settings.detail_type(t).is_none()) {
        return Err(metadata_error(format!("authorization_details_types: {t:?} is not a type this server supports")));
    }
    let tls_client_auth = apps::tls_subject([
        m.tls_client_auth_subject_dn,
        m.tls_client_auth_san_dns,
        m.tls_client_auth_san_uri,
        m.tls_client_auth_san_ip,
        m.tls_client_auth_san_email,
    ])
    .map_err(store_error)?;
    Ok(Plan {
        name: m.client_name.unwrap_or_else(|| "Registered client".into()),
        app_type,
        redirect_uris: m.redirect_uris,
        post_logout_redirect_uris: m.post_logout_redirect_uris,
        scopes,
        grant_types,
        auth_method,
        jwks: m.jwks,
        backchannel_logout_uri: m.backchannel_logout_uri,
        frontchannel_logout_uri: m.frontchannel_logout_uri,
        authorization_details_types: m.authorization_details_types,
        tls_client_auth,
        bound: m.tls_client_certificate_bound_access_tokens,
        delivery_mode: m.backchannel_token_delivery_mode,
        notification_endpoint: m.backchannel_client_notification_endpoint,
    })
}

async fn tenant_settings(s: &AppState, t: &Tenancy) -> Result<oauthz_domain::TenantSettings, OAuthError> {
    oauthz_store::tenants::settings(&s.db, t.tenant_id).await.map_err(db_error)
}

/// The store refuses what the console would refuse (grant types for the
/// client type, key rules, missing redirect URIs): that is bad metadata.
fn store_error(e: StoreError) -> OAuthError {
    match e {
        StoreError::Invalid(d) => metadata_error(d),
        e => db_error(e),
    }
}

fn client_uri(s: &AppState, t: &Tenancy, app: AppId) -> String {
    format!("{}/{app}", s.config.routes.url(&t.issuer, "register"))
}

/// The client information response (RFC 7591 §3.2.1, RFC 7592 §3).
fn render(s: &AppState, t: &Tenancy, app: &App) -> Value {
    let code = app.grant_types.iter().any(|g| g == "authorization_code");
    let mut v = json!({
        "client_id": app.id.to_string(),
        "client_name": app.name,
        "application_type": if app.app_type == AppType::Native { "native" } else { "web" },
        "redirect_uris": app.redirect_uris,
        "post_logout_redirect_uris": app.post_logout_redirect_uris,
        "grant_types": app.grant_types,
        "response_types": if code { vec!["code"] } else { vec![] },
        "token_endpoint_auth_method": app.token_endpoint_auth_method,
        "scope": app.allowed_scopes.join(" "),
        "registration_client_uri": client_uri(s, t, app.id),
    });
    for (k, val) in [
        ("jwks", app.jwks.clone()),
        ("backchannel_logout_uri", app.backchannel_logout_uri.clone().map(Value::from)),
        ("frontchannel_logout_uri", app.frontchannel_logout_uri.clone().map(Value::from)),
        ("authorization_details_types", (!app.authorization_details_types.is_empty()).then(|| json!(app.authorization_details_types))),
        ("tls_client_certificate_bound_access_tokens", app.tls_client_certificate_bound_access_tokens.then_some(Value::Bool(true))),
        ("backchannel_token_delivery_mode", app.backchannel_token_delivery_mode.clone().map(Value::from)),
        ("backchannel_client_notification_endpoint", app.backchannel_client_notification_endpoint.clone().map(Value::from)),
    ] {
        if let Some(val) = val {
            v[k] = val;
        }
    }
    if let Ok(Some((kind, value))) = apps::app_subject(app) {
        v[kind.field()] = json!(value);
    }
    v
}

/// The logout URIs, detail types and RFC 8705 settings are set after
/// creation, as the console does; an update replaces them.
fn logout_patch(p: &Plan) -> AppPatch {
    let subject = |kind: SubjectKind| Some(p.tls_client_auth.as_ref().filter(|(k, _)| *k == kind).map(|(_, v)| v.clone()));
    AppPatch {
        tls_client_auth_subject_dn: subject(SubjectKind::SubjectDn),
        tls_client_auth_san_dns: subject(SubjectKind::SanDns),
        tls_client_auth_san_uri: subject(SubjectKind::SanUri),
        tls_client_auth_san_ip: subject(SubjectKind::SanIp),
        tls_client_auth_san_email: subject(SubjectKind::SanEmail),
        tls_client_certificate_bound_access_tokens: Some(p.bound),
        backchannel_logout_uri: Some(p.backchannel_logout_uri.clone()),
        frontchannel_logout_uri: Some(p.frontchannel_logout_uri.clone()),
        authorization_details_types: Some(p.authorization_details_types.clone()),
        backchannel_token_delivery_mode: Some(p.delivery_mode.clone()),
        backchannel_client_notification_endpoint: Some(p.notification_endpoint.clone()),
        ..Default::default()
    }
}

fn respond(status: StatusCode, r: Result<Value, OAuthError>) -> Response {
    match r {
        Ok(v) => (status, [(header::CACHE_CONTROL, "no-store")], Json(v)).into_response(),
        Err(e) => reply(e),
    }
}

/// `POST /oauth/register`.
pub async fn register(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, body: Bytes) -> Response {
    respond(StatusCode::CREATED, create(&s, &t, meta, &headers, &body).await)
}

async fn create(s: &AppState, t: &Tenancy, meta: oauthz_store::RequestMeta, headers: &HeaderMap, body: &[u8]) -> Result<Value, OAuthError> {
    let iat = bearer(headers).ok_or_else(|| invalid_token("an initial access token is required"))?;
    let mut tx = AuditedTx::begin(&s.db, AuditCtx { tenant_id: t.tenant_id, actor: Actor::anonymous(), meta }).await.map_err(db_error)?;
    // Spent inside this transaction: a refused registration gives the use back.
    let token = registration::consume(tx.conn(), t.tenant_id, iat)
        .await
        .map_err(db_error)?
        .ok_or_else(|| invalid_token("invalid, expired, used up or revoked initial access token"))?;
    tx.ctx_mut().actor.cred_id = Some(token.id.into());
    let p = plan(s, &tenant_settings(s, t).await?, parse(body)?)?;
    let (app, secret) = apps::create(
        &mut tx,
        NewApp {
            owner: apps::Owner::Project(token.project_id),
            name: p.name.clone(),
            app_type: p.app_type,
            redirect_uris: p.redirect_uris.clone(),
            post_logout_redirect_uris: p.post_logout_redirect_uris.clone(),
            allowed_scopes: p.scopes.clone(),
            grant_types: Some(p.grant_types.clone()),
            allowed_orgs: vec![],
            jwks: p.jwks.clone(),
            token_endpoint_auth_method: Some(p.auth_method.clone()),
            tls_client_auth: p.tls_client_auth.clone(),
        },
    )
    .await
    .map_err(store_error)?;
    let app = apps::update(&mut tx, app.id, logout_patch(&p)).await.map_err(store_error)?;
    let rat = registration::issue_access_token(tx.conn(), t.tenant_id, app.id, token.id).await.map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    let mut v = render(s, t, &app);
    v["client_id_issued_at"] = json!(time::OffsetDateTime::now_utc().unix_timestamp());
    v["registration_access_token"] = json!(rat);
    if let Some(secret) = secret {
        v["client_secret"] = json!(secret);
        // Secrets do not expire; they are rotated in the console.
        v["client_secret_expires_at"] = json!(0);
    }
    Ok(v)
}

/// Resolves the app a registration access token manages. An unknown client
/// and a wrong token answer alike (RFC 7592 §2.1).
async fn managed(s: &AppState, t: &Tenancy, headers: &HeaderMap, client_id: &str) -> Result<apps::AppRecord, OAuthError> {
    let rat = bearer(headers).ok_or_else(|| invalid_token("a registration access token is required"))?;
    let refused = || invalid_token("invalid registration access token");
    let id = client_id.parse::<AppId>().map_err(|_| refused())?;
    if !registration::verify_access_token(&s.db, t.tenant_id, id, rat).await.map_err(db_error)? {
        return Err(refused());
    }
    apps::get(&s.db, t.tenant_id, id).await.map_err(db_error)
}

fn app_ctx(t: &Tenancy, app: AppId, meta: oauthz_store::RequestMeta) -> AuditCtx {
    AuditCtx { tenant_id: t.tenant_id, actor: Actor { kind: ActorKind::App, id: Some(app.into()), cred_id: None, impersonator: None }, meta }
}

/// `GET /oauth/register/{client_id}` (RFC 7592 §2.1).
pub async fn read(State(s): State<AppState>, t: Tenancy, headers: HeaderMap, Path(client_id): Path<String>) -> Response {
    let r = managed(&s, &t, &headers, &client_id).await.map(|rec| render(&s, &t, &rec.app));
    respond(StatusCode::OK, r)
}

/// `PUT /oauth/register/{client_id}` (RFC 7592 §2.2): replaces the client's
/// metadata; omitted fields take their defaults. Whether the client is
/// public or confidential, and native or not, cannot change, and the secret
/// is not shown again.
pub async fn update(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Path(client_id): Path<String>, body: Bytes) -> Response {
    respond(StatusCode::OK, replace(&s, &t, meta, &headers, &client_id, &body).await)
}

async fn replace(s: &AppState, t: &Tenancy, meta: oauthz_store::RequestMeta, headers: &HeaderMap, client_id: &str, body: &[u8]) -> Result<Value, OAuthError> {
    let rec = managed(s, t, headers, client_id).await?;
    let m = parse(body)?;
    if m.client_id.as_deref() != Some(client_id) {
        return Err(metadata_error("client_id must be the client's identifier"));
    }
    if m.client_secret.as_deref().is_some_and(|sec| !rec.secret_hash.is_some_and(|h| verify_secret(sec, &h))) {
        return Err(metadata_error("client_secret does not match"));
    }
    let p = plan(s, &tenant_settings(s, t).await?, m)?;
    let kind = |a: AppType| (is_confidential(a), a == AppType::Native);
    if kind(p.app_type) != kind(rec.app.app_type) {
        return Err(metadata_error("the client cannot change between public and confidential, or native and web"));
    }
    let mut tx = AuditedTx::begin(&s.db, app_ctx(t, rec.app.id, meta)).await.map_err(db_error)?;
    let patch = AppPatch {
        name: Some(p.name.clone()),
        redirect_uris: Some(p.redirect_uris.clone()),
        post_logout_redirect_uris: Some(p.post_logout_redirect_uris.clone()),
        allowed_scopes: Some(p.scopes.clone()),
        grant_types: Some(p.grant_types.clone()),
        jwks: Some(p.jwks.clone()),
        token_endpoint_auth_method: Some(Some(p.auth_method.clone())),
        ..logout_patch(&p)
    };
    let app = apps::update(&mut tx, rec.app.id, patch).await.map_err(store_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(render(s, t, &app))
}

/// `DELETE /oauth/register/{client_id}` (RFC 7592 §2.3).
pub async fn delete(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Path(client_id): Path<String>) -> Response {
    match remove(&s, &t, meta, &headers, &client_id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => reply(e),
    }
}

async fn remove(s: &AppState, t: &Tenancy, meta: oauthz_store::RequestMeta, headers: &HeaderMap, client_id: &str) -> Result<(), OAuthError> {
    let rec = managed(s, t, headers, client_id).await?;
    let mut tx = AuditedTx::begin(&s.db, app_ctx(t, rec.app.id, meta)).await.map_err(db_error)?;
    apps::delete(&mut tx, rec.app.id).await.map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(())
}
