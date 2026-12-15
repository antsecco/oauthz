//! OAuth client applications. The `client_id` is the app's zid.

use oauthz_authz::{ObjectRef, Tuple};
use oauthz_domain::token::{SecretKind, generate_secret};
use oauthz_domain::{App, AppType};
use oauthz_oidc::mtls::{SubjectKind, check_certificate_jwk, check_subject, has_certificate};
use oauthz_zid::{AppId, OrgId, ProjectId, TenantId};
use serde_json::json;
use sqlx::PgPool;

use crate::audit::{AuditedTx, Event, EventType};
use crate::error::{Result, StoreError, id};
use crate::tuples::write_tuples;

#[derive(sqlx::FromRow)]
struct Row {
    id: String,
    tenant_id: String,
    project_id: Option<String>,
    org_id: Option<String>,
    name: String,
    app_type: String,
    client_secret_hash: Option<Vec<u8>>,
    redirect_uris: Vec<String>,
    post_logout_redirect_uris: Vec<String>,
    allowed_scopes: Vec<String>,
    grant_types: Vec<String>,
    allowed_orgs: Vec<String>,
    require_consent: bool,
    backchannel_logout_uri: Option<String>,
    frontchannel_logout_uri: Option<String>,
    jwks: Option<serde_json::Value>,
    token_endpoint_auth_method: Option<String>,
    require_dpop: bool,
    require_par: bool,
    require_signed_request_object: bool,
    resource_uri: Option<String>,
    authorization_details_types: Vec<String>,
    description: Option<String>,
    tls_client_auth_kind: Option<String>,
    tls_client_auth_value: Option<String>,
    tls_client_certificate_bound_access_tokens: bool,
    backchannel_token_delivery_mode: Option<String>,
    backchannel_client_notification_endpoint: Option<String>,
    backchannel_user_notification: String,
}

pub fn parse_type(s: &str) -> Result<AppType> {
    serde_json::from_value(json!(s)).map_err(|_| StoreError::Invalid(format!("unknown app type {s:?}")))
}

pub fn type_str(t: AppType) -> String {
    serde_json::to_value(t).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default()
}

/// Confidential clients authenticate with a secret; public ones cannot
/// keep one and rely on PKCE.
pub fn is_confidential(t: AppType) -> bool {
    matches!(t, AppType::Web | AppType::Service)
}

/// An app as the token endpoint sees it.
#[derive(Debug, Clone)]
pub struct AppRecord {
    pub app: App,
    pub secret_hash: Option<[u8; 32]>,
}

impl TryFrom<Row> for AppRecord {
    type Error = StoreError;
    fn try_from(r: Row) -> Result<Self> {
        // The table's CHECKs keep the kind valid and set with the value.
        let subject = r.tls_client_auth_kind.as_deref().and_then(SubjectKind::parse).zip(r.tls_client_auth_value);
        let secret_hash =
            r.client_secret_hash.map(|h| <[u8; 32]>::try_from(h.as_slice()).map_err(|_| StoreError::Corrupt("secret hash".into()))).transpose()?;
        let mut app = App {
            id: id(&r.id)?,
            tenant_id: id(&r.tenant_id)?,
            project_id: r.project_id.as_deref().map(id).transpose()?,
            org_id: r.org_id.as_deref().map(id).transpose()?,
            name: r.name,
            app_type: parse_type(&r.app_type)?,
            redirect_uris: r.redirect_uris,
            post_logout_redirect_uris: r.post_logout_redirect_uris,
            allowed_scopes: r.allowed_scopes,
            grant_types: r.grant_types,
            allowed_orgs: r.allowed_orgs.iter().map(|o| id(o)).collect::<Result<_>>()?,
            require_consent: r.require_consent,
            backchannel_logout_uri: r.backchannel_logout_uri,
            frontchannel_logout_uri: r.frontchannel_logout_uri,
            jwks: r.jwks,
            token_endpoint_auth_method: r.token_endpoint_auth_method,
            require_dpop: r.require_dpop,
            require_par: r.require_par,
            require_signed_request_object: r.require_signed_request_object,
            resource_uri: r.resource_uri,
            authorization_details_types: r.authorization_details_types,
            description: r.description,
            tls_client_auth_subject_dn: None,
            tls_client_auth_san_dns: None,
            tls_client_auth_san_uri: None,
            tls_client_auth_san_ip: None,
            tls_client_auth_san_email: None,
            tls_client_certificate_bound_access_tokens: r.tls_client_certificate_bound_access_tokens,
            backchannel_token_delivery_mode: r.backchannel_token_delivery_mode,
            backchannel_client_notification_endpoint: r.backchannel_client_notification_endpoint,
            backchannel_user_notification: r.backchannel_user_notification,
        };
        set_subject(&mut app, subject);
        Ok(AppRecord { app, secret_hash })
    }
}

const COLS: &str = "id, tenant_id, project_id, org_id, name, app_type, client_secret_hash, redirect_uris, \
                    post_logout_redirect_uris, allowed_scopes, grant_types, allowed_orgs, require_consent, \
                    backchannel_logout_uri, frontchannel_logout_uri, jwks, token_endpoint_auth_method, \
                    require_dpop, require_par, require_signed_request_object, resource_uri, authorization_details_types, description, \
                    tls_client_auth_kind, tls_client_auth_value, tls_client_certificate_bound_access_tokens, \
                    backchannel_token_delivery_mode, backchannel_client_notification_endpoint, backchannel_user_notification";

pub const DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";
pub const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
/// OpenID Connect CIBA Core 1.0 §10.1.
pub const CIBA: &str = "urn:openid:params:grant-type:ciba";
pub const GRANT_TYPES: [&str; 6] = ["authorization_code", "refresh_token", "client_credentials", DEVICE_CODE, TOKEN_EXCHANGE, CIBA];
/// CIBA token delivery modes offered (push is not: CIBA §5 makes it the
/// one mode that hands tokens to an endpoint the server calls).
pub const DELIVERY_MODES: [&str; 2] = ["poll", "ping"];
/// How a user can hear of a CIBA request.
pub const USER_NOTIFICATIONS: [&str; 3] = ["email", "sms", "actions"];
pub const AUTH_METHODS: [&str; 6] = ["client_secret_basic", "client_secret_post", "private_key_jwt", "tls_client_auth", "self_signed_tls_client_auth", "none"];

/// The RFC 8705 subject among the `tls_client_auth_*` values, given in
/// [`SubjectKind::ALL`] order: at most one may be set.
pub fn tls_subject(values: [Option<String>; 5]) -> Result<Option<(SubjectKind, String)>> {
    let mut set = SubjectKind::ALL.into_iter().zip(values).filter_map(|(k, v)| v.map(|v| (k, v)));
    let first = set.next();
    if set.next().is_some() {
        return Err(StoreError::Invalid("set only one of the tls_client_auth_* subject fields".into()));
    }
    Ok(first)
}

/// The app's registered RFC 8705 subject.
pub fn app_subject(app: &App) -> Result<Option<(SubjectKind, String)>> {
    tls_subject([
        app.tls_client_auth_subject_dn.clone(),
        app.tls_client_auth_san_dns.clone(),
        app.tls_client_auth_san_uri.clone(),
        app.tls_client_auth_san_ip.clone(),
        app.tls_client_auth_san_email.clone(),
    ])
}

/// Replaces the app's RFC 8705 subject.
fn set_subject(app: &mut App, subject: Option<(SubjectKind, String)>) {
    let mut subject = subject;
    for (kind, field) in SubjectKind::ALL.into_iter().zip(app.tls_client_auth_fields()) {
        *field = subject.take_if(|(k, _)| *k == kind).map(|(_, v)| v);
    }
}

/// Grant types only confidential clients may use (CIBA §4: the client
/// authenticates at the backchannel endpoint).
const CONFIDENTIAL_GRANTS: [&str; 3] = ["client_credentials", TOKEN_EXCHANGE, CIBA];

/// May `app` use `grant`: registered for it, and fit for its kind.
pub fn may_use_grant(app: &App, grant: &str) -> bool {
    app.grant_types.iter().any(|g| g == grant) && (is_confidential(app.app_type) || !CONFIDENTIAL_GRANTS.contains(&grant))
}

/// Grant types an app of this kind may use.
fn check_grant_types(confidential: bool, grant_types: &[String]) -> Result<()> {
    for g in grant_types {
        if !GRANT_TYPES.contains(&g.as_str()) {
            return Err(StoreError::Invalid(format!("unsupported grant type {g:?}")));
        }
        if CONFIDENTIAL_GRANTS.contains(&g.as_str()) && !confidential {
            return Err(StoreError::Invalid(format!("{g} requires a confidential client")));
        }
    }
    Ok(())
}

/// Client authentication settings: the method must suit the client type;
/// `private_key_jwt` needs a JWK set of public ML-DSA keys, each with a
/// `kid` (classical keys are refused: see `oauthz_oidc::pq`);
/// `tls_client_auth` needs the certificate subject, and only it may have
/// one; `self_signed_tls_client_auth` needs a key with a certificate
/// (`x5c`) in the set. A key with a certificate is only that: it is never
/// used to check a signature.
/// Whether the set holds a key that verifies signatures: certificate keys
/// (`x5c`) only identify a TLS client.
fn has_signing_key(jwks: &serde_json::Value) -> bool {
    jwks.get("keys").and_then(serde_json::Value::as_array).is_some_and(|keys| keys.iter().any(|k| k.get("x5c").is_none()))
}

pub fn check_auth(confidential: bool, method: Option<&str>, jwks: Option<&serde_json::Value>, subject: Option<(SubjectKind, &str)>) -> Result<()> {
    match (method, subject) {
        (Some("tls_client_auth"), None) => return Err(StoreError::Invalid("tls_client_auth requires one of the tls_client_auth_* subject fields".into())),
        (Some("tls_client_auth"), Some((kind, value))) => check_subject(kind, value).map_err(|e| StoreError::Invalid(e.to_string()))?,
        (_, Some((kind, _))) => return Err(StoreError::Invalid(format!("{} is only for token_endpoint_auth_method tls_client_auth", kind.field()))),
        _ => {}
    }
    if method == Some("self_signed_tls_client_auth") && !jwks.is_some_and(has_certificate) {
        return Err(StoreError::Invalid("self_signed_tls_client_auth requires jwks with a certificate (x5c)".into()));
    }
    if let Some(m) = method {
        if !AUTH_METHODS.contains(&m) {
            return Err(StoreError::Invalid(format!("unsupported token_endpoint_auth_method {m:?}")));
        }
        if (m == "none") == confidential {
            return Err(StoreError::Invalid(if confidential {
                "confidential clients must authenticate".into()
            } else {
                "public clients cannot authenticate; use none".into()
            }));
        }
        if m == "private_key_jwt" && jwks.is_none() {
            return Err(StoreError::Invalid("private_key_jwt requires jwks".into()));
        }
    }
    if let Some(set) = jwks {
        let keys =
            set.get("keys").and_then(serde_json::Value::as_array).ok_or_else(|| StoreError::Invalid("jwks must be a JWK set: {\"keys\": [...]}".into()))?;
        if keys.is_empty() || keys.len() > 10 {
            return Err(StoreError::Invalid("jwks must hold 1 to 10 keys".into()));
        }
        for k in keys {
            if k.get("x5c").is_some() {
                check_certificate_jwk(k).map_err(|e| StoreError::Invalid(format!("jwks: {e}")))?;
                continue;
            }
            if k.get("kid").and_then(serde_json::Value::as_str).is_none_or(str::is_empty) {
                return Err(StoreError::Invalid("every key needs a kid".into()));
            }
            oauthz_oidc::pq::check_public_jwk(k).map_err(|e| StoreError::Invalid(format!("jwks: {e}")))?;
        }
        if method == Some("private_key_jwt") && !has_signing_key(set) {
            return Err(StoreError::Invalid("private_key_jwt requires jwks with a signing key (one without x5c)".into()));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
pub enum Owner {
    Tenant,
    Org(OrgId),
    Project(ProjectId),
}

impl Owner {
    pub fn of(app: &App) -> Self {
        if let Some(project) = app.project_id {
            Self::Project(project)
        } else if let Some(org) = app.org_id {
            Self::Org(org)
        } else {
            Self::Tenant
        }
    }

    pub fn object(self, tenant: TenantId) -> ObjectRef {
        match self {
            Self::Tenant => ObjectRef::from_zid(tenant),
            Self::Org(org) => ObjectRef::from_zid(org),
            Self::Project(project) => ObjectRef::from_zid(project),
        }
    }
}

pub struct NewApp {
    pub owner: Owner,
    pub name: String,
    pub app_type: AppType,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub grant_types: Option<Vec<String>>,
    pub allowed_orgs: Vec<OrgId>,
    pub jwks: Option<serde_json::Value>,
    pub token_endpoint_auth_method: Option<String>,
    /// RFC 8705: the certificate subject for `tls_client_auth`.
    pub tls_client_auth: Option<(SubjectKind, String)>,
}

/// Creates an app; returns it with the plaintext client secret for
/// confidential clients (shown once, stored hashed).
pub async fn create(tx: &mut AuditedTx, new: NewApp) -> Result<(App, Option<String>)> {
    if new.name.trim().is_empty() || new.name.len() > 200 {
        return Err(StoreError::Invalid("name must be 1-200 characters".into()));
    }
    let confidential = is_confidential(new.app_type);
    let grant_types = new.grant_types.unwrap_or_else(|| match new.app_type {
        AppType::Service => vec!["client_credentials".into()],
        _ => vec!["authorization_code".into(), "refresh_token".into()],
    });
    check_grant_types(confidential, &grant_types)?;
    let subject = new.tls_client_auth.as_ref().map(|(k, v)| (*k, v.as_str()));
    check_auth(confidential, new.token_endpoint_auth_method.as_deref(), new.jwks.as_ref(), subject)?;
    if grant_types.iter().any(|g| g == "authorization_code") && new.redirect_uris.is_empty() {
        return Err(StoreError::Invalid("authorization_code requires at least one redirect URI".into()));
    }
    let tenant_id = tx.ctx().tenant_id;
    let aid = AppId::generate();
    let secret = confidential.then(|| generate_secret(SecretKind::Cs));
    let allowed_orgs: Vec<String> = new.allowed_orgs.iter().map(|o| o.to_string()).collect();
    let row: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO apps (id, tenant_id, project_id, name, app_type, client_secret_hash, redirect_uris,
                           post_logout_redirect_uris, allowed_scopes, grant_types, allowed_orgs, jwks, token_endpoint_auth_method, org_id,
                           tls_client_auth_kind, tls_client_auth_value)
         SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16
         WHERE ($3 IS NULL OR EXISTS (SELECT 1 FROM projects WHERE id = $3 AND tenant_id = $2))
           AND ($14 IS NULL OR EXISTS (SELECT 1 FROM orgs WHERE id = $14 AND tenant_id = $2))
         RETURNING {COLS}"
    )))
    .bind(aid.to_string())
    .bind(tenant_id.to_string())
    .bind(match new.owner {
        Owner::Project(id) => Some(id.to_string()),
        _ => None,
    })
    .bind(&new.name)
    .bind(type_str(new.app_type))
    .bind(secret.as_ref().map(|s| s.hash.to_vec()))
    .bind(&new.redirect_uris)
    .bind(&new.post_logout_redirect_uris)
    .bind(&new.allowed_scopes)
    .bind(&grant_types)
    .bind(&allowed_orgs)
    .bind(&new.jwks)
    .bind(&new.token_endpoint_auth_method)
    .bind(match new.owner {
        Owner::Org(id) => Some(id.to_string()),
        _ => None,
    })
    .bind(subject.map(|(k, _)| k.as_str()))
    .bind(subject.map(|(_, v)| v))
    .fetch_optional(tx.conn())
    .await?
    .ok_or(StoreError::NotFound)?;
    let rec = AppRecord::try_from(row)?;
    let owner = new.owner.object(tenant_id);
    let link = Tuple::new(ObjectRef::from_zid(aid), owner.object_type.clone(), owner);
    write_tuples(tx.conn(), &tenant_id.to_string(), &[link], &[]).await?;
    tx.record(Event::new(EventType::AppCreated).resource(aid).org_opt(rec.app.org_id).data(json!({
        "name": new.name, "app_type": type_str(new.app_type), "project_id": rec.app.project_id, "org_id": rec.app.org_id,
        "redirect_uris": new.redirect_uris, "grant_types": grant_types,
    })));
    Ok((rec.app, secret.map(|s| s.plaintext)))
}

/// Replaces a confidential client's secret.
pub async fn rotate_secret(tx: &mut AuditedTx, app_id: AppId) -> Result<String> {
    let s = generate_secret(SecretKind::Cs);
    let done = sqlx::query("UPDATE apps SET client_secret_hash = $3 WHERE id = $1 AND tenant_id = $2 AND client_secret_hash IS NOT NULL")
        .bind(app_id.to_string())
        .bind(tx.ctx().tenant_id.to_string())
        .bind(s.hash.to_vec())
        .execute(tx.conn())
        .await?;
    if done.rows_affected() == 0 {
        return Err(StoreError::Invalid("not a confidential client".into()));
    }
    tx.record(Event::new(EventType::AppSecretRotated).resource(app_id));
    Ok(s.plaintext)
}

pub async fn get(pool: &PgPool, tenant_id: TenantId, app_id: AppId) -> Result<AppRecord> {
    sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM apps WHERE id = $1 AND tenant_id = $2")))
        .bind(app_id.to_string())
        .bind(tenant_id.to_string())
        .fetch_one(pool)
        .await?
        .try_into()
}

/// The app whose RFC 8707 resource indicator is `uri`, if any.
pub async fn by_resource(pool: &PgPool, tenant_id: TenantId, uri: &str) -> Result<Option<App>> {
    let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM apps WHERE tenant_id = $1 AND resource_uri = $2")))
        .bind(tenant_id.to_string())
        .bind(uri)
        .fetch_optional(pool)
        .await?;
    row.map(|r| AppRecord::try_from(r).map(|a| a.app)).transpose()
}

pub async fn list(pool: &PgPool, tenant_id: TenantId, owner: Option<Owner>, page: crate::Keyset<'_>) -> Result<Vec<App>> {
    sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM apps WHERE tenant_id = $1 AND ($2::text IS NULL OR project_id = $2) AND ($3::text IS NULL OR id COLLATE \"C\" > $3)
           AND ($5::text IS NULL OR org_id = $5)
           AND (NOT $6 OR (project_id IS NULL AND org_id IS NULL))
          ORDER BY id COLLATE \"C\" LIMIT $4"
    )))
    .bind(tenant_id.to_string())
    .bind(match owner {
        Some(Owner::Project(id)) => Some(id.to_string()),
        _ => None,
    })
    .bind(page.after)
    .bind(page.limit)
    .bind(match owner {
        Some(Owner::Org(id)) => Some(id.to_string()),
        _ => None,
    })
    .bind(matches!(owner, Some(Owner::Tenant)))
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| AppRecord::try_from(r).map(|a| a.app))
    .collect()
}

/// A partial update of an app. `None` keeps a field.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppPatch {
    pub name: Option<String>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub description: Option<Option<String>>,
    pub redirect_uris: Option<Vec<String>>,
    pub post_logout_redirect_uris: Option<Vec<String>>,
    pub allowed_scopes: Option<Vec<String>>,
    pub grant_types: Option<Vec<String>>,
    pub allowed_orgs: Option<Vec<OrgId>>,
    pub require_consent: Option<bool>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub backchannel_logout_uri: Option<Option<String>>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub frontchannel_logout_uri: Option<Option<String>>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub jwks: Option<Option<serde_json::Value>>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub token_endpoint_auth_method: Option<Option<String>>,
    pub require_dpop: Option<bool>,
    pub require_par: Option<bool>,
    pub require_signed_request_object: Option<bool>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub resource_uri: Option<Option<String>>,
    pub authorization_details_types: Option<Vec<String>>,
    /// RFC 8705 subject: any of these present replaces the subject (with
    /// the one that is not null, if any).
    #[serde(default, deserialize_with = "crate::double_option")]
    pub tls_client_auth_subject_dn: Option<Option<String>>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub tls_client_auth_san_dns: Option<Option<String>>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub tls_client_auth_san_uri: Option<Option<String>>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub tls_client_auth_san_ip: Option<Option<String>>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub tls_client_auth_san_email: Option<Option<String>>,
    pub tls_client_certificate_bound_access_tokens: Option<bool>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub backchannel_token_delivery_mode: Option<Option<String>>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub backchannel_client_notification_endpoint: Option<Option<String>>,
    pub backchannel_user_notification: Option<String>,
}

/// CIBA settings: a known delivery mode and user channel; ping needs the
/// client's notification endpoint, and only ping may have one.
fn check_backchannel(app: &App) -> Result<()> {
    if let Some(m) = &app.backchannel_token_delivery_mode
        && !DELIVERY_MODES.contains(&m.as_str())
    {
        return Err(StoreError::Invalid(format!("unsupported backchannel_token_delivery_mode {m:?} (poll or ping)")));
    }
    if !USER_NOTIFICATIONS.contains(&app.backchannel_user_notification.as_str()) {
        return Err(StoreError::Invalid(format!("unsupported backchannel_user_notification {:?} (email, sms or actions)", app.backchannel_user_notification)));
    }
    let ping = app.backchannel_token_delivery_mode.as_deref() == Some("ping");
    match (ping, app.backchannel_client_notification_endpoint.is_some()) {
        (true, false) => Err(StoreError::Invalid("ping mode requires backchannel_client_notification_endpoint".into())),
        (false, true) => Err(StoreError::Invalid("backchannel_client_notification_endpoint is only for ping mode".into())),
        _ => Ok(()),
    }
}

/// The most `authorization_details` types an app may list.
pub const MAX_DETAIL_TYPES: usize = 32;

/// An app's `authorization_details_types`: distinct type names. Whether the
/// tenant declares them is checked at request time, since the tenant's
/// declarations can change after the app's.
fn check_detail_types(types: &[String]) -> Result<()> {
    if types.len() > MAX_DETAIL_TYPES {
        return Err(StoreError::Invalid(format!("at most {MAX_DETAIL_TYPES} authorization_details_types")));
    }
    for (i, t) in types.iter().enumerate() {
        if !oauthz_domain::settings::valid_detail_type(t) {
            return Err(StoreError::Invalid(format!("authorization_details_types: {t:?} is not a valid type name")));
        }
        if types[..i].contains(t) {
            return Err(StoreError::Invalid(format!("authorization_details_types: {t:?} is listed twice")));
        }
    }
    Ok(())
}

/// Applies a patch, re-checking the same invariants as [`create`]. The
/// caller validates URI syntax (it knows whether plain http is allowed).
pub async fn update(tx: &mut AuditedTx, app_id: AppId, p: AppPatch) -> Result<App> {
    let tenant_id = tx.ctx().tenant_id;
    let cur: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM apps WHERE id = $1 AND tenant_id = $2 FOR UPDATE")))
        .bind(app_id.to_string())
        .bind(tenant_id.to_string())
        .fetch_one(tx.conn())
        .await?;
    let mut app = AppRecord::try_from(cur)?.app;
    if let Some(n) = p.name {
        if n.trim().is_empty() || n.len() > 200 {
            return Err(StoreError::Invalid("name must be 1-200 characters".into()));
        }
        app.name = n;
    }
    if let Some(d) = p.description {
        if d.as_deref().is_some_and(|d| d.len() > 2000) {
            return Err(StoreError::Invalid("description is too long".into()));
        }
        app.description = d;
    }
    if let Some(v) = p.redirect_uris {
        app.redirect_uris = v;
    }
    if let Some(v) = p.post_logout_redirect_uris {
        app.post_logout_redirect_uris = v;
    }
    if let Some(v) = p.allowed_scopes {
        app.allowed_scopes = v;
    }
    if let Some(v) = p.allowed_orgs {
        app.allowed_orgs = v;
    }
    if let Some(v) = p.require_consent {
        app.require_consent = v;
    }
    if let Some(v) = p.backchannel_logout_uri {
        app.backchannel_logout_uri = v;
    }
    if let Some(v) = p.frontchannel_logout_uri {
        app.frontchannel_logout_uri = v;
    }
    if let Some(v) = p.jwks {
        app.jwks = v;
    }
    if let Some(v) = p.token_endpoint_auth_method {
        app.token_endpoint_auth_method = v;
    }
    if let Some(v) = p.require_dpop {
        app.require_dpop = v;
    }
    if let Some(v) = p.require_par {
        app.require_par = v;
    }
    if let Some(v) = p.require_signed_request_object {
        app.require_signed_request_object = v;
    }
    if let Some(v) = p.resource_uri {
        app.resource_uri = v;
    }
    if let Some(v) = p.authorization_details_types {
        check_detail_types(&v)?;
        app.authorization_details_types = v;
    }
    let subject_patch =
        [p.tls_client_auth_subject_dn, p.tls_client_auth_san_dns, p.tls_client_auth_san_uri, p.tls_client_auth_san_ip, p.tls_client_auth_san_email];
    if subject_patch.iter().any(Option::is_some) {
        set_subject(&mut app, tls_subject(subject_patch.map(Option::flatten))?);
    }
    if let Some(v) = p.tls_client_certificate_bound_access_tokens {
        app.tls_client_certificate_bound_access_tokens = v;
    }
    if let Some(v) = p.backchannel_token_delivery_mode {
        app.backchannel_token_delivery_mode = v;
    }
    if let Some(v) = p.backchannel_client_notification_endpoint {
        app.backchannel_client_notification_endpoint = v;
    }
    if let Some(v) = p.backchannel_user_notification {
        app.backchannel_user_notification = v;
    }
    check_backchannel(&app)?;
    let confidential = is_confidential(app.app_type);
    if let Some(v) = p.grant_types {
        check_grant_types(confidential, &v)?;
        app.grant_types = v;
    }
    let subject = app_subject(&app)?;
    check_auth(confidential, app.token_endpoint_auth_method.as_deref(), app.jwks.as_ref(), subject.as_ref().map(|(k, v)| (*k, v.as_str())))?;
    if app.require_signed_request_object && !app.jwks.as_ref().is_some_and(has_signing_key) {
        return Err(StoreError::Invalid("require_signed_request_object requires jwks with a signing key (one without x5c)".into()));
    }
    if app.grant_types.iter().any(|g| g == "authorization_code") && app.redirect_uris.is_empty() {
        return Err(StoreError::Invalid("authorization_code requires at least one redirect URI".into()));
    }
    let allowed_orgs: Vec<String> = app.allowed_orgs.iter().map(|o| o.to_string()).collect();
    sqlx::query(
        "UPDATE apps SET name = $3, description = $4, redirect_uris = $5, post_logout_redirect_uris = $6,
                allowed_scopes = $7, grant_types = $8, allowed_orgs = $9, require_consent = $10,
                backchannel_logout_uri = $11, frontchannel_logout_uri = $12, jwks = $13,
                token_endpoint_auth_method = $14, require_dpop = $15, require_par = $16, resource_uri = $17,
                require_signed_request_object = $18, authorization_details_types = $19,
                tls_client_auth_kind = $20, tls_client_auth_value = $21, tls_client_certificate_bound_access_tokens = $22,
                backchannel_token_delivery_mode = $23, backchannel_client_notification_endpoint = $24, backchannel_user_notification = $25,
                updated_at = now()
          WHERE id = $1 AND tenant_id = $2",
    )
    .bind(app_id.to_string())
    .bind(tenant_id.to_string())
    .bind(&app.name)
    .bind(&app.description)
    .bind(&app.redirect_uris)
    .bind(&app.post_logout_redirect_uris)
    .bind(&app.allowed_scopes)
    .bind(&app.grant_types)
    .bind(&allowed_orgs)
    .bind(app.require_consent)
    .bind(&app.backchannel_logout_uri)
    .bind(&app.frontchannel_logout_uri)
    .bind(&app.jwks)
    .bind(&app.token_endpoint_auth_method)
    .bind(app.require_dpop)
    .bind(app.require_par)
    .bind(&app.resource_uri)
    .bind(app.require_signed_request_object)
    .bind(&app.authorization_details_types)
    .bind(subject.as_ref().map(|(k, _)| k.as_str()))
    .bind(subject.as_ref().map(|(_, v)| v))
    .bind(app.tls_client_certificate_bound_access_tokens)
    .bind(&app.backchannel_token_delivery_mode)
    .bind(&app.backchannel_client_notification_endpoint)
    .bind(&app.backchannel_user_notification)
    .execute(tx.conn())
    .await
    .map_err(crate::error::conflict_as(|| "another app already uses this resource_uri".into()))?;
    tx.record(Event::new(EventType::AppUpdated).resource(app_id).data(json!({
        "name": app.name, "redirect_uris": app.redirect_uris, "grant_types": app.grant_types,
        "allowed_scopes": app.allowed_scopes, "allowed_orgs": app.allowed_orgs,
        "require_consent": app.require_consent, "backchannel_logout_uri": app.backchannel_logout_uri,
        "frontchannel_logout_uri": app.frontchannel_logout_uri, "token_endpoint_auth_method": app.token_endpoint_auth_method,
        "jwks_kids": app.jwks.as_ref().and_then(|j| j.get("keys")).and_then(serde_json::Value::as_array)
            .map(|ks| ks.iter().filter_map(|k| k.get("kid").cloned()).collect::<Vec<_>>()),
        "require_dpop": app.require_dpop,
        "require_par": app.require_par,
        "require_signed_request_object": app.require_signed_request_object,
        "resource_uri": app.resource_uri,
        "authorization_details_types": app.authorization_details_types,
        "tls_client_auth": subject.as_ref().map(|(k, v)| json!({"field": k.field(), "value": v})),
        "tls_client_certificate_bound_access_tokens": app.tls_client_certificate_bound_access_tokens,
        "backchannel_token_delivery_mode": app.backchannel_token_delivery_mode,
        "backchannel_client_notification_endpoint": app.backchannel_client_notification_endpoint,
        "backchannel_user_notification": app.backchannel_user_notification,
    })));
    Ok(app)
}

/// Deletes an app: its tokens, codes and consents go with it, and every
/// tuple naming it is removed.
pub async fn delete(tx: &mut AuditedTx, app_id: AppId) -> Result<()> {
    let tenant_id = tx.ctx().tenant_id.to_string();
    // RowNotFound (an unknown app) becomes NotFound.
    let _: (String,) =
        sqlx::query_as("DELETE FROM apps WHERE id = $1 AND tenant_id = $2 RETURNING id").bind(app_id.to_string()).bind(&tenant_id).fetch_one(tx.conn()).await?;
    crate::tuples::delete_object(tx.conn(), &tenant_id, &app_id.to_string()).await?;
    tx.record(Event::new(EventType::AppDeleted).resource(app_id));
    Ok(())
}
