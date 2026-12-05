//! OAuth client applications. The `client_id` is the app's zid.

use oauthz_authz::{ObjectRef, Tuple};
use oauthz_domain::token::{SecretKind, generate_secret};
use oauthz_domain::{App, AppType};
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
    project_id: String,
    name: String,
    app_type: String,
    client_secret_hash: Option<Vec<u8>>,
    redirect_uris: Vec<String>,
    post_logout_redirect_uris: Vec<String>,
    allowed_scopes: Vec<String>,
    grant_types: Vec<String>,
    allowed_orgs: Vec<String>,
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
        let secret_hash = r
            .client_secret_hash
            .map(|h| <[u8; 32]>::try_from(h.as_slice()).map_err(|_| StoreError::Corrupt("secret hash".into())))
            .transpose()?;
        Ok(AppRecord {
            app: App {
                id: id(&r.id)?,
                tenant_id: id(&r.tenant_id)?,
                project_id: id(&r.project_id)?,
                name: r.name,
                app_type: parse_type(&r.app_type)?,
                redirect_uris: r.redirect_uris,
                post_logout_redirect_uris: r.post_logout_redirect_uris,
                allowed_scopes: r.allowed_scopes,
                grant_types: r.grant_types,
                allowed_orgs: r.allowed_orgs.iter().map(|o| id(o)).collect::<Result<_>>()?,
            },
            secret_hash,
        })
    }
}

const COLS: &str = "id, tenant_id, project_id, name, app_type, client_secret_hash, redirect_uris, \
                    post_logout_redirect_uris, allowed_scopes, grant_types, allowed_orgs";

pub const GRANT_TYPES: [&str; 3] = ["authorization_code", "refresh_token", "client_credentials"];

pub struct NewApp {
    pub project_id: ProjectId,
    pub name: String,
    pub app_type: AppType,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub grant_types: Option<Vec<String>>,
    pub allowed_orgs: Vec<OrgId>,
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
    for g in &grant_types {
        if !GRANT_TYPES.contains(&g.as_str()) {
            return Err(StoreError::Invalid(format!("unsupported grant type {g:?}")));
        }
        if g == "client_credentials" && !confidential {
            return Err(StoreError::Invalid("client_credentials requires a confidential client".into()));
        }
    }
    if grant_types.iter().any(|g| g == "authorization_code") && new.redirect_uris.is_empty() {
        return Err(StoreError::Invalid("authorization_code requires at least one redirect URI".into()));
    }
    let tenant_id = tx.ctx().tenant_id;
    let aid = AppId::generate();
    let secret = confidential.then(|| generate_secret(SecretKind::Cs));
    let allowed_orgs: Vec<String> = new.allowed_orgs.iter().map(|o| o.to_string()).collect();
    let row: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO apps (id, tenant_id, project_id, name, app_type, client_secret_hash, redirect_uris,
                           post_logout_redirect_uris, allowed_scopes, grant_types, allowed_orgs)
         SELECT $1, $2, p.id, $4, $5, $6, $7, $8, $9, $10, $11 FROM projects p WHERE p.id = $3 AND p.tenant_id = $2
         RETURNING {COLS}"
    )))
    .bind(aid.to_string())
    .bind(tenant_id.to_string())
    .bind(new.project_id.to_string())
    .bind(&new.name)
    .bind(type_str(new.app_type))
    .bind(secret.as_ref().map(|s| s.hash.to_vec()))
    .bind(&new.redirect_uris)
    .bind(&new.post_logout_redirect_uris)
    .bind(&new.allowed_scopes)
    .bind(&grant_types)
    .bind(&allowed_orgs)
    .fetch_optional(tx.conn())
    .await?
    .ok_or(StoreError::NotFound)?;
    let rec = AppRecord::try_from(row)?;
    let link = Tuple::new(ObjectRef::from_zid(aid), "project", ObjectRef::from_zid(new.project_id));
    write_tuples(tx.conn(), &tenant_id.to_string(), &[link], &[]).await?;
    tx.record(Event::new(EventType::AppCreated).resource(aid).data(json!({
        "name": new.name, "app_type": type_str(new.app_type), "project_id": new.project_id,
        "redirect_uris": new.redirect_uris, "grant_types": grant_types,
    })));
    Ok((rec.app, secret.map(|s| s.plaintext)))
}

/// Replaces a confidential client's secret.
pub async fn rotate_secret(tx: &mut AuditedTx, app_id: AppId) -> Result<String> {
    let s = generate_secret(SecretKind::Cs);
    let done = sqlx::query(
        "UPDATE apps SET client_secret_hash = $3 WHERE id = $1 AND tenant_id = $2 AND client_secret_hash IS NOT NULL",
    )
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

pub async fn list(pool: &PgPool, tenant_id: TenantId, project_id: Option<ProjectId>) -> Result<Vec<App>> {
    sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM apps WHERE tenant_id = $1 AND ($2::text IS NULL OR project_id = $2) ORDER BY created_at"
    )))
    .bind(tenant_id.to_string())
    .bind(project_id.map(|p| p.to_string()))
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| AppRecord::try_from(r).map(|a| a.app))
    .collect()
}
