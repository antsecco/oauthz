//! Self-service setup links (`/api/v1/orgs/{id}/setup-links`): an org's
//! administrators create a time-limited link for a customer's IT admin, who
//! opens it in the hosted UI to configure the org's identity provider and
//! SCIM tokens without an account here (`crate::setup`).

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use oauthz_authz::ObjectRef;
use oauthz_store::setup::{self, SetupLink};
use oauthz_zid::{OrgId, SetupLinkId};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/orgs/{id}/setup-links", get(list).post(create)).route("/setup-links/{id}", delete(revoke))
}

/// How long a setup link lives unless asked otherwise: seven days.
const DEFAULT_LIFETIME_SECS: i64 = 7 * 24 * 3600;
/// The shortest and longest a setup link may live: an hour to thirty days.
const LIFETIME_SECS: std::ops::RangeInclusive<i64> = 3600..=30 * 24 * 3600;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateLink {
    /// Whom the link is for, e.g. "Acme IT".
    name: String,
    /// Seconds until the link expires: 3600 to 2592000 (default 604800).
    expires_in: Option<i64>,
    /// May configure the org's identity provider (default true).
    sso: Option<bool>,
    /// May create SCIM tokens for the org (default true).
    scim: Option<bool>,
}

fn render(l: &SetupLink) -> Value {
    serde_json::to_value(l).unwrap_or_default()
}

async fn create(State(s): State<AppState>, auth: Auth, Path(org_id): Path<OrgId>, Json(req): Json<CreateLink>) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.forbid_impersonation("creating setup links")?;
    auth.require(&s, &ObjectRef::from_zid(org_id), "can_manage").await?;
    let lifetime = req.expires_in.unwrap_or(DEFAULT_LIFETIME_SECS);
    if !LIFETIME_SECS.contains(&lifetime) {
        return Err(ApiError::bad_request(format!("expires_in must be {} to {} seconds", LIFETIME_SECS.start(), LIFETIME_SECS.end())));
    }
    let expires_at = time::OffsetDateTime::now_utc() + time::Duration::seconds(lifetime);
    let mut tx = auth.begin(&s).await?;
    let (l, secret) = setup::create(&mut tx, org_id, &req.name, req.sso.unwrap_or(true), req.scim.unwrap_or(true), expires_at).await?;
    tx.commit().await?;
    let mut v = render(&l);
    // Shown once. The token travels in the URL's fragment, which browsers
    // never send to a server (nor in a Referer).
    v["token"] = json!(secret.plaintext);
    v["url"] = json!(format!("{}#{}", s.config.routes.public_url(&auth.tenancy.issuer, "/ui/setup"), secret.plaintext));
    Ok((StatusCode::CREATED, Json(v)))
}

async fn list(State(s): State<AppState>, auth: Auth, Path(org_id): Path<OrgId>) -> Result<Json<Value>, ApiError> {
    auth.require(&s, &ObjectRef::from_zid(org_id), "can_manage").await?;
    let links = setup::list(&s.db, auth.tenancy.tenant_id, org_id).await?;
    Ok(Json(json!({"setup_links": links.iter().map(render).collect::<Vec<_>>()})))
}

async fn revoke(State(s): State<AppState>, auth: Auth, Path(id): Path<SetupLinkId>) -> Result<StatusCode, ApiError> {
    let l = setup::get(&s.db, auth.tenancy.tenant_id, id).await?;
    auth.require(&s, &ObjectRef::from_zid(l.org_id), "can_manage").await?;
    let mut tx = auth.begin(&s).await?;
    setup::revoke(&mut tx, id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
