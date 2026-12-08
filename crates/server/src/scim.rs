//! SCIM 2.0 provisioning (RFC 7643/7644) at `/scim/v2` on a tenant's host.
//!
//! Clients authenticate with a SCIM bearer token. A tenant-wide token
//! manages every user of the tenant; an org-bound token sees only members
//! of its org, adds the users it creates to the org (membership source
//! `scim`), and manages the org's teams as SCIM Groups.
//!
//! Supported: Users and Groups CRUD, PATCH (add/replace/remove on the
//! common attributes and group members), `eq` filters on `userName`,
//! `externalId`, `emails.value` and `displayName`, and index pagination.

use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use oauthz_domain::{Principal, User, UserState};
use oauthz_store::scim::{self, ScimToken};
use oauthz_store::teams::{self, NewTeam, Team};
use oauthz_store::users::{self, NewUser, ScimAttr, UserPatch};
use oauthz_store::{Actor, ActorKind, AuditCtx, AuditedTx, StoreError, members};
use oauthz_zid::{OrgId, TeamId, UserId};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use time::format_description::well_known::Rfc3339;

use crate::auth::request_meta;
use crate::state::AppState;
use crate::tenancy::Tenancy;

const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const MAX_PAGE: i64 = 200;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/scim/v2/ServiceProviderConfig", get(service_provider_config))
        .route("/scim/v2/ResourceTypes", get(resource_types))
        .route("/scim/v2/Schemas", get(schemas))
        .route("/scim/v2/Users", get(list_users).post(create_user))
        .route("/scim/v2/Users/{id}", get(get_user).put(replace_user).patch(patch_user).delete(delete_user))
        .route("/scim/v2/Groups", get(list_groups).post(create_group))
        .route("/scim/v2/Groups/{id}", get(get_group).put(replace_group).patch(patch_group).delete(delete_group))
}

// ---------------------------------------------------------------------------
// Errors and responses
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct ScimError {
    status: StatusCode,
    scim_type: Option<&'static str>,
    detail: String,
}

impl ScimError {
    fn new(status: StatusCode, scim_type: Option<&'static str>, detail: impl Into<String>) -> Self {
        Self { status, scim_type, detail: detail.into() }
    }
    fn bad(scim_type: &'static str, detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, Some(scim_type), detail)
    }
    fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, None, "resource not found")
    }
}

impl From<StoreError> for ScimError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound => Self::not_found(),
            StoreError::Conflict(d) => Self::new(StatusCode::CONFLICT, Some("uniqueness"), d),
            StoreError::Invalid(d) => Self::bad("invalidValue", d),
            other => {
                tracing::error!(error = %other, "scim store error");
                Self::new(StatusCode::INTERNAL_SERVER_ERROR, None, "internal error")
            }
        }
    }
}

impl From<crate::error::ApiError> for ScimError {
    fn from(e: crate::error::ApiError) -> Self {
        if e.status.is_server_error() {
            tracing::error!(error = %e.detail, "scim internal error");
            return Self::new(e.status, None, "internal error");
        }
        Self::new(e.status, None, e.detail)
    }
}

impl From<sqlx::Error> for ScimError {
    fn from(e: sqlx::Error) -> Self {
        StoreError::from(e).into()
    }
}

impl IntoResponse for ScimError {
    fn into_response(self) -> Response {
        let mut body = json!({"schemas": [ERROR_SCHEMA], "status": self.status.as_u16().to_string(), "detail": self.detail});
        if let Some(t) = self.scim_type {
            body["scimType"] = json!(t);
        }
        scim_json(self.status, body)
    }
}

fn scim_json(status: StatusCode, body: Value) -> Response {
    let mut r = (status, Json(body)).into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/scim+json"));
    r
}

type Res = Result<Response, ScimError>;

// ---------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------

/// An authenticated SCIM client.
pub struct ScimAuth {
    tenancy: Tenancy,
    token: ScimToken,
    ctx: AuditCtx,
    base: String,
}

impl FromRequestParts<AppState> for ScimAuth {
    type Rejection = ScimError;

    async fn from_request_parts(parts: &mut Parts, s: &AppState) -> Result<Self, Self::Rejection> {
        let tenancy = Tenancy::from_request_parts(parts, s).await.map_err(|_| ScimError::new(StatusCode::NOT_FOUND, None, "unknown tenant"))?;
        let unauthorized = || ScimError::new(StatusCode::UNAUTHORIZED, None, "a valid SCIM bearer token is required");
        let bearer = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
            .map(str::trim)
            .ok_or_else(unauthorized)?;
        let token = scim::authenticate(&s.db, tenancy.tenant_id, bearer).await?.ok_or_else(unauthorized)?;
        let ctx = AuditCtx {
            tenant_id: tenancy.tenant_id,
            actor: Actor { kind: ActorKind::System, id: None, cred_id: Some(token.id.into()), impersonator: None },
            meta: request_meta(parts, s),
        };
        let base = s.config.routes.url(&tenancy.issuer, "scim");
        Ok(Self { tenancy, token, ctx, base })
    }
}

impl ScimAuth {
    async fn begin(&self, s: &AppState) -> Result<AuditedTx, ScimError> {
        Ok(AuditedTx::begin(&s.db, self.ctx.clone()).await?)
    }

    fn org(&self) -> Option<OrgId> {
        self.token.org_id
    }

    /// The user, if this token may see it.
    async fn user(&self, s: &AppState, id: &str) -> Result<User, ScimError> {
        let uid: UserId = id.parse().map_err(|_| ScimError::not_found())?;
        let u = users::get(&s.db, self.tenancy.tenant_id, uid).await?;
        if let Some(org) = self.org() {
            let m = members::of_principal(&s.db, self.tenancy.tenant_id, &uid.to_string()).await?;
            if !m.iter().any(|m| m.org_id == org.to_string()) {
                return Err(ScimError::not_found());
            }
        }
        Ok(u)
    }

    /// Org-bound tokens may change a user's account (profile, email, state)
    /// only if every relationship of the user lies inside the token's org
    /// subtree. Nobody may change super admins through SCIM.
    async fn may_manage_account(&self, s: &AppState, uid: UserId) -> Result<bool, ScimError> {
        let subject = oauthz_authz::ObjectRef::from_zid(uid);
        if crate::confine::is_platform_principal(s, self.tenancy.tenant_id, &subject).await? {
            return Ok(false);
        }
        let Some(scope) = self.org() else { return Ok(true) };
        Ok(crate::confine::principal_confined_to_org(s, self.tenancy.tenant_id, &subject, scope).await?)
    }

    async fn team(&self, s: &AppState, id: &str) -> Result<Team, ScimError> {
        let tid: TeamId = id.parse().map_err(|_| ScimError::not_found())?;
        let t = teams::get(&s.db, self.tenancy.tenant_id, tid).await?;
        if self.org().is_some_and(|o| o != t.org_id) {
            return Err(ScimError::not_found());
        }
        Ok(t)
    }
}

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

async fn service_provider_config(_a: ScimAuth) -> Response {
    scim_json(
        StatusCode::OK,
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "patch": {"supported": true},
            "bulk": {"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
            "filter": {"supported": true, "maxResults": MAX_PAGE},
            "changePassword": {"supported": false},
            "sort": {"supported": false},
            "etag": {"supported": false},
            "authenticationSchemes": [{
                "type": "oauthbearertoken", "name": "Bearer token",
                "description": "A SCIM token created in the oauthz console", "primary": true
            }],
        }),
    )
}

async fn resource_types(a: ScimAuth) -> Response {
    scim_json(
        StatusCode::OK,
        json!({
            "schemas": [LIST_SCHEMA], "totalResults": 2, "startIndex": 1, "itemsPerPage": 2,
            "Resources": [
                {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "User", "name": "User",
                 "endpoint": "/Users", "schema": USER_SCHEMA, "meta": {"location": format!("{}/ResourceTypes/User", a.base), "resourceType": "ResourceType"}},
                {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "Group", "name": "Group",
                 "endpoint": "/Groups", "schema": GROUP_SCHEMA, "meta": {"location": format!("{}/ResourceTypes/Group", a.base), "resourceType": "ResourceType"}},
            ],
        }),
    )
}

async fn schemas(_a: ScimAuth) -> Response {
    let attr = |name: &str, ty: &str, multi: bool, required: bool| json!({"name": name, "type": ty, "multiValued": multi, "required": required, "mutability": "readWrite", "returned": "default", "uniqueness": "none"});
    scim_json(
        StatusCode::OK,
        json!({
            "schemas": [LIST_SCHEMA], "totalResults": 2, "startIndex": 1, "itemsPerPage": 2,
            "Resources": [
                {"id": USER_SCHEMA, "name": "User", "attributes": [
                    attr("userName", "string", false, true), attr("externalId", "string", false, false),
                    attr("name", "complex", false, false), attr("displayName", "string", false, false),
                    attr("emails", "complex", true, false), attr("phoneNumbers", "complex", true, false),
                    attr("locale", "string", false, false), attr("active", "boolean", false, false),
                ]},
                {"id": GROUP_SCHEMA, "name": "Group", "attributes": [
                    attr("displayName", "string", false, true), attr("externalId", "string", false, false),
                    attr("members", "complex", true, false),
                ]},
            ],
        }),
    )
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

fn ts(t: time::OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

fn user_name(u: &User) -> String {
    u.username.clone().or_else(|| u.email.clone()).unwrap_or_else(|| u.id.to_string())
}

fn render_user(a: &ScimAuth, u: &User, external_id: Option<String>) -> Value {
    let mut v = json!({
        "schemas": [USER_SCHEMA],
        "id": u.id.to_string(),
        "userName": user_name(u),
        "active": u.state == UserState::Active,
        "meta": {"resourceType": "User", "created": ts(u.created_at), "location": format!("{}/Users/{}", a.base, u.id)},
    });
    if let Some(e) = external_id {
        v["externalId"] = json!(e);
    }
    let mut name = Map::new();
    if let Some(g) = &u.given_name {
        name.insert("givenName".into(), json!(g));
    }
    if let Some(f) = &u.family_name {
        name.insert("familyName".into(), json!(f));
    }
    if !name.is_empty() {
        v["name"] = Value::Object(name);
    }
    if let Some(d) = &u.display_name {
        v["displayName"] = json!(d);
    }
    if let Some(e) = &u.email {
        v["emails"] = json!([{"value": e, "primary": true, "type": "work"}]);
    }
    if let Some(p) = &u.phone {
        v["phoneNumbers"] = json!([{"value": p, "type": "work"}]);
    }
    if let Some(l) = &u.locale {
        v["locale"] = json!(l);
    }
    v
}

async fn render_group(s: &AppState, a: &ScimAuth, t: &Team) -> Result<Value, ScimError> {
    let members: Vec<Value> = teams::members(&s.db, a.tenancy.tenant_id, t.id)
        .await?
        .into_iter()
        .filter(|m| m.principal_type == "user")
        .map(|m| json!({"value": m.principal_id, "$ref": format!("{}/Users/{}", a.base, m.principal_id), "type": "User"}))
        .collect();
    let mut v = json!({
        "schemas": [GROUP_SCHEMA],
        "id": t.id.to_string(),
        "displayName": t.name,
        "members": members,
        "meta": {"resourceType": "Group", "created": ts(t.created_at), "location": format!("{}/Groups/{}", a.base, t.id)},
    });
    if let Some(e) = &t.external_id {
        v["externalId"] = json!(e);
    }
    Ok(v)
}

fn list_response(resources: Vec<Value>, total: i64, start_index: i64) -> Response {
    scim_json(
        StatusCode::OK,
        json!({
            "schemas": [LIST_SCHEMA],
            "totalResults": total,
            "startIndex": start_index,
            "itemsPerPage": resources.len(),
            "Resources": resources,
        }),
    )
}

// ---------------------------------------------------------------------------
// Filters
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ListQuery {
    filter: Option<String>,
    #[serde(rename = "startIndex")]
    start_index: Option<i64>,
    count: Option<i64>,
}

/// Parses `attr eq "value"` (the only operator identity providers rely on
/// for provisioning). Returns the lower-cased attribute and the value.
fn parse_eq(filter: &str) -> Result<(String, String), ScimError> {
    let f = filter.trim();
    let invalid = || ScimError::bad("invalidFilter", "only filters of the form `attribute eq \"value\"` are supported");
    // The attribute path may carry a bracketed value filter with spaces of
    // its own (`emails[type eq "work"].value`).
    let mut depth = 0i32;
    let split = f
        .char_indices()
        .find(|&(_, c)| {
            match c {
                '[' => depth += 1,
                ']' => depth -= 1,
                _ => {}
            }
            depth == 0 && c.is_whitespace()
        })
        .map(|(i, _)| i)
        .ok_or_else(invalid)?;
    let (attr, rest) = f.split_at(split);
    let rest = rest.trim_start();
    let (op, value) = rest.split_once(char::is_whitespace).ok_or_else(invalid)?;
    if !op.eq_ignore_ascii_case("eq") {
        return Err(invalid());
    }
    let value = value.trim();
    let value: String = serde_json::from_str(value).map_err(|_| invalid())?;
    Ok((attr.to_ascii_lowercase(), value))
}

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------

/// The writable parts of a SCIM User.
#[derive(Debug, Default)]
struct UserAttrs {
    user_name: Option<String>,
    external_id: Option<Option<String>>,
    given_name: Option<Option<String>>,
    family_name: Option<Option<String>>,
    display_name: Option<Option<String>>,
    email: Option<Option<String>>,
    phone: Option<Option<String>>,
    locale: Option<Option<String>>,
    active: Option<bool>,
}

fn opt_str(v: &Value) -> Option<String> {
    v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned)
}

/// The primary (or first) `value` of a multi-valued attribute.
fn primary_value(v: &Value) -> Option<String> {
    let arr = v.as_array()?;
    arr.iter().find(|e| e.get("primary").and_then(Value::as_bool) == Some(true)).or_else(|| arr.first()).and_then(|e| e.get("value")).and_then(opt_str)
}

fn as_bool(v: &Value) -> Option<bool> {
    // Some IdPs send "True"/"False" strings.
    v.as_bool().or_else(|| v.as_str().and_then(|s| s.to_ascii_lowercase().parse().ok()))
}

impl UserAttrs {
    /// Applies one attribute (`path` lower-cased; dotted for sub-attributes).
    fn set(&mut self, path: &str, v: &Value) -> Result<(), ScimError> {
        let null = v.is_null();
        match path {
            "username" => self.user_name = opt_str(v),
            "externalid" => self.external_id = Some(opt_str(v)),
            "displayname" => self.display_name = Some(opt_str(v)),
            "locale" | "preferredlanguage" => self.locale = Some(opt_str(v)),
            "active" => self.active = Some(as_bool(v).ok_or_else(|| ScimError::bad("invalidValue", "active must be a boolean"))?),
            "name.givenname" => self.given_name = Some(opt_str(v)),
            "name.familyname" => self.family_name = Some(opt_str(v)),
            "name" if null => {
                self.given_name = Some(None);
                self.family_name = Some(None);
            }
            "name" => {
                if let Some(g) = v.get("givenName") {
                    self.given_name = Some(opt_str(g));
                }
                if let Some(f) = v.get("familyName") {
                    self.family_name = Some(opt_str(f));
                }
            }
            "emails" => self.email = Some(if null { None } else { primary_value(v) }),
            p if p.starts_with("emails[") && p.ends_with("].value") => self.email = Some(opt_str(v)),
            "emails.value" => self.email = Some(opt_str(v)),
            "phonenumbers" => self.phone = Some(if null { None } else { primary_value(v) }),
            p if p.starts_with("phonenumbers[") && p.ends_with("].value") => self.phone = Some(opt_str(v)),
            "phonenumbers.value" => self.phone = Some(opt_str(v)),
            // Read-only or unsupported attributes are ignored, as RFC 7644
            // allows for attributes the provider does not store.
            _ => {}
        }
        Ok(())
    }

    fn from_resource(body: &Value) -> Result<Self, ScimError> {
        let obj = body.as_object().ok_or_else(|| ScimError::bad("invalidSyntax", "expected a JSON object"))?;
        let mut a = UserAttrs::default();
        for (k, v) in obj {
            if k == "schemas" || k == "id" || k == "meta" || k == "password" {
                continue;
            }
            // Enterprise extension attributes are not stored.
            if k.starts_with("urn:") {
                continue;
            }
            a.set(&k.to_ascii_lowercase(), v)?;
        }
        Ok(a)
    }
}

/// Splits a SCIM `userName` into username / email: oauthz usernames cannot
/// contain `@`, so email-shaped user names become the email.
fn split_user_name(user_name: &str) -> (Option<String>, Option<String>) {
    if user_name.contains('@') { (None, Some(user_name.to_owned())) } else { (Some(user_name.to_owned()), None) }
}

async fn list_users(State(s): State<AppState>, a: ScimAuth, Query(q): Query<ListQuery>) -> Res {
    let filter = match q.filter.as_deref() {
        None => None,
        Some(f) => {
            let (attr, value) = parse_eq(f)?;
            let attr = match attr.as_str() {
                "username" => ScimAttr::UserName,
                "externalid" => ScimAttr::ExternalId,
                // One email is kept, the work address: other selectors
                // would match it wrongly.
                "emails.value" | "emails" | "emails[type eq \"work\"].value" => ScimAttr::Email,
                _ => return Err(ScimError::bad("invalidFilter", format!("cannot filter users by {attr}"))),
            };
            Some((attr, value))
        }
    };
    let start_index = q.start_index.unwrap_or(1).max(1);
    let count = q.count.unwrap_or(100).clamp(0, MAX_PAGE);
    let (list, total) = users::scim_query(&s.db, a.tenancy.tenant_id, a.org(), filter.as_ref().map(|(k, v)| (*k, v.as_str())), start_index - 1, count).await?;
    let mut out = Vec::with_capacity(list.len());
    for u in &list {
        out.push(render_user(&a, u, scim::user_external_id(&s.db, u.id).await?));
    }
    Ok(list_response(out, total, start_index))
}

async fn get_user(State(s): State<AppState>, a: ScimAuth, Path(id): Path<String>) -> Res {
    let u = a.user(&s, &id).await?;
    let ext = scim::user_external_id(&s.db, u.id).await?;
    Ok(scim_json(StatusCode::OK, render_user(&a, &u, ext)))
}

async fn create_user(State(s): State<AppState>, a: ScimAuth, Json(body): Json<Value>) -> Res {
    let attrs = UserAttrs::from_resource(&body)?;
    let user_name = attrs.user_name.clone().ok_or_else(|| ScimError::bad("invalidValue", "userName is required"))?;
    let (username, email_from_name) = split_user_name(&user_name);
    let email = attrs.email.clone().flatten().or(email_from_name);
    let new = NewUser {
        username,
        // The provisioning IdP is authoritative for its users' addresses.
        email_verified: email.is_some(),
        email,
        phone: attrs.phone.clone().flatten(),
        display_name: attrs.display_name.clone().flatten(),
        given_name: attrs.given_name.clone().flatten(),
        family_name: attrs.family_name.clone().flatten(),
        locale: attrs.locale.clone().flatten(),
        metadata: None,
    };
    let mut tx = a.begin(&s).await?;
    let user = users::create(&mut tx, &new, None).await.map_err(uniqueness("a user with this userName or email already exists"))?;
    let ext = attrs.external_id.clone().flatten();
    if let Some(e) = &ext {
        scim::set_user_external_id(tx.conn(), user.id, Some(e)).await.map_err(uniqueness("externalId is already in use"))?;
    }
    if attrs.active == Some(false) {
        users::set_state(&mut tx, user.id, UserState::Disabled).await?;
    }
    if let Some(org) = a.org() {
        members::add(&mut tx, org, Principal::User(user.id), "member", "scim").await?;
    }
    tx.commit().await?;
    let user = users::get(&s.db, a.tenancy.tenant_id, user.id).await?;
    let mut r = scim_json(StatusCode::CREATED, render_user(&a, &user, ext));
    if let Ok(loc) = HeaderValue::from_str(&format!("{}/Users/{}", a.base, user.id)) {
        r.headers_mut().insert(header::LOCATION, loc);
    }
    Ok(r)
}

/// Maps a uniqueness conflict to SCIM's `uniqueness` error with `detail`.
fn uniqueness(detail: &'static str) -> impl Fn(StoreError) -> ScimError {
    move |e| match e {
        StoreError::Conflict(_) => ScimError::new(StatusCode::CONFLICT, Some("uniqueness"), detail),
        e => e.into(),
    }
}

/// Writes `attrs` onto an existing user. `replace` (PUT) clears attributes
/// the client omitted.
async fn apply_user(s: &AppState, a: &ScimAuth, user: &User, mut attrs: UserAttrs, replace: bool) -> Result<User, ScimError> {
    if replace {
        attrs.external_id.get_or_insert(None);
        attrs.given_name.get_or_insert(None);
        attrs.family_name.get_or_insert(None);
        attrs.display_name.get_or_insert(None);
        attrs.phone.get_or_insert(None);
        attrs.locale.get_or_insert(None);
    }
    let mut patch = UserPatch {
        display_name: attrs.display_name.clone(),
        given_name: attrs.given_name.clone(),
        family_name: attrs.family_name.clone(),
        locale: attrs.locale.clone(),
        phone: attrs.phone.clone(),
        ..Default::default()
    };
    if let Some(un) = &attrs.user_name
        && *un != user_name(user)
    {
        let (username, email) = split_user_name(un);
        patch.username = Some(username);
        if let Some(e) = email {
            patch.email = Some(Some(e));
        }
    }
    if let Some(e) = &attrs.email {
        // Only replace the email when the client sent one, or when the
        // userName does not already carry it.
        if e.is_some() || user.username.is_some() {
            patch.email = Some(e.clone());
        }
    }
    if patch.email.as_ref().is_some_and(|e| e.is_some() && *e != user.email) {
        patch.email_verified = Some(true);
    }
    let changes_account = attrs.active.is_some_and(|act| act != (user.state == UserState::Active));
    let changes_profile = patch.display_name.as_ref().is_some_and(|v| *v != user.display_name)
        || patch.given_name.as_ref().is_some_and(|v| *v != user.given_name)
        || patch.family_name.as_ref().is_some_and(|v| *v != user.family_name)
        || patch.locale.as_ref().is_some_and(|v| *v != user.locale)
        || patch.phone.as_ref().is_some_and(|v| *v != user.phone)
        || patch.email.as_ref().is_some_and(|v| *v != user.email)
        || patch.username.as_ref().is_some_and(|v| *v != user.username)
        || attrs.external_id.is_some();
    if (changes_account || changes_profile) && !a.may_manage_account(s, user.id).await? {
        return Err(ScimError::new(
            StatusCode::FORBIDDEN,
            None,
            "this user has access outside the token's scope (or is a platform administrator); only membership can be changed",
        ));
    }
    let targets = if attrs.active == Some(false) && changes_account {
        crate::oauth::logout_targets(s, a.tenancy.tenant_id, user.id).await.unwrap_or_default()
    } else {
        vec![]
    };
    let mut tx = a.begin(s).await?;
    users::update(&mut tx, user.id, &patch).await?;
    if let Some(ext) = &attrs.external_id {
        scim::set_user_external_id(tx.conn(), user.id, ext.as_deref()).await?;
    }
    if changes_account {
        let st = if attrs.active == Some(true) { UserState::Active } else { UserState::Disabled };
        users::set_state(&mut tx, user.id, st).await?;
    }
    tx.commit().await?;
    crate::oauth::notify_logouts(s, &a.tenancy, user.id, targets).await;
    Ok(users::get(&s.db, a.tenancy.tenant_id, user.id).await?)
}

async fn replace_user(State(s): State<AppState>, a: ScimAuth, Path(id): Path<String>, Json(body): Json<Value>) -> Res {
    let user = a.user(&s, &id).await?;
    let attrs = UserAttrs::from_resource(&body)?;
    if attrs.user_name.is_none() {
        return Err(ScimError::bad("invalidValue", "userName is required"));
    }
    let u = apply_user(&s, &a, &user, attrs, true).await?;
    let ext = scim::user_external_id(&s.db, u.id).await?;
    Ok(scim_json(StatusCode::OK, render_user(&a, &u, ext)))
}

#[derive(Deserialize)]
struct PatchOp {
    #[serde(rename = "Operations", alias = "operations")]
    operations: Vec<Operation>,
}

#[derive(Deserialize)]
struct Operation {
    op: String,
    path: Option<String>,
    #[serde(default)]
    value: Value,
}

fn check_patch_schema(body: &Value) -> Result<PatchOp, ScimError> {
    if let Some(schemas) = body.get("schemas").and_then(Value::as_array)
        && !schemas.iter().any(|s| s == PATCH_SCHEMA)
    {
        return Err(ScimError::bad("invalidSyntax", "expected the PatchOp schema"));
    }
    serde_json::from_value(body.clone()).map_err(|e| ScimError::bad("invalidSyntax", e.to_string()))
}

async fn patch_user(State(s): State<AppState>, a: ScimAuth, Path(id): Path<String>, Json(body): Json<Value>) -> Res {
    let user = a.user(&s, &id).await?;
    let ops = check_patch_schema(&body)?;
    let mut attrs = UserAttrs::default();
    for op in ops.operations {
        let kind = op.op.to_ascii_lowercase();
        match (kind.as_str(), op.path) {
            ("add" | "replace", None) => {
                let obj = op.value.as_object().ok_or_else(|| ScimError::bad("invalidValue", "a path-less operation needs an object value"))?;
                for (k, v) in obj {
                    if !k.starts_with("urn:") {
                        attrs.set(&k.to_ascii_lowercase(), v)?;
                    }
                }
            }
            ("add" | "replace", Some(p)) => attrs.set(&p.to_ascii_lowercase(), &op.value)?,
            ("remove", Some(p)) => {
                let p = p.to_ascii_lowercase();
                if p == "username" || p == "active" {
                    return Err(ScimError::bad("mutability", format!("{p} cannot be removed")));
                }
                attrs.set(&p, &Value::Null)?;
            }
            ("remove", None) => return Err(ScimError::bad("noTarget", "remove needs a path")),
            _ => return Err(ScimError::bad("invalidSyntax", format!("unsupported op {:?}", op.op))),
        }
    }
    let u = apply_user(&s, &a, &user, attrs, false).await?;
    let ext = scim::user_external_id(&s.db, u.id).await?;
    Ok(scim_json(StatusCode::OK, render_user(&a, &u, ext)))
}

/// Tenant-wide tokens delete the user. Org-bound tokens remove the user from
/// the org (and its teams); the account itself stays, as it may belong to
/// other orgs.
async fn delete_user(State(s): State<AppState>, a: ScimAuth, Path(id): Path<String>) -> Res {
    let user = a.user(&s, &id).await?;
    match a.org() {
        None => {
            if !a.may_manage_account(&s, user.id).await? {
                return Err(ScimError::new(StatusCode::FORBIDDEN, None, "platform administrators cannot be deleted through SCIM"));
            }
            let targets = crate::oauth::logout_targets(&s, a.tenancy.tenant_id, user.id).await.unwrap_or_default();
            let mut tx = a.begin(&s).await?;
            users::end_all_sessions(&mut tx, user.id).await?;
            users::delete(&mut tx, user.id).await?;
            tx.commit().await?;
            crate::oauth::notify_logouts(&s, &a.tenancy, user.id, targets).await;
        }
        Some(org) => {
            let mut tx = a.begin(&s).await?;
            for t in teams::list(&s.db, a.tenancy.tenant_id, Some(org), None, oauthz_store::Keyset::ALL).await? {
                teams::remove_member(&mut tx, &t, Principal::User(user.id)).await?;
            }
            members::remove(&mut tx, org, Principal::User(user.id)).await?;
            tx.commit().await?;
        }
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---------------------------------------------------------------------------
// Groups (teams of the token's org)
// ---------------------------------------------------------------------------

fn require_org(a: &ScimAuth) -> Result<OrgId, ScimError> {
    a.org().ok_or_else(|| ScimError::new(StatusCode::FORBIDDEN, None, "groups need an organization-bound SCIM token"))
}

/// A URL-safe team slug from a display name, unique within the org.
async fn team_slug(s: &AppState, a: &ScimAuth, org: OrgId, name: &str) -> Result<String, ScimError> {
    let mut base: String = name
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    base.truncate(40);
    if base.len() < 2 {
        base = "group".into();
    }
    let existing: Vec<String> =
        teams::list(&s.db, a.tenancy.tenant_id, Some(org), None, oauthz_store::Keyset::ALL).await?.into_iter().map(|t| t.slug).collect();
    if !existing.contains(&base) {
        return Ok(base);
    }
    // The org has finitely many teams, so a free suffix always exists.
    Ok((2..).map(|i| format!("{base}-{i}")).find(|c| !existing.contains(c)).unwrap_or(base))
}

/// Resolves group member references to users the token can see.
async fn member_users(s: &AppState, a: &ScimAuth, v: &Value) -> Result<Vec<UserId>, ScimError> {
    let mut out = Vec::new();
    let Some(arr) = v.as_array() else {
        return if v.is_null() { Ok(out) } else { Err(ScimError::bad("invalidValue", "members must be an array")) };
    };
    for m in arr {
        let id = m.get("value").and_then(Value::as_str).ok_or_else(|| ScimError::bad("invalidValue", "member without value"))?;
        let u = a.user(s, id).await.map_err(|_| ScimError::bad("invalidValue", format!("unknown member {id}")))?;
        out.push(u.id);
    }
    Ok(out)
}

async fn list_groups(State(s): State<AppState>, a: ScimAuth, Query(q): Query<ListQuery>) -> Res {
    let org = require_org(&a)?;
    let mut all = teams::list(&s.db, a.tenancy.tenant_id, Some(org), None, oauthz_store::Keyset::ALL).await?;
    if let Some(f) = q.filter.as_deref() {
        let (attr, value) = parse_eq(f)?;
        match attr.as_str() {
            "displayname" => all.retain(|t| t.name.eq_ignore_ascii_case(&value)),
            "externalid" => all.retain(|t| t.external_id.as_deref() == Some(value.as_str())),
            _ => return Err(ScimError::bad("invalidFilter", format!("cannot filter groups by {attr}"))),
        }
    }
    let start_index = q.start_index.unwrap_or(1).max(1);
    let count = q.count.unwrap_or(100).clamp(0, MAX_PAGE) as usize;
    let total = all.len() as i64;
    let mut out = Vec::new();
    for t in all.iter().skip((start_index - 1) as usize).take(count) {
        out.push(render_group(&s, &a, t).await?);
    }
    Ok(list_response(out, total, start_index))
}

async fn get_group(State(s): State<AppState>, a: ScimAuth, Path(id): Path<String>) -> Res {
    require_org(&a)?;
    let t = a.team(&s, &id).await?;
    Ok(scim_json(StatusCode::OK, render_group(&s, &a, &t).await?))
}

async fn create_group(State(s): State<AppState>, a: ScimAuth, Json(body): Json<Value>) -> Res {
    let org = require_org(&a)?;
    let name = body.get("displayName").and_then(opt_str).ok_or_else(|| ScimError::bad("invalidValue", "displayName is required"))?;
    let ext = body.get("externalId").and_then(opt_str);
    let members = member_users(&s, &a, body.get("members").unwrap_or(&Value::Null)).await?;
    let slug = team_slug(&s, &a, org, &name).await?;
    let mut tx = a.begin(&s).await?;
    let t = teams::create(&mut tx, NewTeam { org_id: org, slug: &slug, name: &name, description: None, external_id: ext.as_deref() }).await?;
    teams::set_members(&mut tx, &t, &members).await?;
    tx.commit().await?;
    let mut r = scim_json(StatusCode::CREATED, render_group(&s, &a, &t).await?);
    if let Ok(loc) = HeaderValue::from_str(&format!("{}/Groups/{}", a.base, t.id)) {
        r.headers_mut().insert(header::LOCATION, loc);
    }
    Ok(r)
}

async fn replace_group(State(s): State<AppState>, a: ScimAuth, Path(id): Path<String>, Json(body): Json<Value>) -> Res {
    require_org(&a)?;
    let t = a.team(&s, &id).await?;
    let name = body.get("displayName").and_then(opt_str).ok_or_else(|| ScimError::bad("invalidValue", "displayName is required"))?;
    let members = member_users(&s, &a, body.get("members").unwrap_or(&Value::Null)).await?;
    let mut tx = a.begin(&s).await?;
    let t =
        teams::update(&mut tx, t.id, &teams::TeamPatch { name: Some(name), description: None, external_id: Some(body.get("externalId").and_then(opt_str)) })
            .await?;
    teams::set_members(&mut tx, &t, &members).await?;
    tx.commit().await?;
    Ok(scim_json(StatusCode::OK, render_group(&s, &a, &t).await?))
}

/// `members[value eq "<id>"]` → the id.
fn member_filter(path: &str) -> Option<String> {
    let inner = path.strip_prefix("members[")?.strip_suffix(']')?;
    let (attr, value) = parse_eq(inner).ok()?;
    (attr == "value").then_some(value)
}

async fn patch_group(State(s): State<AppState>, a: ScimAuth, Path(id): Path<String>, Json(body): Json<Value>) -> Res {
    require_org(&a)?;
    let mut t = a.team(&s, &id).await?;
    let ops = check_patch_schema(&body)?;
    let mut tx = a.begin(&s).await?;
    for op in ops.operations {
        let kind = op.op.to_ascii_lowercase();
        let path = op.path.as_deref().map(str::to_ascii_lowercase);
        match (kind.as_str(), path.as_deref()) {
            ("add", Some("members")) => {
                for u in member_users(&s, &a, &op.value).await? {
                    teams::add_member(&mut tx, &t, Principal::User(u), "member").await?;
                }
            }
            ("replace", Some("members")) => {
                let m = member_users(&s, &a, &op.value).await?;
                teams::set_members(&mut tx, &t, &m).await?;
            }
            ("remove", Some("members")) => {
                if op.value.is_null() {
                    teams::set_members(&mut tx, &t, &[]).await?;
                } else {
                    for u in member_users(&s, &a, &op.value).await? {
                        teams::remove_member(&mut tx, &t, Principal::User(u)).await?;
                    }
                }
            }
            ("remove", Some(p)) if p.starts_with("members[") => {
                let orig = op.path.as_deref().unwrap_or_default();
                let uid = member_filter(orig).ok_or_else(|| ScimError::bad("invalidPath", "unsupported member filter"))?;
                let u = a.user(&s, &uid).await?;
                teams::remove_member(&mut tx, &t, Principal::User(u.id)).await?;
            }
            ("add" | "replace", Some("displayname")) => {
                let name = opt_str(&op.value).ok_or_else(|| ScimError::bad("invalidValue", "displayName must be a string"))?;
                t = teams::update(&mut tx, t.id, &teams::TeamPatch { name: Some(name), ..Default::default() }).await?;
            }
            ("add" | "replace", Some("externalid")) => {
                t = teams::update(&mut tx, t.id, &teams::TeamPatch { external_id: Some(opt_str(&op.value)), ..Default::default() }).await?;
            }
            ("add" | "replace", None) => {
                let obj = op.value.as_object().ok_or_else(|| ScimError::bad("invalidValue", "a path-less operation needs an object value"))?;
                if let Some(n) = obj.get("displayName").and_then(opt_str) {
                    t = teams::update(&mut tx, t.id, &teams::TeamPatch { name: Some(n), ..Default::default() }).await?;
                }
                if let Some(e) = obj.get("externalId") {
                    t = teams::update(&mut tx, t.id, &teams::TeamPatch { external_id: Some(opt_str(e)), ..Default::default() }).await?;
                }
                if let Some(m) = obj.get("members") {
                    let users = member_users(&s, &a, m).await?;
                    if kind == "replace" {
                        teams::set_members(&mut tx, &t, &users).await?;
                    } else {
                        for u in users {
                            teams::add_member(&mut tx, &t, Principal::User(u), "member").await?;
                        }
                    }
                }
            }
            _ => return Err(ScimError::bad("invalidSyntax", format!("unsupported operation {} {:?}", op.op, op.path))),
        }
    }
    tx.commit().await?;
    Ok(scim_json(StatusCode::OK, render_group(&s, &a, &t).await?))
}

async fn delete_group(State(s): State<AppState>, a: ScimAuth, Path(id): Path<String>) -> Res {
    require_org(&a)?;
    let t = a.team(&s, &id).await?;
    let mut tx = a.begin(&s).await?;
    teams::delete(&mut tx, t.id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_map_to_scim_errors() {
        let e = ScimError::from(StoreError::Conflict("taken".into()));
        assert_eq!((e.status, e.scim_type, e.detail.as_str()), (StatusCode::CONFLICT, Some("uniqueness"), "taken"));
        assert_eq!(ScimError::from(StoreError::NotFound).status, StatusCode::NOT_FOUND);
        let e = ScimError::from(StoreError::Invalid("bad".into()));
        assert_eq!((e.status, e.scim_type, e.detail.as_str()), (StatusCode::BAD_REQUEST, Some("invalidValue"), "bad"));
        // Internal failures do not leak their cause.
        let e = ScimError::from(sqlx::Error::PoolTimedOut);
        assert_eq!((e.status, e.detail.as_str()), (StatusCode::INTERNAL_SERVER_ERROR, "internal error"));
        let e = ScimError::from(crate::error::ApiError::internal("db exploded"));
        assert_eq!((e.status, e.detail.as_str()), (StatusCode::INTERNAL_SERVER_ERROR, "internal error"));
        let e = ScimError::from(crate::error::ApiError::forbidden("no"));
        assert_eq!((e.status, e.detail.as_str()), (StatusCode::FORBIDDEN, "no"));
    }

    #[test]
    fn filters_allow_bracketed_paths() {
        assert_eq!(parse_eq(r#"emails[type eq "work"].value eq "a@b.c""#).unwrap(), (r#"emails[type eq "work"].value"#.into(), "a@b.c".into()));
        assert!(parse_eq(r#"emails[type eq "work"]"#).is_err());
    }

    #[test]
    fn eq_filters() {
        assert_eq!(parse_eq(r#"userName eq "ada@example.com""#).unwrap(), ("username".into(), "ada@example.com".into()));
        assert_eq!(parse_eq(r#"externalId  EQ  "x \"y\"""#).unwrap(), ("externalid".into(), "x \"y\"".into()));
        assert!(parse_eq(r#"userName co "a""#).is_err());
        assert!(parse_eq("userName eq ada").is_err());
        assert_eq!(member_filter(r#"members[value eq "zid:test1:user:abc"]"#).as_deref(), Some("zid:test1:user:abc"));
    }

    #[test]
    fn user_attrs_from_resource() {
        let a = UserAttrs::from_resource(&json!({
            "schemas": [USER_SCHEMA], "userName": "ada@example.com", "externalId": "00u1",
            "name": {"givenName": "Ada", "familyName": "Lovelace"}, "active": "False",
            "emails": [{"value": "other@example.com"}, {"value": "ada@example.com", "primary": true}],
        }))
        .unwrap();
        assert_eq!(a.user_name.as_deref(), Some("ada@example.com"));
        assert_eq!(a.email, Some(Some("ada@example.com".into())));
        assert_eq!(a.given_name, Some(Some("Ada".into())));
        assert_eq!(a.active, Some(false));
        assert_eq!(split_user_name("ada"), (Some("ada".into()), None));
        assert_eq!(split_user_name("ada@example.com"), (None, Some("ada@example.com".into())));
    }
}
