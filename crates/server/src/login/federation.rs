//! Federated sign-in through external identity providers: social logins
//! and enterprise SSO.
//!
//! Supported kinds: any OpenID Connect provider (`oidc`, discovered from
//! its issuer), presets for Google, Microsoft (Entra ID), GitLab (OIDC) and
//! GitHub (OAuth 2.0 + REST profile), generic OAuth 2.0 (`oauth2`, with
//! a userinfo endpoint and a claim mapping) and SAML 2.0 (`saml`, see
//! `saml_start`).
//!
//! The redirect to the IdP carries a random `state` (stored hashed, single
//! use, bound to the login flow and its browser cookie), an OIDC `nonce`
//! and a PKCE S256 challenge. ID tokens are verified against the IdP's JWKS
//! (signature, `iss`, `aud`, `azp`, `exp`, `nonce`).

use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use oauthz_authn::saml;
use oauthz_domain::{AuthMethod, User, UserState};
use oauthz_store::{Actor, ActorKind, AuditCtx, AuditedTx, Event, EventType};
use oauthz_zid::{IdpId, OrgId, TenantId};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{FlowCtx, Reply, advance, load, social, step_done};
use crate::auth::Meta;
use crate::error::ApiError;
use crate::error::Internal as _;
use crate::oauth::{hash, now, random_token};
use crate::state::AppState;
use crate::tenancy::Tenancy;

/// Kinds with their own handling here; the well-known providers of
/// [`social`] come on top.
const OWN_KINDS: [&str; 6] = ["oidc", "oauth2", "microsoft", "apple", "saml", "ldap"];

/// Every IdP kind.
pub fn kinds() -> Vec<&'static str> {
    OWN_KINDS.into_iter().chain(social::PRESETS.iter().map(|p| p.kind)).collect()
}

const STATE_TTL_SECS: i64 = 600;

/// Public configuration of an IdP (`identity_providers.config`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct IdpConfig {
    pub client_id: String,
    /// OIDC issuer (discovery). Presets fill it in. For `microsoft`, the
    /// login host of a national cloud (default `https://login.microsoftonline.com`).
    pub issuer: Option<String>,
    /// Hosted identity services (`okta`, `auth0`, `onelogin`, `zitadel`):
    /// the tenant's host name, e.g. `example.okta.com`.
    pub domain: Option<String>,
    /// Endpoints override discovery and presets; for `github` they point
    /// at GitHub Enterprise Server (`https://HOST/login/oauth/authorize`,
    /// `…/login/oauth/access_token`, `https://HOST/api/v3/user`).
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub userinfo_endpoint: Option<String>,
    pub jwks_uri: Option<String>,
    pub scopes: Vec<String>,
    /// Claim names for generic OAuth 2.0 userinfo responses; a name that
    /// is not a key is followed as a path (`data.id`, `images.0.url`).
    pub claim_mapping: ClaimMapping,
    /// Create a user on first sign-in if none is linked.
    pub jit_users: bool,
    /// Link to an existing user with the same verified email (only when the
    /// IdP asserts the email is verified).
    pub link_by_email: bool,
    /// Text of the sign-in button.
    pub button_label: Option<String>,
    /// Microsoft: directory (tenant) id, or `common` / `organizations`.
    pub microsoft_tenant: Option<String>,
    /// Apple: the developer team ID (issuer of the client secret JWT).
    pub apple_team_id: Option<String>,
    /// Apple: the ID of the Sign in with Apple key, whose `.p8` private key
    /// is the provider's client secret.
    pub apple_key_id: Option<String>,
    /// SAML: the IdP's entityID (the expected `Issuer`).
    pub saml_entity_id: Option<String>,
    /// SAML: the IdP's HTTP-Redirect `SingleSignOnService` URL.
    pub saml_sso_url: Option<String>,
    /// SAML: the IdP's signing certificates (PEM or base64 DER); several
    /// during a rotation.
    pub saml_certificates: Vec<String>,
    /// SAML: the IdP's HTTP-Redirect `SingleLogoutService` URL; enables
    /// Single Logout.
    pub saml_slo_url: Option<String>,
    /// SAML: where LogoutResponses go, when not `saml_slo_url`.
    pub saml_slo_response_url: Option<String>,
    /// SAML: IdP metadata XML. On save it fills in the fields above and is
    /// not stored itself.
    #[serde(skip_serializing)]
    pub saml_metadata: Option<String>,
    /// SAML and LDAP have no `email_verified`: set this when the IdP only
    /// asserts addresses it has verified, so they count as verified here.
    pub trust_email: bool,
    /// LDAP: `ldaps://host[:port]` or `ldap://host[:port]`.
    pub ldap_url: Option<String>,
    /// LDAP: upgrade an `ldap://` connection with StartTLS.
    pub ldap_start_tls: bool,
    /// LDAP: service account DN for searching (its password is the
    /// provider's client secret); without it the search is anonymous.
    pub ldap_bind_dn: Option<String>,
    /// LDAP: where to search for users.
    pub ldap_base_dn: Option<String>,
    /// LDAP: the search filter, `{login}` standing for the escaped login
    /// name (default `(|(uid={login})(mail={login}))`).
    pub ldap_user_filter: Option<String>,
    /// LDAP: instead of searching, bind directly to this DN, e.g.
    /// `uid={login},ou=people,dc=example,dc=com`.
    pub ldap_user_dn_template: Option<String>,
    /// LDAP: the attribute that identifies a user for good (default
    /// `entryUUID`; the DN is used when it is missing).
    pub ldap_id_attribute: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClaimMapping {
    pub sub: String,
    pub email: String,
    pub email_verified: String,
    pub name: String,
    pub given_name: String,
    pub family_name: String,
    pub picture: String,
    pub username: String,
}

impl Default for ClaimMapping {
    fn default() -> Self {
        Self {
            sub: "sub".into(),
            email: "email".into(),
            email_verified: "email_verified".into(),
            name: "name".into(),
            given_name: "given_name".into(),
            family_name: "family_name".into(),
            picture: "picture".into(),
            username: "preferred_username".into(),
        }
    }
}

/// Endpoints after applying presets and discovery.
#[derive(Debug, Clone)]
struct Endpoints {
    issuer: Option<String>,
    authorization: String,
    token: String,
    userinfo: Option<String>,
    jwks: Option<String>,
    scopes: Vec<String>,
    oidc: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct IdpInfo {
    pub id: IdpId,
    pub kind: String,
    pub name: String,
    pub label: String,
    pub org_id: Option<String>,
    pub email_domains: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Idp {
    pub id: IdpId,
    pub tenant_id: TenantId,
    pub org_id: Option<OrgId>,
    pub kind: String,
    pub name: String,
    pub config: IdpConfig,
    pub email_domains: Vec<String>,
    pub enabled: bool,
    pub client_secret_sealed: Option<Vec<u8>>,
}

type IdpRow = (String, String, Option<String>, String, String, Value, Vec<String>, bool, Option<Vec<u8>>);
pub const IDP_COLS: &str = "id, tenant_id, org_id, kind, name, config, email_domains, enabled, client_secret_sealed";

pub fn idp_from_row(r: IdpRow) -> Result<Idp, ApiError> {
    Ok(Idp {
        id: r.0.parse().or_internal("bad idp id")?,
        tenant_id: r.1.parse().or_internal("bad tenant id")?,
        org_id: r.2.as_deref().map(str::parse).transpose().or_internal("bad org id")?,
        kind: r.3,
        name: r.4,
        config: serde_json::from_value(r.5).internal_ctx("idp config")?,
        email_domains: r.6,
        enabled: r.7,
        client_secret_sealed: r.8,
    })
}

pub fn secret_context(id: IdpId) -> String {
    format!("idp_secret:{id}")
}

pub async fn get_idp(s: &AppState, tenant_id: TenantId, id: IdpId) -> Result<Idp, ApiError> {
    let r: IdpRow = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {IDP_COLS} FROM identity_providers WHERE id = $1 AND tenant_id = $2")))
        .bind(id.to_string())
        .bind(tenant_id.to_string())
        .fetch_optional(&s.db)
        .await?
        .ok_or_else(|| ApiError::not_found("identity provider not found"))?;
    idp_from_row(r)
}

pub fn info(i: &Idp) -> IdpInfo {
    let label = i.config.button_label.clone().unwrap_or_else(|| format!("Continue with {}", i.name));
    IdpInfo { id: i.id, kind: i.kind.clone(), name: i.name.clone(), label, org_id: i.org_id.map(|o| o.to_string()), email_domains: i.email_domains.clone() }
}

/// IdPs offered on this login: enabled tenant-wide IdPs plus those of the
/// org (and its ancestors). `only` restricts to a policy's allowed IdPs.
pub async fn offered(s: &AppState, t: &Tenancy, org: Option<OrgId>, only: Option<&[IdpId]>) -> Result<Vec<IdpInfo>, ApiError> {
    let rows: Vec<IdpRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {IDP_COLS} FROM identity_providers i
          WHERE i.tenant_id = $1 AND i.enabled
            AND (i.org_id IS NULL OR i.org_id IN (SELECT unnest(o.ancestors || o.id) FROM orgs o WHERE o.id = $2))
          ORDER BY i.created_at"
    )))
    .bind(t.tenant_id.to_string())
    .bind(org.map(|o| o.to_string()))
    .fetch_all(&s.db)
    .await?;
    let mut out = Vec::new();
    for r in rows {
        let i = idp_from_row(r)?;
        // Directories are used by the password step, not as buttons.
        if i.kind != "ldap" && only.is_none_or(|ids| ids.contains(&i.id)) {
            out.push(info(&i));
        }
    }
    Ok(out)
}

/// The LDAP directories offered on this login (tenant-wide, or of the org
/// and its ancestors), oldest first.
pub async fn directories(s: &AppState, t: &Tenancy, org: Option<OrgId>) -> Result<Vec<Idp>, ApiError> {
    let rows: Vec<IdpRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {IDP_COLS} FROM identity_providers i
          WHERE i.tenant_id = $1 AND i.enabled AND i.kind = 'ldap'
            AND (i.org_id IS NULL OR i.org_id IN (SELECT unnest(o.ancestors || o.id) FROM orgs o WHERE o.id = $2))
          ORDER BY i.created_at"
    )))
    .bind(t.tenant_id.to_string())
    .bind(org.map(|o| o.to_string()))
    .fetch_all(&s.db)
    .await?;
    rows.into_iter().map(idp_from_row).collect()
}

/// The provider's client secret, opened.
pub fn client_secret(s: &AppState, idp: &Idp) -> Result<Option<String>, ApiError> {
    match &idp.client_secret_sealed {
        Some(sealed) => Ok(Some(String::from_utf8(s.sealer.open(&secret_context(idp.id), sealed).internal()?).internal()?)),
        None => Ok(None),
    }
}

/// The issuer of a well-known OpenID Connect provider: the configured one,
/// or the preset's with the provider's domain filled in.
fn social_issuer(p: &social::Preset, template: &str, cfg: &IdpConfig) -> Result<String, ApiError> {
    if let Some(i) = &cfg.issuer {
        return Ok(i.clone());
    }
    if template.is_empty() {
        return Err(ApiError::bad_request(format!("{} providers need an issuer", p.kind)));
    }
    if template.contains("{domain}") {
        let d = cfg.domain.as_deref().filter(|d| social::is_host(d));
        let d = d.ok_or_else(|| ApiError::bad_request(format!("{} providers need a domain (host name) or an issuer", p.kind)))?;
        return Ok(template.replace("{domain}", d));
    }
    Ok(template.to_owned())
}

fn preset(kind: &str, cfg: &IdpConfig) -> Result<(Option<String>, Vec<String>), ApiError> {
    let std = || vec!["openid".to_owned(), "email".to_owned(), "profile".to_owned()];
    if let Some(p) = social::get(kind) {
        let scopes = p.scopes.iter().map(|s| (*s).to_owned()).collect();
        return Ok(match p.protocol {
            social::Protocol::Oidc { issuer } => (Some(social_issuer(p, issuer, cfg)?), scopes),
            social::Protocol::OAuth2 { .. } => (None, scopes),
        });
    }
    Ok(match kind {
        "microsoft" => {
            // `issuer` points at a national cloud (login.microsoftonline.us, …).
            let tenant = cfg.microsoft_tenant.clone().unwrap_or_else(|| "common".into());
            let base = cfg.issuer.as_deref().unwrap_or("https://login.microsoftonline.com");
            (Some(format!("{}/{tenant}/v2.0", base.trim_end_matches('/'))), std())
        }
        "oidc" => (Some(cfg.issuer.clone().ok_or_else(|| ApiError::bad_request("oidc providers need an issuer"))?), std()),
        "apple" => (Some(cfg.issuer.clone().unwrap_or_else(|| APPLE_ISSUER.into())), vec!["openid".into(), "email".into(), "name".into()]),
        // oauth2 has no discovery; prepare_config has already refused
        // unknown kinds.
        _ => (None, vec![]),
    })
}

async fn fetch_json(s: &AppState, url: &str) -> Result<Value, ApiError> {
    crate::outbound::check_url(&s.config, url).await?;
    let r = s
        .http
        .get(url)
        .header("accept", "application/json")
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| ApiError::new(axum::http::StatusCode::BAD_GATEWAY, "idp_unavailable", e.to_string()))?;
    r.json().await.map_err(|e| ApiError::new(axum::http::StatusCode::BAD_GATEWAY, "idp_unavailable", e.to_string()))
}

/// `fetch_json` through the IdP metadata cache (discovery and JWKS).
async fn fetch_json_cached(s: &AppState, url: &str, reload: bool) -> Result<Value, ApiError> {
    if !reload && let Some(v) = s.caches.idp.get(&url.to_owned()) {
        return Ok(v);
    }
    let v = fetch_json(s, url).await?;
    s.caches.idp.insert(url.to_owned(), v.clone());
    Ok(v)
}

async fn endpoints(s: &AppState, idp: &Idp) -> Result<Endpoints, ApiError> {
    let cfg = &idp.config;
    let (issuer, default_scopes) = preset(&idp.kind, cfg)?;
    let scopes = if cfg.scopes.is_empty() { default_scopes } else { cfg.scopes.clone() };
    if let Some(social::Preset { protocol: social::Protocol::OAuth2 { authorization, token, userinfo, .. }, .. }) = social::get(&idp.kind) {
        // Configured endpoints win: GitHub Enterprise Server, sandboxes, …
        let or = |o: &Option<String>, d: &str| o.clone().unwrap_or_else(|| d.into());
        return Ok(Endpoints {
            issuer: None,
            authorization: or(&cfg.authorization_endpoint, authorization),
            token: or(&cfg.token_endpoint, token),
            userinfo: Some(or(&cfg.userinfo_endpoint, userinfo)),
            jwks: None,
            scopes,
            oidc: false,
        });
    }
    match issuer {
        Some(iss) => {
            let d = fetch_json_cached(s, &format!("{}/.well-known/openid-configuration", iss.trim_end_matches('/')), false).await?;
            let get = |k: &str, o: &Option<String>| o.clone().or_else(|| d.get(k).and_then(Value::as_str).map(str::to_owned));
            Ok(Endpoints {
                issuer: d.get("issuer").and_then(Value::as_str).map(str::to_owned).or(Some(iss)),
                authorization: get("authorization_endpoint", &cfg.authorization_endpoint)
                    .ok_or_else(|| ApiError::bad_request("IdP has no authorization endpoint"))?,
                token: get("token_endpoint", &cfg.token_endpoint).ok_or_else(|| ApiError::bad_request("IdP has no token endpoint"))?,
                userinfo: get("userinfo_endpoint", &cfg.userinfo_endpoint),
                jwks: get("jwks_uri", &cfg.jwks_uri),
                scopes,
                oidc: true,
            })
        }
        None => Ok(Endpoints {
            issuer: None,
            authorization: cfg.authorization_endpoint.clone().ok_or_else(|| ApiError::bad_request("oauth2 providers need authorization_endpoint"))?,
            token: cfg.token_endpoint.clone().ok_or_else(|| ApiError::bad_request("oauth2 providers need token_endpoint"))?,
            userinfo: Some(cfg.userinfo_endpoint.clone().ok_or_else(|| ApiError::bad_request("oauth2 providers need userinfo_endpoint"))?),
            jwks: None,
            scopes,
            oidc: false,
        }),
    }
}

fn is_https(u: &str) -> bool {
    url::Url::parse(u).is_ok_and(|p| p.scheme() == "https" || (p.scheme() == "http" && matches!(p.host_str(), Some("localhost" | "127.0.0.1"))))
}

/// Applies SAML metadata (if given), then validates an IdP configuration
/// (kind, required fields, URLs, certificates).
pub fn prepare_config(kind: &str, cfg: &mut IdpConfig) -> Result<(), ApiError> {
    if !kinds().contains(&kind) {
        return Err(ApiError::bad_request(format!("kind must be one of {:?}", kinds())));
    }
    if kind == "ldap" {
        cfg.saml_metadata = None;
        return super::ldap::check_config(cfg);
    }
    if kind == "saml" {
        if let Some(xml) = cfg.saml_metadata.take() {
            let md = saml::parse_idp_metadata(&xml).map_err(|e| ApiError::bad_request(e.to_string()))?;
            cfg.saml_entity_id = Some(md.entity_id);
            cfg.saml_sso_url = Some(md.sso_url);
            cfg.saml_certificates = md.certificates;
            cfg.saml_slo_url = md.slo_url;
            cfg.saml_slo_response_url = md.slo_response_url;
        }
        for u in [&cfg.saml_slo_url, &cfg.saml_slo_response_url].into_iter().flatten() {
            if !is_https(u) {
                return Err(ApiError::bad_request("saml_slo_url and saml_slo_response_url must be https URLs"));
            }
        }
        let entity = cfg.saml_entity_id.as_deref().unwrap_or_default().trim();
        if entity.is_empty() || entity.len() > 1024 {
            return Err(ApiError::bad_request("saml providers need saml_entity_id (or saml_metadata)"));
        }
        let sso = cfg.saml_sso_url.as_deref().unwrap_or_default();
        if !is_https(sso) {
            return Err(ApiError::bad_request("saml_sso_url must be an https URL"));
        }
        if cfg.saml_certificates.is_empty() || cfg.saml_certificates.len() > 5 {
            return Err(ApiError::bad_request("saml providers need 1-5 saml_certificates"));
        }
        for c in &cfg.saml_certificates {
            saml::key_from_certificate(c).map_err(|e| ApiError::bad_request(e.to_string()))?;
        }
        return Ok(());
    }
    cfg.saml_metadata = None;
    if cfg.client_id.trim().is_empty() {
        return Err(ApiError::bad_request("client_id is required"));
    }
    if cfg.domain.as_deref().is_some_and(|d| !social::is_host(d)) {
        return Err(ApiError::bad_request("domain must be a host name, e.g. example.okta.com"));
    }
    preset(kind, cfg)?;
    if kind == "apple" {
        for (v, name) in [(&cfg.apple_team_id, "apple_team_id"), (&cfg.apple_key_id, "apple_key_id")] {
            let ok = v.as_deref().is_some_and(|x| !x.is_empty() && x.len() <= 32 && x.chars().all(|c| c.is_ascii_alphanumeric()));
            if !ok {
                return Err(ApiError::bad_request(format!("apple providers need {name}")));
            }
        }
    }
    if kind == "oauth2" && (cfg.authorization_endpoint.is_none() || cfg.token_endpoint.is_none() || cfg.userinfo_endpoint.is_none()) {
        return Err(ApiError::bad_request("oauth2 providers need authorization_endpoint, token_endpoint and userinfo_endpoint"));
    }
    for u in [&cfg.issuer, &cfg.authorization_endpoint, &cfg.token_endpoint, &cfg.userinfo_endpoint, &cfg.jwks_uri].into_iter().flatten() {
        if !is_https(u) {
            return Err(ApiError::bad_request(format!("{u:?} must be an https URL")));
        }
    }
    Ok(())
}

fn pkce_pair() -> (String, String) {
    let verifier = random_token();
    let challenge = oauthz_oidc::pkce::s256(&verifier);
    (verifier, challenge)
}

/// Redirects the browser to the IdP.
pub async fn start(State(s): State<AppState>, t: Tenancy, headers: HeaderMap, Path((id, idp_id)): Path<(String, String)>) -> Response {
    let reply = Reply::Form;
    let r = async {
        let ctx = load(&s, &t, &headers, &id).await?;
        let idp_id: IdpId = idp_id.parse().map_err(|_| ApiError::not_found("identity provider not found"))?;
        let allowed = offered(&s, &t, ctx.target.org_id(), None).await?;
        if !allowed.iter().any(|i| i.id == idp_id) {
            return Err(ApiError::not_found("identity provider not available here"));
        }
        let idp = get_idp(&s, t.tenant_id, idp_id).await?;
        if idp.kind == "saml" {
            return saml_start(&s, &t, &ctx, &idp).await;
        }
        let ep = endpoints(&s, &idp).await?;
        let state = random_token();
        let nonce = random_token();
        let (verifier, challenge) = pkce_pair();
        let redirect_uri = s.config.routes.public_url(&t.issuer, "/login/callback");
        sqlx::query(
            "INSERT INTO federation_states (state_hash, tenant_id, flow_id, idp_id, nonce, pkce_verifier, redirect_uri, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, now() + make_interval(secs => $8))",
        )
        .bind(hash(&state).as_slice())
        .bind(t.tenant_id.to_string())
        .bind(ctx.flow.id.to_string())
        .bind(idp.id.to_string())
        .bind(&nonce)
        .bind(&verifier)
        .bind(&redirect_uri)
        .bind(STATE_TTL_SECS as f64)
        .execute(&s.db)
        .await?;
        let mut u = url::Url::parse(&ep.authorization).map_err(|e| ApiError::bad_request(e.to_string()))?;
        {
            let mut q = u.query_pairs_mut();
            q.append_pair("response_type", "code")
                .append_pair("client_id", &idp.config.client_id)
                .append_pair("redirect_uri", &redirect_uri)
                .append_pair("scope", &ep.scopes.join(" "))
                .append_pair("state", &state)
                .append_pair("code_challenge", &challenge)
                .append_pair("code_challenge_method", "S256");
            for (k, v) in social::get(&idp.kind).map_or(&[][..], |p| p.params) {
                q.append_pair(k, v);
            }
            if ep.oidc {
                q.append_pair("nonce", &nonce);
            }
            if idp.kind == "apple" {
                // Apple requires form_post when name or email is requested.
                q.append_pair("response_mode", "form_post");
            }
            if let Some(hint) = ctx.user.as_ref().and_then(|u| u.email.clone()) {
                q.append_pair("login_hint", &hint);
            }
        }
        Ok::<_, ApiError>(u.to_string())
    }
    .await;
    match r {
        Ok(url) => Redirect::to(&url).into_response(),
        Err(e) => reply.error(&s, &id, e),
    }
}

#[derive(Deserialize, Serialize)]
pub struct CallbackQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_description: Option<String>,
    /// Apple: the user's name (JSON), sent on the first sign-in only.
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<String>,
}

/// `response_mode=form_post` (Apple): the IdP POSTs the result cross-site,
/// which carries no `SameSite=Lax` flow cookie, so it is passed on to the
/// callback as a top-level GET, which does. The code is single use and
/// PKCE-bound, so it may travel in the URL.
pub async fn callback_form_post(State(s): State<AppState>, Form(f): Form<CallbackQuery>) -> Response {
    let mut f = f;
    f.user = f.user.filter(|u| u.len() <= 2048);
    // A struct of optional strings always serializes.
    let q = serde_urlencoded::to_string(&f).unwrap_or_default();
    Redirect::to(&s.config.routes.public(&format!("/login/callback?{q}"))).into_response()
}

/// Apple sends the user's name only once, outside the ID token, in the
/// `user` form field (unsigned: used for the profile name only).
fn apple_name(ext: &mut External, user: Option<&str>) {
    let Some(v) = user.and_then(|u| serde_json::from_str::<Value>(u).ok()) else { return };
    let part =
        |k: &str| v.get("name").and_then(|n| n.get(k)).and_then(Value::as_str).map(str::trim).filter(|x| !x.is_empty() && x.len() <= 200).map(str::to_owned);
    ext.given_name = ext.given_name.take().or_else(|| part("firstName"));
    ext.family_name = ext.family_name.take().or_else(|| part("lastName"));
    if ext.name.is_none() {
        let full = [ext.given_name.clone(), ext.family_name.clone()].into_iter().flatten().collect::<Vec<_>>().join(" ");
        ext.name = (!full.is_empty()).then_some(full);
    }
}

const APPLE_ISSUER: &str = "https://appleid.apple.com";

/// Apple's client secret: an ES256 JWT signed with the provider's `.p8`
/// key (the stored client secret), valid for five minutes.
fn apple_client_secret(idp: &Idp, p8: &str, audience: &str) -> Result<String, ApiError> {
    use base64::engine::general_purpose::STANDARD;
    let body: String = p8.lines().filter(|l| !l.starts_with("-----")).flat_map(|l| l.chars()).filter(|c| !c.is_whitespace()).collect();
    let der = STANDARD.decode(body).map_err(|_| ApiError::bad_request("the Apple key (client secret) is not a PEM .p8 key"))?;
    let mut key = oauthz_oidc::SigningKey::from_pkcs8(oauthz_oidc::Alg::ES256, der)
        .map_err(|_| ApiError::bad_request("the Apple key (client secret) is not a P-256 key"))?;
    key.kid = idp.config.apple_key_id.clone().unwrap_or_default();
    let iat = now().unix_timestamp();
    let claims = json!({"iss": idp.config.apple_team_id, "iat": iat, "exp": iat + 300, "aud": audience, "sub": idp.config.client_id});
    oauthz_oidc::jwt::encode(&key, "JWT", &claims).internal()
}

/// Checks that an Apple provider's client secret is a usable `.p8` key.
pub fn check_apple_key(p8: &str) -> Result<(), ApiError> {
    let probe = Idp {
        id: IdpId::generate(),
        tenant_id: TenantId::generate(),
        org_id: None,
        kind: "apple".into(),
        name: String::new(),
        config: IdpConfig::default(),
        email_domains: vec![],
        enabled: true,
        client_secret_sealed: None,
    };
    apple_client_secret(&probe, p8, APPLE_ISSUER).map(|_| ())
}

/// Normalized identity asserted by the IdP.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct External {
    pub sub: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub name: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub picture: Option<String>,
    pub username: Option<String>,
    pub raw: Value,
}

/// The claim `k`: a key, or else a path of keys and array indexes
/// (`picture.data.url`, `images.0.url`).
fn claim<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    if k.is_empty() {
        return None;
    }
    v.get(k).or_else(|| {
        k.split('.').try_fold(v, |v, part| match v {
            Value::Array(a) => a.get(part.parse::<usize>().ok()?),
            _ => v.get(part),
        })
    })
}

fn claim_str(v: &Value, k: &str) -> Option<String> {
    match claim(v, k)? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn map_claims(v: &Value, m: &ClaimMapping) -> External {
    External {
        sub: claim_str(v, &m.sub).unwrap_or_default(),
        email: claim_str(v, &m.email),
        email_verified: match claim(v, &m.email_verified) {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => s == "true",
            Some(Value::Number(n)) => n.as_u64() == Some(1),
            _ => false,
        },
        name: claim_str(v, &m.name),
        given_name: claim_str(v, &m.given_name),
        family_name: claim_str(v, &m.family_name),
        picture: claim_str(v, &m.picture),
        username: claim_str(v, &m.username),
        raw: v.clone(),
    }
}

impl From<social::Claims> for ClaimMapping {
    fn from(c: social::Claims) -> Self {
        Self {
            sub: c.sub.into(),
            email: c.email.into(),
            email_verified: c.email_verified.into(),
            name: c.name.into(),
            given_name: c.given_name.into(),
            family_name: c.family_name.into(),
            picture: c.picture.into(),
            username: c.username.into(),
        }
    }
}

async fn exchange(s: &AppState, idp: &Idp, ep: &Endpoints, code: &str, verifier: &str, redirect_uri: &str, nonce: &str) -> Result<External, ApiError> {
    let secret = client_secret(s, idp)?;
    let preset = social::get(&idp.kind);
    let basic = preset.is_some_and(|p| p.auth == social::ClientAuth::Basic);
    let mut form = vec![
        ("grant_type", "authorization_code".to_owned()),
        ("code", code.to_owned()),
        ("redirect_uri", redirect_uri.to_owned()),
        ("client_id", idp.config.client_id.clone()),
        ("code_verifier", verifier.to_owned()),
    ];
    if idp.kind == "apple" {
        let p8 = secret.as_deref().ok_or_else(|| ApiError::bad_request("the Apple provider has no key (client secret)"))?;
        // Discovery always sets the issuer of an OpenID Connect provider.
        let aud = ep.issuer.as_deref().unwrap_or(APPLE_ISSUER);
        form.push(("client_secret", apple_client_secret(idp, p8, aud)?));
    } else if let Some(sec) = secret.as_ref().filter(|_| !basic) {
        form.push(("client_secret", sec.clone()));
    }
    crate::outbound::check_url(&s.config, &ep.token).await?;
    let gateway = |e: String| ApiError::new(axum::http::StatusCode::BAD_GATEWAY, "idp_error", e);
    let mut req = s.http.post(&ep.token).header("accept", "application/json").timeout(std::time::Duration::from_secs(10)).form(&form);
    if basic {
        req = req.basic_auth(&idp.config.client_id, secret.as_deref());
    }
    let tok: Value = req.send().await.map_err(|e| gateway(e.to_string()))?.json().await.map_err(|e| gateway(e.to_string()))?;
    if let Some(err) = tok.get("error").and_then(Value::as_str) {
        return Err(gateway(format!("token endpoint: {err}")));
    }
    let access = tok.get("access_token").and_then(Value::as_str).map(str::to_owned);

    let mut ext = if ep.oidc {
        let idt = tok.get("id_token").and_then(Value::as_str).ok_or_else(|| gateway("no id_token in response".into()))?;
        let jwks_uri = ep.jwks.clone().ok_or_else(|| gateway("IdP publishes no jwks_uri".into()))?;
        let jwks = fetch_json_cached(s, &jwks_uri, false).await?;
        let mut keys = jwks.get("keys").and_then(Value::as_array).cloned().unwrap_or_default();
        let mut issuer = ep.issuer.clone().unwrap_or_default();
        if issuer.contains("{tenantid}") {
            // Microsoft multi-tenant: the issuer names the user's directory.
            let tid = idt
                .split('.')
                .nth(1)
                .and_then(|p| B64.decode(p).ok())
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                .and_then(|c| c.get("tid").and_then(Value::as_str).map(str::to_owned))
                .ok_or_else(|| gateway("id_token without tid".into()))?;
            issuer = issuer.replace("{tenantid}", &tid);
        }
        let validation = oauthz_oidc::jwt::Validation { issuer: &issuer, typ: None, now: now().unix_timestamp(), leeway: 60 };
        let claims = match oauthz_oidc::jwt::verify(idt, &keys, &validation) {
            // The provider rotated its keys since they were cached.
            Err(oauthz_oidc::jwt::JwtError::UnknownKey) => {
                keys = fetch_json_cached(s, &jwks_uri, true).await?.get("keys").and_then(Value::as_array).cloned().unwrap_or_default();
                oauthz_oidc::jwt::verify(idt, &keys, &validation)
            }
            other => other,
        }
        .map_err(|e| gateway(format!("id_token: {e}")))?;
        let aud_ok = match claims.get("aud") {
            Some(Value::String(a)) => *a == idp.config.client_id,
            Some(Value::Array(a)) => {
                a.iter().any(|x| x.as_str() == Some(&idp.config.client_id))
                    && (a.len() == 1 || claims.get("azp").and_then(Value::as_str) == Some(&idp.config.client_id))
            }
            _ => false,
        };
        if !aud_ok {
            return Err(gateway("id_token audience mismatch".into()));
        }
        if claims.get("nonce").and_then(Value::as_str) != Some(nonce) {
            return Err(gateway("id_token nonce mismatch".into()));
        }
        let mut ext = map_claims(&claims, &ClaimMapping::default());
        // Fill gaps (some IdPs keep email in userinfo only).
        if ext.email.is_none()
            && let (Some(ui), Some(at)) = (&ep.userinfo, &access)
            && let Ok(v) = get_with_token(s, ui, at).await
            && claim_str(&v, "sub").as_deref() == Some(ext.sub.as_str())
        {
            ext.email = claim_str(&v, "email");
            ext.email_verified = v.get("email_verified").and_then(Value::as_bool).unwrap_or(false);
        }
        ext
    } else {
        let at = access.ok_or_else(|| gateway("no access_token in response".into()))?;
        // `endpoints` always gives OAuth 2.0 providers a userinfo endpoint;
        // were it missing, the empty URL would be refused as invalid.
        let ui = ep.userinfo.as_deref().unwrap_or_default();
        let v = get_with_token(s, ui, &at).await?;
        match preset.map(|p| p.protocol) {
            Some(social::Protocol::OAuth2 { claims, emails, .. }) => {
                let mut ext = map_claims(&v, &claims.into());
                // The primary address from the provider's list of addresses.
                if ext.email.is_none()
                    && let Some(e) = emails
                    && let Some(url) = child_url(ui, "emails")
                    && let Ok(list) = get_with_token(s, url.as_str(), &at).await
                    && let Some(Value::Array(items)) = if e.list.is_empty() { Some(&list) } else { claim(&list, e.list) }
                    && let Some(p) = items.iter().find(|x| x.get(e.primary).and_then(Value::as_bool) == Some(true))
                {
                    ext.email = claim_str(p, e.address);
                    ext.email_verified = p.get(e.verified).and_then(Value::as_bool) == Some(true);
                }
                ext
            }
            _ => map_claims(&v, &idp.config.claim_mapping),
        }
    };
    if ext.sub.is_empty() {
        return Err(gateway("IdP did not return a subject".into()));
    }
    // Some providers only release addresses they have verified, without
    // saying so (Facebook, Amazon): the tenant can vouch for them.
    ext.email_verified |= idp.config.trust_email && ext.email.is_some();
    ext.email = ext.email.map(|e| e.to_ascii_lowercase());
    Ok(ext)
}

/// `base` with one more path segment, kept before any query string.
fn child_url(base: &str, segment: &str) -> Option<url::Url> {
    let mut u = url::Url::parse(base).ok()?;
    u.path_segments_mut().ok()?.pop_if_empty().push(segment);
    Some(u)
}

async fn get_with_token(s: &AppState, url: &str, token: &str) -> Result<Value, ApiError> {
    crate::outbound::check_url(&s.config, url).await?;
    s.http
        .get(url)
        .bearer_auth(token)
        .header("accept", "application/json")
        .header("user-agent", "oauthz")
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| ApiError::new(axum::http::StatusCode::BAD_GATEWAY, "idp_error", e.to_string()))?
        .json()
        .await
        .map_err(|e| ApiError::new(axum::http::StatusCode::BAD_GATEWAY, "idp_error", e.to_string()))
}

/// Finds or provisions the local user for an external identity.
async fn resolve_user(
    s: &AppState,
    t: &Tenancy,
    idp: &Idp,
    ext: &External,
    flow_user: Option<&User>,
    meta: &oauthz_store::RequestMeta,
) -> Result<User, ApiError> {
    let linked: Option<(String,)> = sqlx::query_as("SELECT user_id FROM user_identities WHERE idp_id = $1 AND external_sub = $2")
        .bind(idp.id.to_string())
        .bind(&ext.sub)
        .fetch_optional(&s.db)
        .await?;
    if let Some((uid,)) = linked {
        let user = oauthz_store::users::get(&s.db, t.tenant_id, uid.parse().or_internal("bad user id")?).await?;
        if flow_user.is_some_and(|f| f.id != user.id) {
            return Err(ApiError::forbidden("this external account is linked to a different user"));
        }
        sqlx::query("UPDATE user_identities SET claims = $3 WHERE idp_id = $1 AND external_sub = $2")
            .bind(idp.id.to_string())
            .bind(&ext.sub)
            .bind(&ext.raw)
            .execute(&s.db)
            .await?;
        return Ok(user);
    }
    // Not linked yet: the step-up user, a verified-email match, or JIT.
    let target = match flow_user {
        Some(u) => Some(u.clone()),
        // Only accounts whose own email is verified: an unverified address
        // may have been registered by someone else (pre-hijacking).
        None if idp.config.link_by_email && ext.email_verified => match &ext.email {
            Some(e) => oauthz_store::users::find_by_login(&s.db, t.tenant_id, e)
                .await?
                .filter(|u| u.email_verified && u.email.as_deref().is_some_and(|x| x.eq_ignore_ascii_case(e))),
            None => None,
        },
        None => None,
    };
    if let Some(u) = &target {
        org_idp_may_sign_in(s, t, idp, u).await?;
    }
    let actor_meta = meta.clone();
    let audit = |uid: Option<oauthz_zid::Zid>| AuditCtx {
        tenant_id: t.tenant_id,
        actor: Actor { kind: if uid.is_some() { ActorKind::User } else { ActorKind::System }, id: uid, cred_id: None, impersonator: None },
        meta: actor_meta.clone(),
    };
    let user = match target {
        Some(u) => u,
        None if idp.config.jit_users => {
            let mut tx = AuditedTx::begin(&s.db, audit(None)).await?;
            let username = ext.username.clone().filter(|u| !u.contains('@') && !u.contains(char::is_whitespace));
            // Avoid username collisions: fall back to email-only accounts.
            let username = match &username {
                Some(un) if oauthz_store::users::find_by_login(&s.db, t.tenant_id, un).await?.is_some() => None,
                _ => username,
            };
            // Neither a free username nor an email: derive a unique one.
            let username = match (&username, &ext.email) {
                (None, None) => Some(format!("{}_{}", idp.kind, ext.sub.chars().filter(|c| c.is_ascii_alphanumeric()).take(64).collect::<String>())),
                _ => username,
            };
            // Any account holding this address, verified or not, blocks JIT:
            // the owner must sign in and link the provider themselves.
            let email_taken = match &ext.email {
                Some(e) => oauthz_store::users::email_in_use(&s.db, t.tenant_id, e).await?,
                None => false,
            };
            if email_taken {
                return Err(ApiError::new(
                    axum::http::StatusCode::CONFLICT,
                    "account_exists",
                    "an account with this email already exists; sign in with it first to link this provider",
                ));
            }
            let new = oauthz_store::users::NewUser {
                username: username.clone(),
                email: ext.email.clone(),
                email_verified: ext.email_verified,
                display_name: ext.name.clone(),
                given_name: ext.given_name.clone(),
                family_name: ext.family_name.clone(),
                ..Default::default()
            };
            let user = oauthz_store::users::create(&mut tx, &new, None).await?;
            tx.commit().await?;
            user
        }
        None => return Err(ApiError::forbidden("no account is linked to this external identity")),
    };
    let mut tx = AuditedTx::begin(&s.db, audit(Some(user.id.into()))).await?;
    sqlx::query("INSERT INTO user_identities (tenant_id, idp_id, external_sub, user_id, claims) VALUES ($1, $2, $3, $4, $5)")
        .bind(t.tenant_id.to_string())
        .bind(idp.id.to_string())
        .bind(&ext.sub)
        .bind(user.id.to_string())
        .bind(&ext.raw)
        .execute(tx.conn())
        .await?;
    tx.record(Event::new(EventType::IdentityLinked).resource(user.id).data(json!({"idp_id": idp.id, "kind": idp.kind})));
    tx.commit().await?;
    Ok(user)
}

/// An org's own identity provider is controlled by that org's
/// administrators, so it may only authenticate accounts confined to the
/// org's subtree. Accounts with any access elsewhere (tenant roles, other
/// orgs, platform rights) must sign in another way; otherwise an org admin
/// could point their IdP at any email address and take such accounts over.
async fn org_idp_may_sign_in(s: &AppState, t: &Tenancy, idp: &Idp, user: &User) -> Result<(), ApiError> {
    let Some(org) = idp.org_id else { return Ok(()) };
    let subject = oauthz_authz::ObjectRef::from_zid(user.id);
    if crate::confine::is_platform_principal(s, t.tenant_id, &subject).await?
        || !crate::confine::principal_confined_to_org(s, t.tenant_id, &subject, org).await?
    {
        return Err(ApiError::forbidden(
            "this account has access outside the organization of this identity provider; sign in with your password, a passkey or a tenant-wide provider",
        ));
    }
    Ok(())
}

/// JIT membership: an org whose policy enables it gains users who sign in
/// through one of its (or its ancestors') IdPs.
async fn jit_membership(s: &AppState, t: &Tenancy, idp: &Idp, org: OrgId, user: &User, meta: &oauthz_store::RequestMeta) -> Result<(), ApiError> {
    let policy = crate::oauth::authorize::effective_policy(s, t, org).await?;
    if !policy.jit_provisioning {
        return Ok(());
    }
    let o = oauthz_store::orgs::get(&s.db, t.tenant_id, org).await?;
    let idp_ok = match idp.org_id {
        Some(io) => io == org || o.is_descendant_of(io),
        None => policy.sso_idps.as_ref().is_some_and(|ids| ids.contains(&idp.id)),
    };
    if !idp_ok {
        return Ok(());
    }
    let already = s.authz(t.tenant_id).check(&oauthz_authz::ObjectRef::from_zid(org), "member", &oauthz_authz::ObjectRef::from_zid(user.id).subject()).await?;
    if already {
        return Ok(());
    }
    let audit = AuditCtx { tenant_id: t.tenant_id, actor: Actor::system(), meta: meta.clone() };
    let mut tx = AuditedTx::begin(&s.db, audit).await?;
    oauthz_store::members::add(&mut tx, org, oauthz_domain::Principal::User(user.id), "member", "jit").await?;
    tx.commit().await?;
    Ok(())
}

/// Completes a federated sign-in: domain policy, account resolution,
/// JIT membership and the org-IdP confinement rule.
pub(super) async fn finish(s: &AppState, t: &Tenancy, meta: &oauthz_store::RequestMeta, ctx: &FlowCtx, idp: &Idp, ext: &External) -> Result<(), ApiError> {
    if !idp.email_domains.is_empty() {
        let dom_ok = ext.email_verified
            && ext.email.as_deref().and_then(|e| e.rsplit_once('@')).is_some_and(|(_, d)| idp.email_domains.iter().any(|x| x.eq_ignore_ascii_case(d)));
        if !dom_ok {
            return Err(ApiError::forbidden("your email domain is not allowed for this identity provider"));
        }
    }
    let user = resolve_user(s, t, idp, ext, ctx.user.as_ref(), meta).await?;
    if user.state != UserState::Active {
        return Err(ApiError::forbidden("this account is not active"));
    }
    if let Some(org) = ctx.target.org_id() {
        jit_membership(s, t, idp, org, &user, meta).await?;
    }
    org_idp_may_sign_in(s, t, idp, &user).await?;
    step_done(s, ctx, &user, AuthMethod::Federated, Some(idp.id)).await?;
    Ok(())
}

pub async fn callback(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Query(q): Query<CallbackQuery>) -> Response {
    let Some(state) = q.state.as_deref() else {
        return ApiError::bad_request("missing state").into_response();
    };
    // Single use: consume the state row atomically.
    let row: Result<(String, String, String, String, String), ApiError> = sqlx::query_as(
        "UPDATE federation_states SET consumed_at = now()
          WHERE state_hash = $1 AND tenant_id = $2 AND consumed_at IS NULL AND expires_at > now()
          RETURNING flow_id, idp_id, nonce, pkce_verifier, redirect_uri",
    )
    .bind(hash(state).as_slice())
    .bind(t.tenant_id.to_string())
    .fetch_optional(&s.db)
    .await
    .map_err(ApiError::from)
    .and_then(|r| r.ok_or_else(|| ApiError::bad_request("unknown or expired state; start the sign-in again")));
    let (flow_id, idp_id, nonce, verifier, redirect_uri) = match row {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let reply = Reply::Form;
    let r = async {
        let ctx = load(&s, &t, &headers, &flow_id).await?;
        if let Some(err) = q.error.as_deref() {
            return Err(ApiError::new(
                axum::http::StatusCode::UNAUTHORIZED,
                "idp_error",
                format!("the identity provider returned {err}: {}", q.error_description.as_deref().unwrap_or_default()),
            ));
        }
        let code = q.code.as_deref().ok_or_else(|| ApiError::bad_request("missing code"))?;
        let idp = get_idp(&s, t.tenant_id, idp_id.parse().or_internal("bad idp id")?).await?;
        if !idp.enabled {
            return Err(ApiError::forbidden("identity provider is disabled"));
        }
        let ep = endpoints(&s, &idp).await?;
        let mut ext = exchange(&s, &idp, &ep, code, &verifier, &redirect_uri, &nonce).await?;
        if idp.kind == "apple" {
            apple_name(&mut ext, q.user.as_deref());
        }
        finish(&s, &t, &meta, &ctx, &idp, &ext).await?;
        Ok::<_, ApiError>(())
    }
    .await;
    match r {
        Ok(()) => advance(&s, &t, &flow_id, &headers, &meta, reply, None).await,
        Err(e) => reply.error(&s, &flow_id, e),
    }
}

// ---------------------------------------------------------------------------
// SAML 2.0
// ---------------------------------------------------------------------------
//
// The browser goes to the IdP with an AuthnRequest (HTTP-Redirect binding)
// and a random RelayState, stored hashed like an OIDC `state` together with
// the request ID. The IdP POSTs the response to the tenant's ACS. That
// cross-site POST carries no `SameSite=Lax` cookies, so the ACS verifies
// the response (see `oauthz_authn::saml`), records the assertion ID against
// replay, stores the verified identity on the state row under a second,
// single-use token and redirects to `/login/saml/continue`. That top-level
// GET does carry the flow cookie, so the flow is completed there, bound to
// the browser that started it.

/// This SP's entityID for an IdP, and the tenant's ACS URL.
pub fn saml_sp(s: &AppState, t: &Tenancy, idp: IdpId) -> (String, String) {
    let r = &s.config.routes;
    (r.public_url(&t.issuer, &format!("/login/saml/{idp}")), r.public_url(&t.issuer, "/login/saml/acs"))
}

pub(super) fn saml_err(e: saml::SamlError) -> ApiError {
    match e {
        saml::SamlError::Config(m) => ApiError::new(StatusCode::BAD_GATEWAY, "idp_error", m),
        other => ApiError::new(StatusCode::UNAUTHORIZED, "invalid_saml_response", other.to_string()),
    }
}

async fn saml_start(s: &AppState, t: &Tenancy, ctx: &FlowCtx, idp: &Idp) -> Result<String, ApiError> {
    let sso = idp.config.saml_sso_url.as_deref().ok_or_else(|| ApiError::bad_request("saml_sso_url is not configured"))?;
    let (sp_entity, acs) = saml_sp(s, t, idp.id);
    let relay = random_token();
    let request_id = format!("_{}", random_token());
    sqlx::query(
        "INSERT INTO federation_states (state_hash, tenant_id, flow_id, idp_id, nonce, pkce_verifier, redirect_uri, expires_at)
         VALUES ($1, $2, $3, $4, $5, '', $6, now() + make_interval(secs => $7))",
    )
    .bind(hash(&relay).as_slice())
    .bind(t.tenant_id.to_string())
    .bind(ctx.flow.id.to_string())
    .bind(idp.id.to_string())
    .bind(&request_id)
    .bind(&acs)
    .bind(STATE_TTL_SECS as f64)
    .execute(&s.db)
    .await?;
    let key = super::saml_sp::sp_key(s, t, idp.id).await?;
    let xml = saml::authn_request(&request_id, &sp_entity, &acs, sso, now());
    saml::redirect_url(sso, "SAMLRequest", &xml, Some(&relay), Some(&key)).map_err(saml_err)
}

/// SP metadata for one SAML IdP, to load into the IdP.
pub async fn saml_metadata(State(s): State<AppState>, t: Tenancy, Path(idp_id): Path<String>) -> Response {
    let r = async {
        let id: IdpId = idp_id.parse().map_err(|_| ApiError::not_found("identity provider not found"))?;
        let idp = get_idp(&s, t.tenant_id, id).await?;
        if idp.kind != "saml" {
            return Err(ApiError::not_found("identity provider not found"));
        }
        let (entity, acs) = saml_sp(&s, &t, idp.id);
        let key = super::saml_sp::sp_key(&s, &t, idp.id).await?;
        Ok::<_, ApiError>(saml::sp_metadata(
            &entity,
            &acs,
            Some(&key.certificate_b64()),
            Some(&super::saml_sp::slo_url(&s, &t, idp.id)),
            s.config.tls_policy.strict(),
        ))
    }
    .await;
    match r {
        Ok(xml) => ([(header::CONTENT_TYPE, "application/samlmetadata+xml")], xml).into_response(),
        Err(e) => e.into_response(),
    }
}

#[derive(Deserialize)]
pub struct AcsForm {
    #[serde(rename = "SAMLResponse")]
    saml_response: Option<String>,
    #[serde(rename = "RelayState")]
    relay_state: Option<String>,
}

/// Builds the external identity from a verified assertion. The subject is
/// the NameID unless the claim mapping names an attribute for `sub`.
fn map_saml(a: &saml::Assertion, cfg: &IdpConfig) -> Result<External, ApiError> {
    let m = &cfg.claim_mapping;
    let pick = |names: &[&str]| names.iter().find_map(|n| a.attribute(n).map(str::trim).filter(|v| !v.is_empty()).map(str::to_owned));
    let sub = if m.sub != "sub" {
        pick(&[&m.sub]).ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "invalid_saml_response", format!("the assertion has no {} attribute", m.sub)))?
    } else {
        if a.name_id_format.as_deref() == Some("urn:oasis:names:tc:SAML:2.0:nameid-format:transient") {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_saml_response",
                "the IdP sent a transient NameID; configure a persistent or email NameID, or map sub to a stable attribute",
            ));
        }
        a.name_id.clone()
    };
    if sub.len() > 512 {
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "invalid_saml_response", "subject too long"));
    }
    let email = pick(&[&m.email, "email", "mail", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", "urn:oid:0.9.2342.19200300.100.1.3"])
        .or_else(|| (a.name_id_format.as_deref() == Some(saml::NAMEID_EMAIL)).then(|| a.name_id.clone()))
        .filter(|e| e.contains('@') && e.len() <= 320);
    let attributes: serde_json::Map<String, Value> = a.attributes.iter().map(|(n, v)| (n.clone(), json!(v))).collect();
    Ok(External {
        sub,
        email_verified: cfg.trust_email && email.is_some(),
        email,
        name: pick(&[&m.name, "displayName", "name", "http://schemas.microsoft.com/identity/claims/displayname", "urn:oid:2.16.840.1.113730.3.1.241"]),
        given_name: pick(&[&m.given_name, "givenName", "firstName", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname", "urn:oid:2.5.4.42"]),
        family_name: pick(&[&m.family_name, "sn", "surname", "lastName", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname", "urn:oid:2.5.4.4"]),
        picture: None,
        username: pick(&[&m.username, "uid", "urn:oid:0.9.2342.19200300.100.1.1"]),
        raw: json!({
            "name_id": a.name_id,
            "name_id_format": a.name_id_format,
            "session_index": a.session_index,
            "attributes": attributes,
        }),
    })
}

/// Assertion Consumer Service (HTTP-POST binding).
pub async fn saml_acs(State(s): State<AppState>, t: Tenancy, Form(f): Form<AcsForm>) -> Response {
    let Some(relay) = f.relay_state.as_deref().filter(|r| !r.is_empty()) else {
        return ApiError::bad_request("missing RelayState; IdP-initiated sign-in is not supported, start from the sign-in page").into_response();
    };
    let row: Result<(String, String, String, String), ApiError> = sqlx::query_as(
        "UPDATE federation_states SET consumed_at = now()
          WHERE state_hash = $1 AND tenant_id = $2 AND consumed_at IS NULL AND expires_at > now()
          RETURNING flow_id, idp_id, nonce, redirect_uri",
    )
    .bind(hash(relay).as_slice())
    .bind(t.tenant_id.to_string())
    .fetch_optional(&s.db)
    .await
    .map_err(ApiError::from)
    .and_then(|r| r.ok_or_else(|| ApiError::bad_request("unknown or expired RelayState; start the sign-in again")));
    let (flow_id, idp_id, request_id, acs) = match row {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let r = async {
        let idp = get_idp(&s, t.tenant_id, idp_id.parse().or_internal("bad idp id")?).await?;
        if idp.kind != "saml" {
            return Err(ApiError::bad_request("this sign-in was not started with a SAML identity provider"));
        }
        if !idp.enabled {
            return Err(ApiError::forbidden("identity provider is disabled"));
        }
        let xml = saml::decode_post(f.saml_response.as_deref().unwrap_or_default()).map_err(saml_err)?;
        let keys = idp.config.saml_certificates.iter().map(|c| saml::key_from_certificate(c)).collect::<Result<Vec<_>, _>>().map_err(saml_err)?;
        let (sp_entity, _) = saml_sp(&s, &t, idp.id);
        let sp_key = super::saml_sp::sp_key(&s, &t, idp.id).await?;
        let expect = saml::Expect {
            idp_entity_id: idp.config.saml_entity_id.as_deref().unwrap_or_default(),
            sp_entity_id: &sp_entity,
            acs_url: &acs,
            request_id: &request_id,
            keys: &keys,
            sp_key: Some(&sp_key),
            aes256_only: s.config.tls_policy.strict(),
            now: now(),
        };
        let assertion = saml::validate_response(&xml, &expect).map_err(saml_err)?;
        let jti = hash(&format!("saml:{}:{}", idp.id, assertion.id));
        let expires = assertion.expires_at + time::Duration::seconds(saml::CLOCK_SKEW_SECS);
        if !oauthz_store::oauth::use_jti(&s.db, &jti, expires).await? {
            return Err(ApiError::new(StatusCode::UNAUTHORIZED, "invalid_saml_response", "this assertion was already used"));
        }
        let ext = map_saml(&assertion, &idp.config)?;
        let token = random_token();
        sqlx::query("UPDATE federation_states SET saml_result = $2, continue_hash = $3 WHERE state_hash = $1")
            .bind(hash(relay).as_slice())
            .bind(serde_json::to_value(&ext).internal()?)
            .bind(hash(&token).as_slice())
            .execute(&s.db)
            .await?;
        Ok::<_, ApiError>(token)
    }
    .await;
    match r {
        Ok(token) => Redirect::to(&s.config.routes.public(&format!("/login/saml/continue?c={token}"))).into_response(),
        Err(e) => Reply::Form.error(&s, &flow_id, e),
    }
}

#[derive(Deserialize)]
pub struct ContinueQuery {
    c: Option<String>,
}

/// Completes a SAML sign-in in the browser that started it.
pub async fn saml_continue(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, headers: HeaderMap, Query(q): Query<ContinueQuery>) -> Response {
    let Some(c) = q.c.as_deref() else {
        return ApiError::bad_request("missing c").into_response();
    };
    let row: Result<(String, String, Value), ApiError> = sqlx::query_as::<_, (String, String, Option<Value>)>(
        "UPDATE federation_states SET continue_hash = NULL
          WHERE continue_hash = $1 AND tenant_id = $2 AND expires_at > now()
          RETURNING flow_id, idp_id, saml_result",
    )
    .bind(hash(c).as_slice())
    .bind(t.tenant_id.to_string())
    .fetch_optional(&s.db)
    .await
    .map_err(ApiError::from)
    .and_then(|r| match r {
        Some((flow, idp, Some(result))) => Ok((flow, idp, result)),
        _ => Err(ApiError::bad_request("unknown or expired sign-in; start again")),
    });
    let (flow_id, idp_id, result) = match row {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let reply = Reply::Form;
    let r = async {
        let ctx = load(&s, &t, &headers, &flow_id).await?;
        let idp = get_idp(&s, t.tenant_id, idp_id.parse().or_internal("bad idp id")?).await?;
        if !idp.enabled {
            return Err(ApiError::forbidden("identity provider is disabled"));
        }
        let ext: External = serde_json::from_value(result).internal()?;
        finish(&s, &t, &meta, &ctx, &idp, &ext).await?;
        super::saml_sp::remember_idp_session(&s, &t, &ctx, &idp, &ext.raw).await?;
        Ok::<_, ApiError>(())
    }
    .await;
    match r {
        Ok(()) => advance(&s, &t, &flow_id, &headers, &meta, reply, None).await,
        Err(e) => reply.error(&s, &flow_id, e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every OpenID Connect preset resolves to its issuer; hosted services
    /// need their domain, issuer-only ones an issuer, and a configured
    /// issuer always wins.
    #[test]
    fn social_presets_resolve_their_issuers() {
        let with =
            |domain: Option<&str>, issuer: Option<&str>| IdpConfig { domain: domain.map(Into::into), issuer: issuer.map(Into::into), ..Default::default() };
        for p in social::PRESETS {
            let iss = preset(p.kind, &with(Some("id.example.com"), None)).ok().and_then(|r| r.0);
            assert!(!p.scopes.is_empty() || p.kind == "naver", "{}", p.kind);
            match p.protocol {
                social::Protocol::Oidc { issuer: "" } => {
                    assert!(preset(p.kind, &with(None, None)).unwrap_err().detail.contains("need an issuer"), "{}", p.kind);
                    assert_eq!(preset(p.kind, &with(None, Some("https://sso.example"))).unwrap().0.as_deref(), Some("https://sso.example"));
                }
                social::Protocol::Oidc { issuer } if issuer.contains("{domain}") => {
                    assert!(iss.as_deref().is_some_and(|i| i.starts_with("https://id.example.com")), "{}: {iss:?}", p.kind);
                    assert!(preset(p.kind, &with(None, None)).unwrap_err().detail.contains("need a domain"), "{}", p.kind);
                    assert!(preset(p.kind, &with(Some("a/b"), None)).is_err(), "{}", p.kind);
                }
                social::Protocol::Oidc { issuer } => assert_eq!(iss.as_deref(), Some(issuer), "{}", p.kind),
                social::Protocol::OAuth2 { .. } => assert_eq!(iss, None, "{}", p.kind),
            }
            assert!(kinds().contains(&p.kind));
        }
        assert_eq!(preset("auth0", &with(Some("acme.eu.auth0.com"), None)).unwrap().0.as_deref(), Some("https://acme.eu.auth0.com/"));
        assert_eq!(preset("gitlab", &with(None, Some("https://git.example"))).unwrap().0.as_deref(), Some("https://git.example"));
        assert!(social::get("myspace").is_none());
        for bad in ["", ".example.com", "-x.com", "EXAMPLE.com", "a b", "example.com:8443", &"a".repeat(254)] {
            assert!(!social::is_host(bad), "{bad:?}");
        }
    }

    #[test]
    fn claims_follow_paths() {
        let v = json!({"data": {"id": 7, "tags": ["a", "b"]}, "dotted.key": "exact", "flag": 1, "off": 0});
        assert_eq!(claim_str(&v, "data.id").as_deref(), Some("7"));
        assert_eq!(claim_str(&v, "data.tags.1").as_deref(), Some("b"));
        assert_eq!(claim_str(&v, "dotted.key").as_deref(), Some("exact"), "a key with dots is a key first");
        for missing in ["", "data.tags.x", "data.tags.9", "data.id.more", "nothing"] {
            assert_eq!(claim(&v, missing), None, "{missing:?}");
        }
        let m = |verified: &str| ClaimMapping { email_verified: verified.into(), ..Default::default() };
        assert!(map_claims(&v, &m("flag")).email_verified);
        assert!(!map_claims(&v, &m("off")).email_verified);
        assert!(!map_claims(&v, &m("data")).email_verified);
    }

    fn assertion(name_id: &str, format: Option<&str>, attributes: &[(&str, &str)]) -> saml::Assertion {
        saml::Assertion {
            id: "_a".into(),
            name_id: name_id.into(),
            name_id_format: format.map(str::to_owned),
            session_index: None,
            attributes: attributes.iter().map(|(n, v)| (n.to_string(), vec![v.to_string()])).collect(),
            expires_at: now(),
        }
    }

    #[test]
    fn saml_subjects() {
        let cfg = IdpConfig::default();
        let transient = assertion("t", Some("urn:oasis:names:tc:SAML:2.0:nameid-format:transient"), &[]);
        assert!(map_saml(&transient, &cfg).unwrap_err().detail.contains("transient"));
        assert!(map_saml(&assertion(&"x".repeat(513), None, &[]), &cfg).unwrap_err().detail.contains("too long"));
        // An email NameID is the address when no attribute carries one.
        let e = map_saml(&assertion("Ann@Example.com", Some(saml::NAMEID_EMAIL), &[]), &cfg).unwrap();
        assert_eq!((e.sub.as_str(), e.email.as_deref(), e.email_verified), ("Ann@Example.com", Some("Ann@Example.com"), false));

        // A mapped attribute replaces the (transient) NameID.
        let mut cfg = IdpConfig { trust_email: true, ..Default::default() };
        cfg.claim_mapping.sub = "employeeNumber".into();
        assert!(map_saml(&transient, &cfg).unwrap_err().detail.contains("no employeeNumber"));
        let a = assertion("t", None, &[("employeeNumber", " 42 "), ("mail", "ann@example.com"), ("uid", "ann")]);
        let e = map_saml(&a, &cfg).unwrap();
        assert_eq!((e.sub.as_str(), e.username.as_deref(), e.email_verified), ("42", Some("ann"), true));
    }

    #[test]
    fn child_urls_keep_the_query() {
        let u = |b: &str| child_url(b, "emails").map(String::from);
        assert_eq!(u("https://api.github.com/user").as_deref(), Some("https://api.github.com/user/emails"));
        assert_eq!(u("https://ghe.example/api/v3/user/?x=1").as_deref(), Some("https://ghe.example/api/v3/user/emails?x=1"));
        assert_eq!(u("mailto:a@b.c"), None);
    }

    #[test]
    fn saml_errors() {
        assert_eq!(saml_err(saml::SamlError::Config("no key".into())).status, StatusCode::BAD_GATEWAY);
        assert_eq!(saml_err(saml::SamlError::Invalid("expired".into())).status, StatusCode::UNAUTHORIZED);
    }
}
