//! Token minting: access tokens (RFC 9068 JWT), ID tokens, refresh tokens,
//! with the `pre_access_token` / `pre_id_token` Actions hooks.

use oauthz_domain::token::{SecretKind, generate_secret};
use oauthz_domain::{App, AuthEvent, AuthMethod, User};
use oauthz_oidc::jwt;
use oauthz_oidc::{OAuthError, scope};
use oauthz_store::AuditedTx;
use oauthz_store::oauth::{self as store, Refresh};
use serde_json::{Map, Value, json};
use time::OffsetDateTime;

use super::now;
use crate::signing::{DEFAULT_ALG, signing_key};
use crate::state::AppState;
use crate::tenancy::Tenancy;

/// Claims Actions may never add, change or remove.
pub const PROTECTED_CLAIMS: &[&str] = &[
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "nbf",
    "jti",
    "client_id",
    "scope",
    "tenant_id",
    "org_id",
    "project_id",
    "sid",
    "auth_time",
    "amr",
    "acr",
    "azp",
    "nonce",
    "at_hash",
    "c_hash",
    "cnf",
    "act",
    "authorization_details",
];

/// RFC 8176 authentication method references.
pub fn amr(events: &[AuthEvent]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for e in events {
        let v = match e.method {
            AuthMethod::Password => "pwd",
            AuthMethod::Passkey => "hwk",
            AuthMethod::Totp | AuthMethod::EmailOtp | AuthMethod::MagicLink | AuthMethod::RecoveryCode => "otp",
            AuthMethod::SmsOtp => "sms",
            AuthMethod::Federated => "fed",
        };
        if !out.iter().any(|o| o == v) {
            out.push(v.into());
        }
    }
    if events.iter().any(|e| e.method.is_second_factor()) && events.len() > 1 && !out.iter().any(|o| o == "mfa") {
        out.push("mfa".into());
    }
    out
}

/// What the issued tokens are bound to: a DPoP key (RFC 9449) and the
/// client's TLS certificate (RFC 8705), by thumbprint.
#[derive(Debug, Clone, Copy, Default)]
pub struct Binding<'a> {
    pub jkt: Option<&'a str>,
    pub x5t: Option<&'a str>,
}

pub struct Grant<'a> {
    pub app: &'a App,
    pub grant_type: &'static str,
    /// `None` for client_credentials (the client is the subject).
    pub user: Option<&'a User>,
    pub scopes: Vec<String>,
    pub session_id: Option<String>,
    pub org_id: Option<String>,
    pub project_id: Option<String>,
    pub auth_time: Option<OffsetDateTime>,
    pub amr: Vec<String>,
    pub nonce: Option<String>,
    /// Issue a refresh token in this rotation family.
    pub refresh_family: Option<String>,
    /// RFC 9449: bind the tokens to this DPoP key thumbprint.
    pub dpop_jkt: Option<String>,
    /// RFC 8705: bind the tokens to this certificate thumbprint.
    pub x5t_s256: Option<String>,
    /// RFC 8693: audience of an exchanged token (defaults to the client).
    pub audience: Option<String>,
    /// RFC 8693: the actor of a delegated (exchanged) token.
    pub act: Option<Value>,
    /// The access token expires no later than this (exchanged tokens never
    /// outlive their subject token).
    pub not_after: Option<OffsetDateTime>,
    /// RFC 9396: the details this access token carries.
    pub authorization_details: Vec<Value>,
    /// RFC 9396: the details of the whole grant, kept with the refresh
    /// token (a token request may narrow `authorization_details`).
    pub granted_details: Vec<Value>,
}

pub struct Issued {
    pub body: Value,
    pub access_jti: String,
}

/// Tokens minted for a grant and not yet stored. [`prepare`] does every read
/// and outbound call (signing key, settings, org checks, Actions hooks)
/// without a transaction, so a grant never holds a pooled connection (and
/// the row lock on its code) while it waits for another one or for a hook;
/// [`Prepared::store`] then writes the refresh token and the audit event in
/// the grant's transaction.
pub struct Prepared {
    issued: Issued,
    refresh: Option<([u8; 32], Refresh)>,
    impersonator: Option<oauthz_zid::Zid>,
    event: oauthz_store::Event,
}

impl Prepared {
    pub async fn store(self, tx: &mut AuditedTx, tenant_id: oauthz_zid::TenantId) -> Result<Issued, OAuthError> {
        if let Some((hash, r)) = &self.refresh {
            store::insert_refresh(tx.conn(), tenant_id, hash, r).await.map_err(server_error)?;
        }
        if let Some(actor) = self.impersonator {
            tx.ctx_mut().actor.impersonator = Some(actor);
        }
        tx.record(self.event);
        Ok(self.issued)
    }
}

fn server_error(e: impl std::fmt::Display) -> OAuthError {
    tracing::error!(error = %e, "token issuance failed");
    OAuthError::server_error("internal error")
}

/// Runs a `function:*` Actions hook and merges the returned `claims`
/// (non-protected only) into `claims`.
async fn run_hook(s: &AppState, t: &Tenancy, function: &str, claims: &mut Map<String, Value>, context: Value) -> Result<(), OAuthError> {
    let payload = json!({"function": function, "claims": claims, "context": context});
    let out = crate::actions_runtime::invoke_sync(s, t.tenant_id, &[format!("function:{function}")], payload.clone())
        .await
        .map_err(|e| OAuthError::server_error(format!("action failed: {e}")))?;
    if out == payload {
        return Ok(());
    }
    if let Some(Value::Object(new)) = out.get("claims") {
        // Removal of non-protected claims is allowed; protected ones are kept.
        claims.retain(|k, _| PROTECTED_CLAIMS.contains(&k.as_str()) || new.contains_key(k));
        for (k, v) in new {
            if !PROTECTED_CLAIMS.contains(&k.as_str()) {
                claims.insert(k.clone(), v.clone());
            }
        }
    }
    Ok(())
}

/// Standard claims for a user, filtered by scope.
pub fn user_claims(user: &User, scopes: &[String]) -> Map<String, Value> {
    let mut c = Map::new();
    let mut put = |k: &str, v: Value| {
        if !v.is_null() {
            c.insert(k.into(), v);
        }
    };
    if scope::contains(scopes, "profile") {
        put("name", json!(user.display_name));
        put("given_name", json!(user.given_name));
        put("family_name", json!(user.family_name));
        put("preferred_username", json!(user.username));
        put("picture", json!(user.picture));
        put("locale", json!(user.locale));
    }
    if scope::contains(scopes, "email") && user.email.is_some() {
        put("email", json!(user.email));
        put("email_verified", json!(user.email_verified));
    }
    if scope::contains(scopes, "phone") && user.phone.is_some() {
        put("phone_number", json!(user.phone));
        put("phone_number_verified", json!(user.phone_verified));
    }
    c
}

pub async fn prepare(s: &AppState, t: &Tenancy, g: Grant<'_>) -> Result<Prepared, OAuthError> {
    if g.app.org_id.is_some() {
        let org = g.org_id.as_deref().and_then(|id| id.parse().ok());
        super::authorize::check_org_owner(s, t, g.app, org).await?;
        if t.org_id.is_some() && t.org_id != org {
            super::authorize::check_org_owner(s, t, g.app, t.org_id).await?;
        }
    }
    let key = signing_key(s, t.tenant_id, DEFAULT_ALG).await.map_err(|e| server_error(e.detail))?;
    let iat = now();
    let ttl = oauthz_store::tenants::settings(&s.db, t.tenant_id).await.map_err(|e| server_error(e.to_string()))?;
    let client_id = g.app.id.to_string();
    let sub = g.user.map_or_else(|| client_id.clone(), |u| u.id.to_string());
    let jti = uuid::Uuid::new_v4().to_string();
    let mut access_exp = iat + time::Duration::seconds(ttl.access_token_ttl_secs);
    if let Some(cap) = g.not_after {
        access_exp = access_exp.min(cap);
    }
    // RFC 8693 actor claim: tokens issued through an impersonation session
    // name the real person.
    let act = match (&g.act, &g.session_id) {
        (Some(a), _) => Some(a.clone()),
        (None, Some(sid)) => crate::impersonation::act_claim(s, sid).await,
        (None, None) => None,
    };
    let context = json!({
        "client_id": client_id, "grant_type": g.grant_type, "tenant_id": t.tenant_id, "org_id": g.org_id, "project_id": g.project_id,
        "user": g.user, "act": act, "authorization_details": g.authorization_details,
    });

    // Access token.
    let mut at = Map::new();
    at.insert("iss".into(), json!(t.issuer));
    at.insert("sub".into(), json!(sub));
    at.insert("aud".into(), json!(g.audience.as_deref().unwrap_or(&client_id)));
    at.insert("client_id".into(), json!(client_id));
    at.insert("iat".into(), json!(iat.unix_timestamp()));
    at.insert("exp".into(), json!(access_exp.unix_timestamp()));
    at.insert("jti".into(), json!(jti));
    at.insert("scope".into(), json!(scope::join(&g.scopes)));
    at.insert("tenant_id".into(), json!(t.tenant_id));
    if let Some(o) = &g.org_id {
        at.insert("org_id".into(), json!(o));
    }
    if let Some(project) = &g.project_id {
        at.insert("project_id".into(), json!(project));
    }
    if let Some(sid) = &g.session_id {
        at.insert("sid".into(), json!(sid));
    }
    if let Some(a) = g.auth_time {
        at.insert("auth_time".into(), json!(a.unix_timestamp()));
    }
    if let Some(a) = &act {
        at.insert("act".into(), a.clone());
    }
    let mut cnf = serde_json::Map::new();
    cnf.extend(g.dpop_jkt.as_ref().map(|jkt| ("jkt".to_owned(), json!(jkt))));
    cnf.extend(g.x5t_s256.as_ref().map(|x5t| ("x5t#S256".to_owned(), json!(x5t))));
    if !cnf.is_empty() {
        at.insert("cnf".into(), Value::Object(cnf));
    }
    if !g.authorization_details.is_empty() {
        at.insert("authorization_details".into(), json!(g.authorization_details));
    }
    run_hook(s, t, "pre_access_token", &mut at, context.clone()).await?;
    let access_token = jwt::encode(&key, "at+jwt", &Value::Object(at)).map_err(server_error)?;

    let mut body = json!({
        "access_token": access_token,
        "token_type": if g.dpop_jkt.is_some() { "DPoP" } else { "Bearer" },
        "expires_in": (access_exp - iat).whole_seconds().max(0),
        "scope": scope::join(&g.scopes),
    });
    if !g.authorization_details.is_empty() {
        body["authorization_details"] = json!(g.authorization_details);
    }

    // ID token (OIDC) for users when `openid` was granted.
    if let Some(user) = g.user
        && scope::contains(&g.scopes, "openid")
    {
        let mut it = user_claims(user, &g.scopes);
        it.insert("iss".into(), json!(t.issuer));
        it.insert("sub".into(), json!(sub));
        it.insert("aud".into(), json!(client_id));
        it.insert("azp".into(), json!(client_id));
        it.insert("iat".into(), json!(iat.unix_timestamp()));
        it.insert("exp".into(), json!((iat + time::Duration::seconds(ttl.id_token_ttl_secs)).unix_timestamp()));
        it.insert("at_hash".into(), json!(jwt::half_hash(key.alg, &access_token)));
        it.insert("tenant_id".into(), json!(t.tenant_id));
        if let Some(n) = &g.nonce {
            it.insert("nonce".into(), json!(n));
        }
        it.extend(g.auth_time.map(|a| ("auth_time".to_owned(), json!(a.unix_timestamp()))));
        it.extend((!g.amr.is_empty()).then(|| ("amr".to_owned(), json!(g.amr))));
        it.extend(g.session_id.as_ref().map(|sid| ("sid".to_owned(), json!(sid))));
        if let Some(o) = &g.org_id {
            it.insert("org_id".into(), json!(o));
        }
        if let Some(project) = &g.project_id {
            it.insert("project_id".into(), json!(project));
        }
        if let Some(a) = &act {
            it.insert("act".into(), a.clone());
        }
        run_hook(s, t, "pre_id_token", &mut it, context).await?;
        body["id_token"] = json!(jwt::encode(&key, "JWT", &Value::Object(it)).map_err(server_error)?);
    }

    // Refresh token (rotating).
    let mut refresh = None;
    if let (Some(family), Some(user)) = (&g.refresh_family, g.user)
        && g.app.grant_types.iter().any(|x| x == "refresh_token")
    {
        let rt = generate_secret(SecretKind::Rt);
        refresh = Some((
            rt.hash,
            Refresh {
                family_id: family.clone(),
                app_id: client_id.clone(),
                subject_type: "user".into(),
                subject_id: user.id.to_string(),
                session_id: g.session_id.clone(),
                org_id: g.org_id.clone(),
                project_id: g.project_id.clone(),
                scopes: g.scopes.clone(),
                auth_time: g.auth_time,
                amr: g.amr.clone(),
                used_at: None,
                revoked_at: None,
                expires_at: iat + time::Duration::seconds(ttl.refresh_token_ttl_secs),
                // RFC 9449 §5, RFC 8705 §4: confidential clients
                // authenticate on refresh; public clients' refresh tokens
                // are bound to the key or certificate.
                dpop_jkt: g.dpop_jkt.clone().filter(|_| !oauthz_store::apps::is_confidential(g.app.app_type)),
                x5t_s256: g.x5t_s256.clone().filter(|_| !oauthz_store::apps::is_confidential(g.app.app_type)),
                authorization_details: sqlx::types::Json(g.granted_details.clone()),
            },
        ));
        body["refresh_token"] = json!(rt.plaintext);
    }

    let imp = act.as_ref().and_then(crate::impersonation::impersonation_act);
    let impersonator = imp.and_then(|a| a.get("sub")).and_then(Value::as_str).and_then(|a| a.parse().ok());
    // A delegated token (token exchange with an actor token) names its actor.
    let delegate = act.as_ref().filter(|a| a.get("impersonation_id").is_none()).and_then(|a| a.get("sub").cloned());
    let event = oauthz_store::Event::new(oauthz_store::EventType::TokenIssued).org_opt(g.org_id.as_deref().and_then(|o| o.parse().ok())).data(json!({
        "client_id": client_id, "grant_type": g.grant_type, "subject": sub, "scopes": g.scopes,
        "jti": jti, "refresh_family": g.refresh_family, "session_id": g.session_id,
        "impersonator_id": imp.and_then(|a| a.get("sub").cloned()),
        "actor": delegate, "audience": g.audience,
        "authorization_details_types": g.authorization_details.iter().filter_map(|d| d.get("type")).collect::<Vec<_>>(),
    }));
    Ok(Prepared { issued: Issued { body, access_jti: jti }, refresh, impersonator, event })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(method: AuthMethod) -> AuthEvent {
        AuthEvent { method, idp_id: None, at: OffsetDateTime::UNIX_EPOCH }
    }

    #[test]
    fn amr_names_each_method_once_and_adds_mfa() {
        assert_eq!(amr(&[ev(AuthMethod::Passkey)]), ["hwk"]);
        assert_eq!(amr(&[ev(AuthMethod::Password), ev(AuthMethod::SmsOtp), ev(AuthMethod::SmsOtp)]), ["pwd", "sms", "mfa"]);
        assert_eq!(amr(&[ev(AuthMethod::Federated), ev(AuthMethod::Totp), ev(AuthMethod::EmailOtp)]), ["fed", "otp", "mfa"]);
        assert!(amr(&[]).is_empty());
    }
}
