//! LDAP directories as a sign-in source (`ldap` identity providers).
//!
//! A directory is not a redirect button: when the password step fails
//! locally, the directories offered on the flow are tried with the same
//! login name and password. Each one finds the user's entry (searching
//! with a service account, or anonymously, or binding to a DN template),
//! then binds as that entry with the password. A successful bind is a
//! federated sign-in through that IdP, with the same account resolution,
//! linking, JIT and org-confinement rules as other IdPs.
//!
//! Safety: an empty password is never sent (it would be an
//! unauthenticated bind, which directories accept); the login name is
//! escaped for filters (RFC 4515) and DNs (RFC 4514); exactly one entry
//! must match; connections use LDAPS or StartTLS unless private outbound
//! targets are allowed (development); every operation has a timeout.

use std::time::Duration;

use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use serde_json::{Value, json};

use super::federation::{External, Idp, IdpConfig};
use crate::error::{ApiError, Internal as _};
use crate::state::AppState;

const TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_FILTER: &str = "(|(uid={login})(mail={login}))";
const DEFAULT_ID_ATTRIBUTE: &str = "entryUUID";

/// Escapes a value for an LDAP search filter (RFC 4515).
pub fn escape_filter(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\5c"),
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\0' => out.push_str("\\00"),
            c => out.push(c),
        }
    }
    out
}

/// Escapes a value for an attribute value in a DN (RFC 4514).
pub fn escape_dn(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let n = v.chars().count();
    for (i, c) in v.chars().enumerate() {
        match c {
            ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=' => {
                out.push('\\');
                out.push(c);
            }
            '\0' => out.push_str("\\00"),
            '#' if i == 0 => out.push_str("\\#"),
            ' ' if i == 0 || i + 1 == n => out.push_str("\\ "),
            c => out.push(c),
        }
    }
    out
}

/// Validates an `ldap` provider's settings.
pub fn check_config(cfg: &IdpConfig) -> Result<(), ApiError> {
    let url = cfg.ldap_url.as_deref().ok_or_else(|| ApiError::bad_request("ldap providers need ldap_url"))?;
    let u = url::Url::parse(url).map_err(|_| ApiError::bad_request("ldap_url is not a URL"))?;
    if !matches!(u.scheme(), "ldap" | "ldaps") || u.host_str().is_none() {
        return Err(ApiError::bad_request("ldap_url must be ldap://host or ldaps://host"));
    }
    match (&cfg.ldap_user_dn_template, &cfg.ldap_base_dn) {
        (Some(t), _) if t.contains("{login}") => {}
        (Some(_), _) => return Err(ApiError::bad_request("ldap_user_dn_template must contain {login}")),
        (None, Some(b)) if !b.trim().is_empty() => {}
        _ => return Err(ApiError::bad_request("ldap providers need ldap_base_dn (to search) or ldap_user_dn_template")),
    }
    if let Some(f) = &cfg.ldap_user_filter
        && (!f.contains("{login}") || !f.starts_with('(') || !f.ends_with(')'))
    {
        return Err(ApiError::bad_request("ldap_user_filter must be a parenthesized filter containing {login}"));
    }
    Ok(())
}

async fn check_target(s: &AppState, cfg: &IdpConfig) -> Result<String, ApiError> {
    let url = cfg.ldap_url.clone().unwrap_or_default();
    let u = url::Url::parse(&url).map_err(|_| ApiError::bad_request("ldap_url is not a URL"))?;
    if !s.config.allow_private_outbound {
        if u.scheme() != "ldaps" && !cfg.ldap_start_tls {
            return Err(ApiError::bad_request("LDAP connections must use ldaps:// or StartTLS"));
        }
        let host = u.host_str().unwrap_or_default();
        let port = u.port().unwrap_or(if u.scheme() == "ldaps" { 636 } else { 389 });
        crate::outbound::check_host(&s.config, host, port).await?;
    }
    Ok(url)
}

fn refs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

fn first(e: &SearchEntry, names: &[&str]) -> Option<String> {
    names.iter().find_map(|n| {
        e.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).and_then(|(_, v)| v.first()).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
    })
}

/// The entry and identity of `login` in one directory, if `password` binds
/// as it. `Ok(None)`: no such entry, or a wrong password.
pub async fn authenticate(s: &AppState, idp: &Idp, service_password: Option<&str>, login: &str, password: &str) -> Result<Option<External>, ApiError> {
    let cfg = &idp.config;
    let login = login.trim();
    if password.is_empty() || login.is_empty() || login.len() > 256 {
        return Ok(None);
    }
    let url = check_target(s, cfg).await?;
    let unavailable = |e: ldap3::LdapError| ApiError::new(axum::http::StatusCode::BAD_GATEWAY, "idp_unavailable", format!("LDAP: {e}"));
    let mut settings = LdapConnSettings::new().set_conn_timeout(TIMEOUT).set_starttls(cfg.ldap_start_tls && url.starts_with("ldap://"));
    // Without OAUTHZ_CLIENT_TLS_* ldap3 keeps the system trust store.
    if s.client_tls.is_configured() {
        // Loading the material already built this configuration once.
        settings = settings.set_config(std::sync::Arc::new(s.client_tls.config(None).internal()?));
    }
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &url).await.map_err(unavailable)?;
    ldap3::drive!(conn);
    let id_attr = cfg.ldap_id_attribute.clone().unwrap_or_else(|| DEFAULT_ID_ATTRIBUTE.into());
    let m = &cfg.claim_mapping;
    let pick = |own: &str, oidc_default: &str, ldap: &'static [&'static str]| -> Vec<String> {
        let mut v: Vec<String> = if own != oidc_default { vec![own.to_owned()] } else { vec![] };
        v.extend(ldap.iter().map(|s| (*s).to_owned()));
        v
    };
    let email_attrs = pick(&m.email, "email", &["mail"]);
    let name_attrs = pick(&m.name, "name", &["displayName", "cn"]);
    let given_attrs = pick(&m.given_name, "given_name", &["givenName"]);
    let family_attrs = pick(&m.family_name, "family_name", &["sn"]);
    let user_attrs = pick(&m.username, "preferred_username", &["uid", "sAMAccountName"]);
    let mut attrs: Vec<String> = vec![id_attr.clone()];
    for a in [&email_attrs, &name_attrs, &given_attrs, &family_attrs, &user_attrs] {
        attrs.extend(a.iter().cloned());
    }

    let result = async {
        // 1. Find the entry.
        let (dn, base, scope, filter) = match &cfg.ldap_user_dn_template {
            Some(t) => {
                let dn = t.replace("{login}", &escape_dn(login));
                (Some(dn.clone()), dn, Scope::Base, "(objectClass=*)".to_owned())
            }
            None => {
                if let (Some(bind_dn), Some(pw)) = (&cfg.ldap_bind_dn, service_password) {
                    ldap.with_timeout(TIMEOUT).simple_bind(bind_dn, pw).await?.success()?;
                }
                let f = cfg.ldap_user_filter.as_deref().unwrap_or(DEFAULT_FILTER).replace("{login}", &escape_filter(login));
                (None, cfg.ldap_base_dn.clone().unwrap_or_default(), Scope::Subtree, f)
            }
        };
        let entry = if let Some(dn) = dn {
            // 2a. Template: bind first, then read the entry as the user.
            let r = ldap.with_timeout(TIMEOUT).simple_bind(&dn, password).await?;
            if r.rc != 0 {
                return Ok(None);
            }
            let (rs, _) = ldap.with_timeout(TIMEOUT).search(&base, scope, &filter, attrs.clone()).await?.success()?;
            match rs.into_iter().next() {
                Some(e) => SearchEntry::construct(e),
                None => return Ok(None),
            }
        } else {
            let (rs, _) = ldap.with_timeout(TIMEOUT).search(&base, scope, &filter, attrs.clone()).await?.success()?;
            let mut entries: Vec<SearchEntry> = rs.into_iter().map(SearchEntry::construct).filter(|e| !e.dn.is_empty()).collect();
            if entries.len() != 1 {
                return Ok(None);
            }
            let e = entries.remove(0);
            // 2b. Bind as the entry with the user's password.
            let r = ldap.with_timeout(TIMEOUT).simple_bind(&e.dn, password).await?;
            if r.rc != 0 {
                return Ok(None);
            }
            e
        };
        Ok::<_, ldap3::LdapError>(Some(entry))
    }
    .await;
    let _ = ldap.unbind().await;
    let Some(e) = result.map_err(unavailable)? else { return Ok(None) };

    let sub = first(&e, &[&id_attr]).unwrap_or_else(|| e.dn.clone());
    let email = first(&e, &refs(&email_attrs)).filter(|m| m.contains('@') && m.len() <= 320);
    let attributes: serde_json::Map<String, Value> = e.attrs.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
    Ok(Some(External {
        sub,
        email_verified: cfg.trust_email && email.is_some(),
        email,
        name: first(&e, &refs(&name_attrs)),
        given_name: first(&e, &refs(&given_attrs)),
        family_name: first(&e, &refs(&family_attrs)),
        picture: None,
        username: first(&e, &refs(&user_attrs)),
        raw: json!({"dn": e.dn, "attributes": attributes}),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes() {
        assert_eq!(escape_filter("a*)(uid=*"), "a\\2a\\29\\28uid=\\2a");
        assert_eq!(escape_filter("x\\y\0"), "x\\5cy\\00");
        assert_eq!(escape_dn("a,b=c+d"), "a\\,b\\=c\\+d");
        assert_eq!(escape_dn(" #lead "), "\\ #lead\\ ");
        assert_eq!(escape_dn("#x"), "\\#x");
        assert_eq!(escape_dn("a\0b"), "a\\00b");
    }
}
