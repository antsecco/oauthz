//! Core entities. These are plain data; persistence lives in the store crate.

use oauthz_zid::{AppId, DomainId, IdpId, OrgId, ProjectId, ServiceAccountId, TeamId, TenantId, UserId};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::branding::Branding;
use crate::policy::MembershipPolicy;

/// Hard isolation boundary: own users, keys, IdPs, domains and settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tenant {
    pub id: TenantId,
    /// URL-safe, unique per deployment; used for `{slug}.<base-domain>`.
    pub slug: String,
    pub name: String,
    pub is_default: bool,
    pub branding: Branding,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// An organization. Orgs form a tree within a tenant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Org {
    pub id: OrgId,
    pub tenant_id: TenantId,
    pub parent_id: Option<OrgId>,
    /// Unique among siblings.
    pub slug: String,
    pub name: String,
    /// Ancestors from the root to the direct parent (materialized path).
    pub ancestors: Vec<OrgId>,
    pub branding: Branding,
    pub policy: MembershipPolicy,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl Org {
    pub fn is_descendant_of(&self, other: OrgId) -> bool {
        self.ancestors.contains(&other)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Team {
    pub id: TeamId,
    pub tenant_id: TenantId,
    pub org_id: OrgId,
    pub slug: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Project {
    pub id: ProjectId,
    pub tenant_id: TenantId,
    pub org_id: OrgId,
    pub slug: String,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserState {
    Active,
    Locked,
    Disabled,
    /// Invited / created but has not completed registration.
    Pending,
}

/// A human user. Unique within a tenant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: UserId,
    pub tenant_id: TenantId,
    pub username: Option<String>,
    pub email: Option<String>,
    pub email_verified: bool,
    pub phone: Option<String>,
    pub phone_verified: bool,
    pub display_name: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub locale: Option<String>,
    pub picture: Option<String>,
    pub state: UserState,
    /// Tenant-defined custom attributes.
    pub metadata: serde_json::Value,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// A non-human principal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceAccount {
    pub id: ServiceAccountId,
    pub tenant_id: TenantId,
    /// Owning org, if any. Tenant-level when `None`.
    pub org_id: Option<OrgId>,
    pub name: String,
    pub description: Option<String>,
    pub disabled: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// A principal that can hold memberships, own PATs and appear in tuples.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum Principal {
    User(UserId),
    ServiceAccount(ServiceAccountId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainStatus {
    Pending,
    Verified,
    Failed,
}

/// A hostname routed to a tenant (and optionally an org).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomDomain {
    pub id: DomainId,
    pub tenant_id: TenantId,
    pub org_id: Option<OrgId>,
    /// Lowercase, no port, no trailing dot.
    pub hostname: String,
    pub status: DomainStatus,
    /// Value to publish at `_oauthz-challenge.<hostname>` (TXT).
    pub verification_token: String,
    pub is_primary: bool,
}

impl CustomDomain {
    pub fn challenge_record_name(&self) -> String {
        format!("_oauthz-challenge.{}", self.hostname)
    }
}

/// Normalizes a hostname from a `Host` header or user input:
/// lowercases, strips the port and any trailing dot. Returns `None` if the
/// result is not a plausible DNS name.
pub fn normalize_hostname(input: &str) -> Option<String> {
    let host = input.trim();
    // IPv6 literals are never custom domains.
    if host.starts_with('[') {
        return None;
    }
    let host = host.rsplit_once(':').map_or(host, |(h, port)| if port.chars().all(|c| c.is_ascii_digit()) { h } else { host });
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let ok = !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    ok.then_some(host)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdpKind {
    Oidc,
    Oauth2,
    Saml,
    Ldap,
    /// Presets: preconfigured OIDC/OAuth2 endpoints and claim mappings.
    Google,
    Github,
    Gitlab,
    Microsoft,
    Apple,
    Facebook,
    Linkedin,
    Slack,
    Discord,
}

/// An external identity provider connection (social login or SSO).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityProvider {
    pub id: IdpId,
    pub tenant_id: TenantId,
    /// Org-scoped (e.g. Acme's Okta) or tenant-wide when `None`.
    pub org_id: Option<OrgId>,
    pub kind: IdpKind,
    pub name: String,
    /// Kind-specific settings (issuer, client id, metadata URL, mapping…).
    /// Secrets are stored encrypted and referenced, never inline.
    pub config: serde_json::Value,
    /// Users from these email domains are routed here automatically.
    pub email_domains: Vec<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppType {
    /// Server-side app with a secret.
    Web,
    /// Browser SPA, public client, PKCE required.
    Spa,
    /// Mobile/desktop, public client, PKCE required.
    Native,
    /// Machine-to-machine (client credentials).
    Service,
    /// Input-constrained device (device authorization grant).
    Device,
}

/// An OAuth2/OIDC client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct App {
    pub id: AppId,
    pub tenant_id: TenantId,
    pub project_id: Option<ProjectId>,
    pub org_id: Option<OrgId>,
    pub name: String,
    pub app_type: AppType,
    /// The OAuth `client_id`: the app's zid string.
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub grant_types: Vec<String>,
    /// Restrict sign-in to members of these orgs (and their descendants).
    pub allowed_orgs: Vec<OrgId>,
    /// Ask users to grant the requested scopes before the first sign-in.
    #[serde(default)]
    pub require_consent: bool,
    /// OIDC Back-Channel Logout endpoint.
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    /// OIDC Front-Channel Logout endpoint (loaded in an iframe on logout).
    #[serde(default)]
    pub frontchannel_logout_uri: Option<String>,
    /// The client's public keys (JWK set) for `private_key_jwt`.
    #[serde(default)]
    pub jwks: Option<serde_json::Value>,
    /// `client_secret_basic`, `client_secret_post`, `private_key_jwt`,
    /// `tls_client_auth`, `self_signed_tls_client_auth` or `none`; unset
    /// means the default for the app type.
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
    /// RFC 8705 `tls_client_auth`: the certificate subject the client must
    /// present, in exactly one of these fields.
    #[serde(default)]
    pub tls_client_auth_subject_dn: Option<String>,
    #[serde(default)]
    pub tls_client_auth_san_dns: Option<String>,
    #[serde(default)]
    pub tls_client_auth_san_uri: Option<String>,
    #[serde(default)]
    pub tls_client_auth_san_ip: Option<String>,
    #[serde(default)]
    pub tls_client_auth_san_email: Option<String>,
    /// Tokens are bound to the client's TLS certificate (RFC 8705 §3).
    #[serde(default)]
    pub tls_client_certificate_bound_access_tokens: bool,
    /// CIBA: `poll` or `ping`; unset means poll.
    #[serde(default)]
    pub backchannel_token_delivery_mode: Option<String>,
    /// CIBA ping mode: where the client is told that a request was decided.
    #[serde(default)]
    pub backchannel_client_notification_endpoint: Option<String>,
    /// CIBA: how the user hears of a request: `email`, `sms` or `actions`
    /// (the audited event only, for an Actions execution to deliver).
    #[serde(default = "default_user_notification")]
    pub backchannel_user_notification: String,
    /// Tokens must be bound to a DPoP key (RFC 9449).
    #[serde(default)]
    pub require_dpop: bool,
    /// Authorization requests must be pushed first (RFC 9126 §6).
    #[serde(default)]
    pub require_par: bool,
    /// Authorization requests must come in a request object signed with one
    /// of `jwks` (RFC 9101), by value or pushed.
    #[serde(default)]
    pub require_signed_request_object: bool,
    /// RFC 8707 resource indicator: tokens requested for this resource get
    /// it as their audience.
    #[serde(default)]
    pub resource_uri: Option<String>,
    /// RFC 9396 §10: the `authorization_details` types (declared in the
    /// tenant's settings) this client may request; none means it may not
    /// send `authorization_details`.
    #[serde(default)]
    pub authorization_details_types: Vec<String>,
    #[serde(default)]
    pub description: Option<String>,
}

fn default_user_notification() -> String {
    "email".into()
}

impl App {
    /// The RFC 8705 subject fields, in the order subject DN, SAN DNS, URI,
    /// IP, email (`oauthz_oidc::mtls::SubjectKind::ALL`).
    pub fn tls_client_auth_fields(&mut self) -> [&mut Option<String>; 5] {
        [
            &mut self.tls_client_auth_subject_dn,
            &mut self.tls_client_auth_san_dns,
            &mut self.tls_client_auth_san_uri,
            &mut self.tls_client_auth_san_ip,
            &mut self.tls_client_auth_san_email,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::{App, normalize_hostname};
    use oauthz_zid::{AppId, TenantId};

    /// An app serialized before the CIBA settings existed reads back with
    /// the default notification channel.
    #[test]
    fn apps_without_ciba_settings_notify_by_email() {
        let _ = oauthz_zid::init_region("test1");
        let old = serde_json::json!({
            "id": AppId::generate(), "tenant_id": TenantId::generate(), "project_id": null, "org_id": null,
            "name": "Old", "app_type": "web", "redirect_uris": [], "post_logout_redirect_uris": [],
            "allowed_scopes": [], "grant_types": [], "allowed_orgs": [],
        });
        let app: App = serde_json::from_value(old).unwrap();
        assert_eq!(app.backchannel_user_notification, "email");
        assert_eq!(app.backchannel_token_delivery_mode, None);
    }

    #[test]
    fn hostnames() {
        assert_eq!(normalize_hostname("Auth.Example.COM:8443").as_deref(), Some("auth.example.com"));
        assert_eq!(normalize_hostname("auth.example.com.").as_deref(), Some("auth.example.com"));
        assert_eq!(normalize_hostname("localhost").as_deref(), Some("localhost"));
        for bad in ["", "[::1]:80", "-a.com", "a..com", "a_b.com", "a.com/x"] {
            assert_eq!(normalize_hostname(bad), None, "{bad}");
        }
    }
}
