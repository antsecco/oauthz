//! Presets for well-known identity providers: a tenant picks a kind and
//! enters its client ID and secret (and, for hosted identity services, its
//! domain or issuer); endpoints, scopes and claim names come from here.
//!
//! Endpoints can still be overridden per provider (self-hosted GitLab or
//! GitHub Enterprise Server, sandboxes, regional hosts).

/// How the client authenticates at the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuth {
    /// `client_secret_post`: the secret in the form.
    Post,
    /// `client_secret_basic`: HTTP Basic with client ID and secret.
    Basic,
}

/// Claim paths for the userinfo response of an OAuth 2.0 provider: dots
/// step into objects and numbers into arrays (`picture.data.url`,
/// `images.0.url`); empty means the provider has no such claim.
#[derive(Debug, Clone, Copy)]
pub struct Claims {
    pub sub: &'static str,
    pub email: &'static str,
    pub email_verified: &'static str,
    pub name: &'static str,
    pub given_name: &'static str,
    pub family_name: &'static str,
    pub picture: &'static str,
    pub username: &'static str,
}

const NONE: Claims = Claims { sub: "", email: "", email_verified: "", name: "", given_name: "", family_name: "", picture: "", username: "" };

/// Where an OAuth 2.0 provider lists the user's addresses, when its
/// profile has none: `<userinfo>/emails`.
#[derive(Debug, Clone, Copy)]
pub struct Emails {
    /// The array, or `""` when the response is the array.
    pub list: &'static str,
    pub address: &'static str,
    pub primary: &'static str,
    pub verified: &'static str,
}

// Presets live in a constant table and are only read through references.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Copy)]
pub enum Protocol {
    /// OpenID Connect: discovery at the issuer, an ID token. `{domain}`
    /// stands for the provider's `domain`; an empty issuer must be
    /// configured.
    Oidc { issuer: &'static str },
    /// OAuth 2.0 with a profile endpoint.
    OAuth2 { authorization: &'static str, token: &'static str, userinfo: &'static str, claims: Claims, emails: Option<Emails> },
}

#[derive(Debug, Clone, Copy)]
pub struct Preset {
    pub kind: &'static str,
    pub label: &'static str,
    pub protocol: Protocol,
    pub scopes: &'static [&'static str],
    pub auth: ClientAuth,
    /// Extra authorization request parameters.
    pub params: &'static [(&'static str, &'static str)],
}

const OIDC_SCOPES: &[&str] = &["openid", "email", "profile"];

const fn oidc(kind: &'static str, label: &'static str, issuer: &'static str) -> Preset {
    Preset { kind, label, protocol: Protocol::Oidc { issuer }, scopes: OIDC_SCOPES, auth: ClientAuth::Post, params: &[] }
}

pub const PRESETS: &[Preset] = &[
    oidc("google", "Google", "https://accounts.google.com"),
    oidc("gitlab", "GitLab", "https://gitlab.com"),
    oidc("linkedin", "LinkedIn", "https://www.linkedin.com/oauth"),
    oidc("slack", "Slack", "https://slack.com"),
    Preset {
        scopes: &["openid", "user:read:email"],
        // Twitch puts the address in the ID token only when asked for it.
        params: &[("claims", r#"{"id_token":{"email":null,"email_verified":null,"picture":null,"preferred_username":null}}"#)],
        ..oidc("twitch", "Twitch", "https://id.twitch.tv/oauth2")
    },
    oidc("salesforce", "Salesforce", "https://login.salesforce.com"),
    oidc("yahoo", "Yahoo", "https://api.login.yahoo.com"),
    Preset { scopes: &["openid", "profile", "email"], ..oidc("line", "LINE", "https://access.line.me") },
    Preset { scopes: &["openid", "account_email", "profile_nickname", "profile_image"], ..oidc("kakao", "Kakao", "https://kauth.kakao.com") },
    oidc("dropbox", "Dropbox", "https://www.dropbox.com"),
    oidc("huggingface", "Hugging Face", "https://huggingface.co"),
    oidc("okta", "Okta", "https://{domain}"),
    oidc("auth0", "Auth0", "https://{domain}/"),
    oidc("onelogin", "OneLogin", "https://{domain}/oidc/2"),
    oidc("zitadel", "ZITADEL", "https://{domain}"),
    oidc("keycloak", "Keycloak", ""),
    oidc("cognito", "Amazon Cognito", ""),
    Preset {
        kind: "github",
        label: "GitHub",
        protocol: Protocol::OAuth2 {
            authorization: "https://github.com/login/oauth/authorize",
            token: "https://github.com/login/oauth/access_token",
            userinfo: "https://api.github.com/user",
            claims: Claims { sub: "id", name: "name", picture: "avatar_url", username: "login", ..NONE },
            emails: Some(Emails { list: "", address: "email", primary: "primary", verified: "verified" }),
        },
        scopes: &["read:user", "user:email"],
        auth: ClientAuth::Post,
        params: &[],
    },
    Preset {
        kind: "facebook",
        label: "Facebook",
        protocol: Protocol::OAuth2 {
            authorization: "https://www.facebook.com/v21.0/dialog/oauth",
            token: "https://graph.facebook.com/v21.0/oauth/access_token",
            userinfo: "https://graph.facebook.com/v21.0/me?fields=id,name,email,first_name,last_name,picture",
            claims: Claims { sub: "id", email: "email", name: "name", given_name: "first_name", family_name: "last_name", picture: "picture.data.url", ..NONE },
            emails: None,
        },
        scopes: &["email", "public_profile"],
        auth: ClientAuth::Post,
        params: &[],
    },
    Preset {
        kind: "x",
        label: "X (Twitter)",
        protocol: Protocol::OAuth2 {
            authorization: "https://x.com/i/oauth2/authorize",
            token: "https://api.x.com/2/oauth2/token",
            userinfo: "https://api.x.com/2/users/me?user.fields=profile_image_url",
            claims: Claims { sub: "data.id", name: "data.name", picture: "data.profile_image_url", username: "data.username", ..NONE },
            emails: None,
        },
        scopes: &["users.read", "tweet.read"],
        auth: ClientAuth::Basic,
        params: &[],
    },
    Preset {
        kind: "discord",
        label: "Discord",
        protocol: Protocol::OAuth2 {
            authorization: "https://discord.com/oauth2/authorize",
            token: "https://discord.com/api/oauth2/token",
            userinfo: "https://discord.com/api/users/@me",
            claims: Claims { sub: "id", email: "email", email_verified: "verified", name: "global_name", username: "username", ..NONE },
            emails: None,
        },
        scopes: &["identify", "email"],
        auth: ClientAuth::Post,
        params: &[],
    },
    Preset {
        kind: "amazon",
        label: "Login with Amazon",
        protocol: Protocol::OAuth2 {
            authorization: "https://www.amazon.com/ap/oa",
            token: "https://api.amazon.com/auth/o2/token",
            userinfo: "https://api.amazon.com/user/profile",
            claims: Claims { sub: "user_id", email: "email", name: "name", ..NONE },
            emails: None,
        },
        scopes: &["profile"],
        auth: ClientAuth::Post,
        params: &[],
    },
    Preset {
        kind: "spotify",
        label: "Spotify",
        protocol: Protocol::OAuth2 {
            authorization: "https://accounts.spotify.com/authorize",
            token: "https://accounts.spotify.com/api/token",
            userinfo: "https://api.spotify.com/v1/me",
            claims: Claims { sub: "id", email: "email", name: "display_name", picture: "images.0.url", ..NONE },
            emails: None,
        },
        scopes: &["user-read-email", "user-read-private"],
        auth: ClientAuth::Basic,
        params: &[],
    },
    Preset {
        kind: "bitbucket",
        label: "Bitbucket",
        protocol: Protocol::OAuth2 {
            authorization: "https://bitbucket.org/site/oauth2/authorize",
            token: "https://bitbucket.org/site/oauth2/access_token",
            userinfo: "https://api.bitbucket.org/2.0/user",
            claims: Claims { sub: "uuid", name: "display_name", picture: "links.avatar.href", username: "username", ..NONE },
            emails: Some(Emails { list: "values", address: "email", primary: "is_primary", verified: "is_confirmed" }),
        },
        scopes: &["account", "email"],
        auth: ClientAuth::Basic,
        params: &[],
    },
    Preset {
        kind: "reddit",
        label: "Reddit",
        protocol: Protocol::OAuth2 {
            authorization: "https://www.reddit.com/api/v1/authorize",
            token: "https://www.reddit.com/api/v1/access_token",
            userinfo: "https://oauth.reddit.com/api/v1/me",
            claims: Claims { sub: "id", picture: "icon_img", username: "name", ..NONE },
            emails: None,
        },
        scopes: &["identity"],
        auth: ClientAuth::Basic,
        params: &[],
    },
    Preset {
        kind: "zoom",
        label: "Zoom",
        protocol: Protocol::OAuth2 {
            authorization: "https://zoom.us/oauth/authorize",
            token: "https://zoom.us/oauth/token",
            userinfo: "https://api.zoom.us/v2/users/me",
            claims: Claims {
                sub: "id",
                email: "email",
                email_verified: "verified",
                name: "display_name",
                given_name: "first_name",
                family_name: "last_name",
                picture: "pic_url",
                ..NONE
            },
            emails: None,
        },
        scopes: &["user:read:user"],
        auth: ClientAuth::Basic,
        params: &[],
    },
    Preset {
        kind: "paypal",
        label: "PayPal",
        protocol: Protocol::OAuth2 {
            authorization: "https://www.paypal.com/signin/authorize",
            token: "https://api-m.paypal.com/v1/oauth2/token",
            userinfo: "https://api-m.paypal.com/v1/identity/openidconnect/userinfo?schema=openid",
            claims: Claims {
                sub: "user_id",
                email: "email",
                email_verified: "email_verified",
                name: "name",
                given_name: "given_name",
                family_name: "family_name",
                ..NONE
            },
            emails: None,
        },
        scopes: &["openid", "email", "profile"],
        auth: ClientAuth::Basic,
        params: &[],
    },
    Preset {
        kind: "atlassian",
        label: "Atlassian",
        protocol: Protocol::OAuth2 {
            authorization: "https://auth.atlassian.com/authorize",
            token: "https://auth.atlassian.com/oauth/token",
            userinfo: "https://api.atlassian.com/me",
            claims: Claims {
                sub: "account_id",
                email: "email",
                email_verified: "email_verified",
                name: "name",
                picture: "picture",
                username: "nickname",
                ..NONE
            },
            emails: None,
        },
        scopes: &["read:me"],
        auth: ClientAuth::Post,
        params: &[("audience", "api.atlassian.com"), ("prompt", "consent")],
    },
    Preset {
        kind: "naver",
        label: "NAVER",
        protocol: Protocol::OAuth2 {
            authorization: "https://nid.naver.com/oauth2.0/authorize",
            token: "https://nid.naver.com/oauth2.0/token",
            userinfo: "https://openapi.naver.com/v1/nid/me",
            claims: Claims {
                sub: "response.id",
                email: "response.email",
                name: "response.name",
                picture: "response.profile_image",
                username: "response.nickname",
                ..NONE
            },
            emails: None,
        },
        scopes: &[],
        auth: ClientAuth::Post,
        params: &[],
    },
];

pub fn get(kind: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.kind == kind)
}

/// A host name for an issuer template: DNS characters only, so it cannot
/// add a path, port or credentials to the URL.
pub fn is_host(v: &str) -> bool {
    !v.is_empty() && v.len() <= 253 && !v.starts_with(['.', '-']) && v.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table is built at compile time; the same constructor at run time
    /// gives what the table holds for a plain OpenID Connect preset.
    #[test]
    fn oidc_presets_are_plain_openid_connect() {
        let built = oidc("google", "Google", "https://accounts.google.com");
        let stored = get("google").unwrap();
        assert_eq!((built.kind, built.label, built.scopes, built.auth, built.params), (stored.kind, stored.label, stored.scopes, stored.auth, stored.params));
        assert!(matches!(built.protocol, Protocol::Oidc { issuer: "https://accounts.google.com" }));
        assert!(matches!(stored.protocol, Protocol::Oidc { issuer: "https://accounts.google.com" }));
        // Kinds are unique.
        let mut kinds: Vec<_> = PRESETS.iter().map(|p| p.kind).collect();
        kinds.sort_unstable();
        kinds.dedup();
        assert_eq!(kinds.len(), PRESETS.len());
    }
}
