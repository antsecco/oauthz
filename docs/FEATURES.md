# Features

oauthz is a self-hostable, OpenID Connect–compliant authentication and
authorization platform, written in Rust, in the spirit of Zitadel and
Keycloak. This page lists what it does; [API.md](API.md) lists its endpoints
and [ARCHITECTURE.md](ARCHITECTURE.md) explains how it works.

## At a glance

- **Multi-tenant**: isolated tenants (a default one plus any number more), each with its own users, keys, IdPs and domains.
- **Nested organizations**, teams and projects inside each tenant. Settings, branding, policies and permissions inherit down the org tree.
- **Relationship-based authorization** (Zanzibar-style) for per-entity entitlements, with custom roles.
- **Every login method**: passwords, passkeys, email/SMS OTP, magic links, TOTP, social login and enterprise SSO (OIDC / OAuth 2.0 / SAML 2.0 / LDAP).
- **Org membership policies**: SSO-only, frequent re-authentication, MFA, email domains, IP allow-lists. Unmet requirements trigger step-up.
- **Service accounts** and **personal access tokens**.
- **Custom domains** per tenant or org, each a standards-compliant issuer.
- **SCIM 2.0**, first-class **auditing** (with streaming to your SIEM), **Actions** (signed webhooks and token hooks) and audited **impersonation**.
- A **React UI** (login, account, admin console) customizable per tenant and per org.

## In detail

| Area | What you get |
|---|---|
| **Tenancy** | Isolated tenants (only super admins create them), each its own OIDC issuer at `<tenant>.<base>`; root orgs at `<org>.<tenant>.<base>`; verified custom domains per tenant or org. Users are unique per tenant. |
| **Directory** | Nested organizations, teams (usable as ReBAC usersets `team:<id>#member`), projects and apps; members with roles `member` / `admin` / `owner`; service accounts with PATs; personal access tokens. |
| **Authorization** | Zanzibar-style ReBAC engine with a platform schema (system → tenant → org tree → project → app, teams); check and tuple write APIs. **Custom roles** per tenant or org import built-in permissions (`admin`, `member`, `auditor`, `impersonator`, …) and are assigned to users, service accounts or teams, with a no-escalation delegation rule. |
| **Impersonation** | A separate `impersonator` permission at platform (super admins always), tenant and org level (inherited down the org tree; admins don't get it implicitly). Reason + time limit, single-use hand-off ticket, RFC 8693 `act` claim in tokens, `impersonator_id` on every audit event, sensitive actions blocked, and an undismissable banner and watermark naming who is impersonating whom. |
| **Sign-in** | Passwords (Argon2id, lockout with backoff), passkeys (WebAuthn), email and SMS one-time codes, magic links, TOTP, recovery codes, social login and enterprise SSO (Google, Microsoft, Apple, GitHub, GitLab, Facebook, X, LinkedIn, Discord, Slack, Twitch, Amazon, Spotify, Reddit, Zoom, PayPal, Atlassian, Bitbucket, Dropbox, Salesforce, Yahoo, Hugging Face, LINE, Kakao, NAVER, Okta, Auth0, OneLogin, ZITADEL, Keycloak, Amazon Cognito, any OIDC or OAuth 2.0 provider, SAML 2.0 IdPs and LDAP / Active Directory, with home-realm discovery and JIT users), self-registration, forgotten-password reset by email code, email invitations, per-tenant password policy (minimum length, breached-password check), sign-in risk signals (known devices, new networks, recent failures) with a per-tenant step-up or block policy and "new sign-in" emails, consent, reCAPTCHA v2/v3, hCaptcha and Turnstile. |
| **Policies** | Tenant MFA mode (off / enrolled / required); per-org membership policies: SSO-only, allowed IdPs and methods, MFA, max auth age, email domains, IP allow-lists. Unmet requirements trigger **step-up** in the login flow. |
| **OAuth 2.1 / OIDC** | Authorization code + PKCE S256, **pushed authorization requests** (PAR), **signed request objects** (JAR, ML-DSA), **rich authorization requests** (RAR, RFC 9396, tenant-declared types shown at consent), rotating refresh tokens with reuse detection, client credentials, **device authorization grant** with a hosted approval page, **client-initiated backchannel authentication** (CIBA, poll and ping, the user told by email, SMS or an Actions webhook), **token exchange** (downscoping / audience / delegation), **resource indicators** (RFC 8707), `private_key_jwt` client authentication and **DPoP**-bound access and refresh tokens with **post-quantum (ML-DSA) client keys only**, **mutual-TLS client authentication and certificate-bound tokens** (RFC 8705, from the HTTPS listener or a trusted proxy's header), **dynamic client registration** (RFC 7591/7592, with per-project initial access tokens), userinfo, introspection, revocation, RP-initiated, **back-channel and front-channel logout**, JWKS with RS256/ES256/EdDSA key rotation, `prompt` / `max_age`, org-restricted apps. |
| **Provisioning** | SCIM 2.0 (`/scim/v2` Users and Groups, filters, PATCH), tenant-wide or org-scoped tokens; groups map to teams. **Setup links** hand an org's SSO and SCIM setup to a customer's IT admin for a limited time, without an account. |
| **Auditing** | Every mutation runs in an *audited transaction*: it cannot commit without an audit event. Append-only and hash-chained (tamper evident), queryable, filterable, exportable as NDJSON, with per-tenant retention, and streamed as JSON Lines to SIEM and log endpoints (HTTP, TCP, file, stdout) with per-sink filters and at-least-once delivery. **Sign-in analytics** in the API and console: success rate, MFA adoption, method mix, failure reasons and a daily trend. |
| **Actions v2** | Webhook / call / async targets with signed requests; executions on events (`event:user.*`), functions (`function:pre_access_token`, `pre_id_token`, `pre_userinfo`) and API requests; transactional outbox with retries. |
| **Hosted UI** | React (Vite + React Router): login with every stage, account self-service (profile, password, TOTP, passkeys, recovery codes, sessions, connected apps, tokens, activity) and a full admin console. Themed per tenant and per org (colors, dark mode, logo, CSS, texts), or replaced by your own UI via the flow API. |
| **Operations** | One binary plus Postgres (Redis optional), a Helm chart that installs with no values, configurable public paths for every endpoint, optional built-in HTTPS with on-demand ACME certificates (TLS-ALPN-01) for every tenant, org and custom domain, distroless non-root image, health/readiness probes, `oauthz healthcheck`, Prometheus metrics, JSON logs, OpenTelemetry traces (OTLP, W3C trace context), graceful shutdown, rate limiting (shared through Redis), CORS per tenant, strict security headers, SSRF guard for outbound calls, background purge and audit retention, master key rotation without downtime (`oauthz rekey`), a management CLI with a command for every API operation (`oauthz users list`, [CLI.md](CLI.md)), a TypeScript SDK generated from the OpenAPI document ([SDK.md](SDK.md)), a Terraform provider for organizations, projects and apps ([TERRAFORM.md](TERRAFORM.md)), secrets from `<NAME>_FILE`, cursor pagination on list endpoints. |


## Identifiers

Every entity has a **zid**: `zid:<region>:<type>:<id>`, for example
`zid:eu1:org:01jexk2q8m4w7v3h9t5r6c0bna`. The region is set at startup
(`OAUTHZ_REGION`). The id is a UUIDv7 in lowercase Crockford base32, so ids
are time-ordered.

## Specification

Every behaviour is written down as a requirement in
[SPECIFICATION.md](SPECIFICATION.md) (EARS, one section per flow plus the
places where flows combine), each traced to the tests or Kani proofs that
verify it.
