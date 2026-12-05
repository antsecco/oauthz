# oauthz — Architecture

A self-hostable, OIDC-compliant identity, authentication and authorization
platform written in Rust (backend) with a React UI.

> Status: foundation. This document is the source of truth for design
> decisions; sections marked **(planned)** are not implemented yet.

---

## 1. Goals

- OpenID Connect / OAuth 2.1 provider: authorization code + PKCE, refresh
  tokens, client credentials, device authorization, token exchange
  (RFC 8693), introspection, revocation, dynamic client registration,
  back/front-channel logout, PAR, DPoP.
- Multi-tenant: many isolated tenants in one deployment.
- Rich hierarchy: tenants → (nested) organizations → teams, projects.
- Relationship-based authorization (Zanzibar-style) for per-entity
  entitlements, exposed through a simple check/list API.
- Every login method: password, passkeys (WebAuthn), TOTP, email/SMS OTP,
  magic links, social (Google, GitHub, Apple, Microsoft, generic OIDC/OAuth2),
  enterprise SSO (OIDC, SAML 2.0), LDAP (planned).
- Service accounts, personal access tokens (PATs), API keys.
- Fully customizable UI, per tenant and per organization, including custom
  domains.
- Self-hostable: single binary + PostgreSQL, Redis optional.

## 2. Identifiers — `zid`

Every entity is identified by a **zid**:

```
zid:<region>:<type>:<id>
zid:eu1:org:01jexk2q8m4w7v3h9t5r6c0bna
```

| part     | rules                                                            |
|----------|------------------------------------------------------------------|
| `region` | `[a-z0-9-]{1,16}`, fixed at process start (`OAUTHZ_REGION`)      |
| `type`   | registered resource type (`tenant`, `org`, `user`, …)           |
| `id`     | 26 chars, lowercase Crockford base32 of a 128-bit UUIDv7         |

The id is time-ordered (good B-tree locality, roughly sortable by creation)
and carries 74 random bits. The region identifies the region where the entity
was **created** and never changes, even if the data is later replicated or
moved. zids are stored as `TEXT` in Postgres, and the type is validated on
parse, so passing a user zid where an org zid is expected is a typed error.

Resource types: `tenant`, `org`, `team`, `project`, `user`, `sa`
(service account), `pat`, `app` (OIDC client), `idp` (identity provider
connection), `domain`, `session`, `role`, `key` (signing key), `grant`,
`member` (membership).

## 3. Tenancy and the entity model

```
Deployment
└── Tenant  (default tenant created at bootstrap; more can be created)
    ├── Domains          (login.example.com, auth.acme.io, …)
    ├── Users            (unique per tenant: same email in two tenants = two users)
    ├── Service accounts
    ├── Identity providers (social / SSO connections, tenant-wide)
    ├── Branding          (default theme for the tenant)
    └── Organizations     (tree, arbitrary depth)
        ├── Domains        (optional — users sign in directly at org URL)
        ├── Branding       (overrides parent → tenant)
        ├── Identity providers (org-scoped, e.g. Acme's Okta)
        ├── Membership policy (requirements, see §5)
        ├── Teams
        ├── Projects
        │   └── Applications (OIDC clients)
        └── Child organizations
```

- **Tenant** is the hard isolation boundary. It has its own user pool, keys,
  IdPs, domains and settings. No query ever crosses tenants. One tenant is
  marked `is_default` and serves requests whose host matches no domain.
- **Users** are unique *within a tenant* (by verified email / username /
  external identity). A user exists independently of orgs and then *owns*
  orgs or is *assigned* to them through memberships.
- **Organizations** nest. Settings (branding, IdPs, policies) are inherited
  down the tree and can be overridden at any level. Authorization inherits
  too (an admin of `acme` is an admin of `acme/emea`).
- **Teams** are groups of users inside an org, and can be granted relations
  on any resource.
- **Projects** group applications and define project-level roles/resource
  types for the tenant's customers' own apps.

## 4. Domains and request routing

Every request is resolved to `(tenant, org?)` by its `Host` header:

1. Exact match in the `domains` table (verified domains only) → the tenant
   and, if the domain is bound to an org, that org.
2. Otherwise, a match against the deployment's base domain pattern
   (`{tenant}.auth.example.com`, `{org}.{tenant}.auth.example.com`).
3. Otherwise → the default tenant.

Custom domains are verified with a DNS TXT record
(`_oauthz-challenge.<domain>` = token) or HTTP-01. TLS can either be
terminated by a fronting proxy or handled by the built-in ACME client
(planned, `rustls-acme`). The OIDC issuer is **per host**, so each custom
domain is a fully standards-compliant issuer with its own discovery document.
Tokens carry `tenant_id` and `org_id` claims.

## 5. Memberships and requirements

A membership links a principal (user or service account) to an org, with
roles. An org's **membership policy** lists requirements that must hold when
the org context is entered (for example, a token is requested with
`org_id=…` or the org's domain is used):

| requirement           | meaning                                                   |
|-----------------------|-----------------------------------------------------------|
| `sso_required`        | must authenticate through one of the org's IdPs           |
| `max_auth_age`        | last (SSO) authentication must be younger than N seconds  |
| `mfa_required`        | session must have AMR including a second factor           |
| `allowed_methods`     | allowed login methods (e.g. passkey only)                 |
| `email_domains`       | user's verified email must be in the list                 |
| `ip_allowlist`        | CIDR ranges                                               |
| `jit_provisioning`    | auto-create membership on first SSO login                 |

Requirements are inherited by child orgs (they can only tighten, never
loosen). When a requirement is not met, the login flow performs a **step-up**
(re-auth at the org's IdP, MFA prompt) instead of failing outright.

## 6. Authorization (ReBAC)

Implemented in `crates/authz`. Zanzibar-style:

- A **schema** per tenant defines object types and relations. Each relation
  is a rewrite expression over: direct assignment (`[user, team#member]`),
  computed usersets (`viewer = editor`), tuple-to-userset (`admin = parent->admin`),
  union, intersection and exclusion.
- **Relationship tuples**: `object#relation@subject`, e.g.
  `org:acme#admin@user:alice`, `org:acme-emea#parent@org:acme`,
  `project:web#viewer@team:frontend#member`.
- APIs: `check(object, relation, subject)`, `list_objects(type, relation,
  subject)`, `list_subjects(object, relation)`, `expand`, write/delete
  tuples with consistency tokens (zookies).
- A built-in schema models platform permissions (who can manage which org),
  and tenants can extend it with their own types for their own products.
- Roles are sugar: a role is a named set of relations granted at a scope.

## 7. Authentication

- **Flows**: the login UI is a client of a server-driven *flow API*
  (`/api/v1/flows/{id}`). The server returns the current step (identify,
  password, passkey, choose IdP, MFA, consent, org picker, …) plus allowed
  actions. The UI only renders steps, so any UI (ours, a customized one, a
  native mobile app) can drive login safely.
- **Passkeys**: `webauthn-rs`, discoverable credentials and conditional UI.
- **Social / SSO**: generic OIDC and OAuth2 connectors, presets for common
  providers, SAML 2.0 SP (planned `samael`). IdPs can be tenant- or
  org-scoped. Account linking happens on verified email or an explicit link.
- **Sessions**: server-side, stored in Postgres, cached in Redis when it is
  configured. Each session records an auth event log (method, IdP, time) used
  for `auth_time`, `amr`, `acr` and requirement checks.
- **Passwords**: argon2id, breached-password check (optional, k-anonymity).

## 8. Machine identities

- **Service accounts**: a principal of type `sa`, belonging to a tenant and
  optionally an org. They authenticate with client credentials, private_key_jwt,
  or a PAT.
- **Personal access tokens**: opaque tokens `oaz_pat_<random>`, stored only
  as a SHA-256 hash. Scoped (scopes + optional org restriction), with an
  expiry and a last-used timestamp. They can be exchanged for a short-lived
  JWT via token exchange, or used directly as bearer tokens (introspected).

## 9. Tokens and keys

- Signing keys per tenant (EdDSA/ES256/RS256), with rotation. JWKS is
  published per issuer.
- Access tokens: JWT (RFC 9068 profile) or opaque, configurable per app.
- Refresh tokens: opaque, rotating, with reuse detection.

## 10. API

- REST + JSON, resource-oriented, under `/api/v1`. Every resource is
  addressed by its zid: `GET /api/v1/orgs/zid:eu1:org:…`.
- Consistent list pagination (`?page_size=&page_token=`), filtering, and
  errors in RFC 9457 `application/problem+json` format.
- An OpenAPI 3.1 spec generated from code (`utoipa`), with an interactive
  reference served at `/docs`.
- Admin APIs authenticate with OAuth2 bearer tokens (the platform's own
  tokens), so the admin console is just another OIDC client.

## 11. UI

- `ui/` contains a React + TypeScript (Vite) monorepo with two apps, `login`
  (hosted login/registration/account pages) and `console` (admin), plus a
  shared `ui-kit` package.
- The Rust server serves the built bundles (embedded in the binary in
  release builds).
- **Per-tenant/per-org customization**, resolved through org-tree
  inheritance:
  1. Theme tokens (colors, radius, fonts, logo, favicon, dark mode).
  2. Text/i18n overrides for every string.
  3. Custom CSS.
  4. Page-level overrides: custom HTML templates for individual steps, or a
     fully custom login app hosted elsewhere that talks to the flow API.
- The login app fetches `GET /api/v1/branding` (resolved for the current
  host) at boot, so a custom domain gets its org's look without a rebuild.

## 12. Storage

- PostgreSQL is the source of truth (`sqlx`, compile-time-checked queries,
  migrations in `migrations/`).
- Redis is optional, for session cache, rate limiting, one-time codes and
  pub/sub cache invalidation across nodes. Without Redis, in-process caches
  are invalidated through Postgres `LISTEN/NOTIFY`.
- An audit log/event stream is stored in Postgres (append-only) and can be
  exported through webhooks.

## 13. Crate layout

| crate            | purpose                                               |
|------------------|-------------------------------------------------------|
| `oauthz-zid`     | zid type: generation, parsing, serde                  |
| `oauthz-authz`   | ReBAC schema, tuple store trait, check engine         |
| `oauthz-domain`  | entities, policies, domain logic (storage-agnostic)   |
| `oauthz-server`  | axum HTTP server, OIDC endpoints, API, config         |
| *(planned)* `oauthz-store-pg`, `oauthz-oidc`, `oauthz-flows`, `oauthz-connectors`, `oauthz-cli` |

## 14. Open questions

- Tenant-defined custom user attributes / profile schema?
- Billing/usage metering hooks?
- Event-sourced core (Zitadel-style) vs. CRUD with an audit log? The current
  choice is CRUD + audit log, which is simpler to operate.
- SCIM provisioning (inbound) from customer IdPs?
