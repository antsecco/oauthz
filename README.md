# oauthz

A self-hostable, OpenID Connect–compliant authentication and authorization
platform, written in Rust, in the spirit of Zitadel and Keycloak.

- **Multi-tenant**: isolated tenants (a default one plus any number more), each with its own users, keys, IdPs and domains.
- **Nested organizations**, teams and projects inside each tenant. Settings, branding, policies and permissions inherit down the org tree.
- **Relationship-based authorization** (Zanzibar-style) for per-entity entitlements.
- **Every login method**: passwords, passkeys, OTP, social login, enterprise SSO (OIDC/SAML).
- **Org membership policies**: SSO-only, frequent re-authentication, MFA, email domains, IP allow-lists. Unmet requirements trigger step-up.
- **Service accounts** and **personal access tokens**.
- **Custom domains** per tenant or org, each a standards-compliant issuer.
- A **React UI** that can be customized per tenant and per org.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full design.

## Identifiers

Every entity has a **zid**: `zid:<region>:<type>:<id>`, for example
`zid:eu1:org:01jexk2q8m4w7v3h9t5r6c0bna`. The region is set at startup
(`OAUTHZ_REGION`). The id is a UUIDv7 in lowercase Crockford base32, so ids
are time-ordered.

## Status

| Area | State |
|---|---|
| `oauthz-zid`: identifiers | ✅ |
| `oauthz-authz`: ReBAC schema DSL and check engine, platform schema (system, tenant, org tree, team, project, app) | ✅ |
| `oauthz-domain`: entities, membership policies with step-up, branding inheritance, secrets, AES-GCM sealing, webhook signatures | ✅ |
| `oauthz-store`: Postgres repositories; **audited transactions** (no commit without an audit event); append-only audit table; Actions outbox | ✅ |
| `oauthz-authn`: TOTP, email/SMS OTP, reCAPTCHA v2/v3, hCaptcha, Turnstile, passkeys, SMTP/Twilio/HTTP senders | ✅ building blocks (not yet wired into login) |
| Server: Host → tenant/org routing, OIDC discovery, branding | ✅ |
| Server: bootstrap super admin, PAT auth, management API | ✅ (see below) |
| Actions v2: targets, executions, signed webhook delivery worker, sync `call` invoker | ✅ |

### Management API (bearer PAT)

| Endpoint | Who |
|---|---|
| `GET/POST /api/v1/system/tenants`, `GET /api/v1/system/tenants/{id}` | super admins |
| `GET/POST /api/v1/orgs`, `GET /api/v1/orgs/{id}` (returns the org's sign-in `urls`) | tenant/org admins |
| `GET/POST /api/v1/domains`, `GET/DELETE /api/v1/domains/{id}`, `POST /api/v1/domains/{id}/verify` (DNS TXT) | tenant/org admins |
| `POST /api/v1/service-accounts`, `POST /api/v1/service-accounts/{id}/tokens` | tenant/org admins |
| `POST /api/v1/authz/check`, `POST /api/v1/authz/tuples` | any principal / tenant admins |
| `GET /api/v1/audit` | tenant admins (org admins with `org_id`) |
| `GET /api/v1/actions/events`, `/actions/targets[/{id}[/deliveries]]`, `GET/PUT /actions/executions` | tenant admins |
| `GET /api/v1/me` | any principal |

### Roadmap

The discovery document already advertises the OAuth endpoints below; they **do not exist yet**.

1. Signing keys and JWKS; OAuth endpoints (authorize + PKCE, token, userinfo, revoke, introspect, logout, PAR, device, token exchange, client credentials). Wire in the `function:pre_*` Actions hooks.
2. Login flow API: identify → password / passkey / OTP / TOTP → CAPTCHA → step-up from membership policies → consent → org picker. Users, credentials and sessions APIs.
3. SCIM 2.0 server (Users, Groups → teams).
4. React UI (Vite + React Router): hosted login with per-org theming, and the admin console.
5. Social and SSO connectors (OIDC, OAuth2 presets, SAML).
6. Request/response Actions interception middleware; OpenAPI spec.
7. Reverse index for `list_objects`; Redis integration; audit retention scheduler and export.

## Development

```bash
docker compose up -d          # Postgres + Redis
cp .env.example .env && echo "OAUTHZ_MASTER_KEY=$(openssl rand -base64 32)" >> .env
set -a && . ./.env && set +a
cargo run -p oauthz-server    # binary: oauthz
# First start writes the super admin token to ./bootstrap-admin.pat (mode 0600).
curl -H "Authorization: Bearer $(cat bootstrap-admin.pat)" localhost:8080/api/v1/me
curl -X POST -H "Authorization: Bearer $(cat bootstrap-admin.pat)" -H 'content-type: application/json' \
     -d '{"slug":"acme","name":"Acme"}' localhost:8080/api/v1/system/tenants
```

Tests (the HTTP tests need a Postgres server and create a throwaway database):

```bash
OAUTHZ_TEST_DATABASE_URL=postgres://oauthz:oauthz@localhost:5432/postgres cargo test --workspace
```

## Layout

```
crates/zid      zid identifiers
crates/authz    ReBAC engine
crates/domain   entities and domain logic
crates/store    Postgres persistence, audited transactions, outbox
crates/authn    TOTP, OTP, CAPTCHA, passkeys, email/SMS
crates/server   HTTP server (binary `oauthz`)
migrations/     Postgres migrations
docs/           design documents
```
