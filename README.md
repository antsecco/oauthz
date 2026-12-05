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

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the design and
[`docs/SPECIFICATION.md`](docs/SPECIFICATION.md) for the requirements: written in EARS,
with one section per flow, sections for where flows combine, and
traceability to tests and Kani proofs.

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
| `oauthz-authn`: Argon2id passwords, TOTP, email/SMS OTP, reCAPTCHA v2/v3, hCaptcha, Turnstile, passkeys, SMTP/Twilio/HTTP senders | ✅ (passwords wired into login; the rest are building blocks) |
| `oauthz-logic`: dependency-free security decisions **proven with Kani** (redirect matching, PKCE, code/refresh redemption, OTP/TOTP, policy tightening, host routing, token windows, backoff) | ✅ |
| `oauthz-oidc`: RS256/ES256/EdDSA keys (aws-lc-rs), JWKS, JWS/JWT, PKCE, redirect and scope rules | ✅ |
| Server: Host → tenant/org routing, OIDC discovery, branding | ✅ |
| Server: bootstrap super admin, PAT auth, management API | ✅ (see below) |
| Actions v2: targets, executions, signed webhook delivery worker, sync `call` invoker | ✅ |
| OAuth 2.1 / OIDC: authorize (PKCE S256), browser-bound login flow (password), token (code, rotating refresh with reuse detection, client credentials), userinfo, introspect, revoke, logout, JWKS, discovery; `function:pre_access_token` / `pre_id_token` / `pre_userinfo` hooks | ✅ |

### OAuth / OIDC endpoints (per issuer host)

| Endpoint | Notes |
|---|---|
| `GET /.well-known/openid-configuration` | advertises only what is implemented |
| `GET /oauth/authorize` | `response_type=code`, PKCE S256 required, `prompt=none\|login`, `max_age`, `org_id` (or the org host) |
| `GET /login?flow=…`, `GET /login/flows/{id}`, `POST /login/flows/{id}/password` | built-in page plus a JSON API for the hosted UI |
| `POST /oauth/token` | `authorization_code`, `refresh_token`, `client_credentials`; `client_secret_basic\|post`, `none` |
| `GET/POST /oauth/userinfo`, `POST /oauth/introspect`, `POST /oauth/revoke`, `GET /oauth/logout`, `GET /oauth/jwks` | |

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
| `GET/POST /api/v1/users`, `GET /api/v1/users/{id}`, `PUT /api/v1/users/{id}/password` | tenant admins (users can read themselves) |
| `GET/POST /api/v1/orgs/{id}/members`, `DELETE /api/v1/orgs/{id}/members/{principal}` | org admins (owners grant `owner`) |
| `GET/POST /api/v1/projects`, `GET /api/v1/projects/{id}`, `GET/POST /api/v1/projects/{id}/apps` | org admins / project editors |
| `GET /api/v1/apps/{id}`, `POST /api/v1/apps/{id}/secret` | app viewers / admins |
| `GET /api/v1/keys`, `POST /api/v1/keys/rotate` | tenant admins |

### Roadmap

1. Login flow: passkey / OTP / TOTP / CAPTCHA steps, in-flow step-up from membership policies, consent, org picker.
2. SCIM 2.0 server (Users, Groups → teams).
3. React UI (Vite + React Router): hosted login with per-org theming, and the admin console.
4. Social and SSO connectors (OIDC, OAuth2 presets, SAML).
5. More OAuth: PAR, device grant, token exchange, `private_key_jwt`, DPoP, back-channel logout.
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

Formal verification with [Kani](https://model-checking.github.io/kani/)
(`cargo install --locked kani-verifier && cargo kani setup`):

```bash
cargo kani -p oauthz-logic   # security decision procedures
cargo kani -p oauthz-zid     # identifier encoding
```

## Layout

```
crates/zid      zid identifiers
crates/authz    ReBAC engine
crates/domain   entities and domain logic
crates/store    Postgres persistence, audited transactions, outbox
crates/authn    passwords, TOTP, OTP, CAPTCHA, passkeys, email/SMS
crates/logic    Kani-verified security decisions (no dependencies)
crates/oidc     keys, JWKS, JWT, PKCE, redirect/scope rules
crates/server   HTTP server (binary `oauthz`)
migrations/     Postgres migrations
docs/           design documents
```
