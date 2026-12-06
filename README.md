# oauthz

A self-hostable, OpenID Connect–compliant authentication and authorization
platform, written in Rust, in the spirit of Zitadel and Keycloak.

- **Multi-tenant**: isolated tenants (a default one plus any number more), each with its own users, keys, IdPs and domains.
- **Nested organizations**, teams and projects inside each tenant. Settings, branding, policies and permissions inherit down the org tree.
- **Relationship-based authorization** (Zanzibar-style) for per-entity entitlements.
- **Every login method**: passwords, passkeys, email/SMS OTP, TOTP, social login and enterprise SSO (OIDC / OAuth 2.0 / SAML 2.0).
- **Org membership policies**: SSO-only, frequent re-authentication, MFA, email domains, IP allow-lists. Unmet requirements trigger step-up.
- **Service accounts** and **personal access tokens**.
- **Custom domains** per tenant or org, each a standards-compliant issuer.
- **SCIM 2.0**, first-class **auditing** and **Actions** (signed webhooks and token hooks).
- A **React UI** (login, account, admin console) customizable per tenant and per org.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the design and
[`docs/SPECIFICATION.md`](docs/SPECIFICATION.md) for the requirements: written in EARS,
with one section per flow, sections for where flows combine, and
traceability to tests and Kani proofs.

## Identifiers

Every entity has a **zid**: `zid:<region>:<type>:<id>`, for example
`zid:eu1:org:01jexk2q8m4w7v3h9t5r6c0bna`. The region is set at startup
(`OAUTHZ_REGION`). The id is a UUIDv7 in lowercase Crockford base32, so ids
are time-ordered.

## Features

| Area | What you get |
|---|---|
| **Tenancy** | Isolated tenants (only super admins create them), each its own OIDC issuer at `<tenant>.<base>`; root orgs at `<org>.<tenant>.<base>`; verified custom domains per tenant or org. Users are unique per tenant. |
| **Directory** | Nested organizations, teams (usable as ReBAC usersets `team:<id>#member`), projects and apps; members with roles `member` / `admin` / `owner`; service accounts with PATs; personal access tokens. |
| **Authorization** | Zanzibar-style ReBAC engine with a platform schema (system → tenant → org tree → project → app, teams); check and tuple write APIs. **Custom roles** per tenant or org import built-in permissions (`admin`, `member`, `auditor`, `impersonator`, …) and are assigned to users, service accounts or teams, with a no-escalation delegation rule. |
| **Impersonation** | A separate `impersonator` permission at platform (super admins always), tenant and org level (inherited down the org tree; admins don't get it implicitly). Reason + time limit, single-use hand-off ticket, RFC 8693 `act` claim in tokens, `impersonator_id` on every audit event, sensitive actions blocked, and an undismissable banner and watermark naming who is impersonating whom. |
| **Sign-in** | Passwords (Argon2id, lockout with backoff), passkeys (WebAuthn), email and SMS one-time codes, magic links, TOTP, recovery codes, social login and enterprise SSO (Google, Microsoft, GitHub, GitLab, Apple, any OIDC or OAuth 2.0 provider, SAML 2.0 IdPs and LDAP / Active Directory, with home-realm discovery and JIT users), self-registration, forgotten-password reset by email code, email invitations, per-tenant password policy (minimum length, breached-password check), consent, reCAPTCHA v2/v3, hCaptcha and Turnstile. |
| **Policies** | Tenant MFA mode (off / enrolled / required); per-org membership policies: SSO-only, allowed IdPs and methods, MFA, max auth age, email domains, IP allow-lists. Unmet requirements trigger **step-up** in the login flow. |
| **OAuth 2.1 / OIDC** | Authorization code + PKCE S256, **pushed authorization requests** (PAR), rotating refresh tokens with reuse detection, client credentials, **device authorization grant** with a hosted approval page, **token exchange** (downscoping / audience / delegation), **resource indicators** (RFC 8707), `private_key_jwt` client authentication, **DPoP**-bound access and refresh tokens, userinfo, introspection, revocation, RP-initiated, **back-channel and front-channel logout**, JWKS with RS256/ES256/EdDSA key rotation, `prompt` / `max_age`, org-restricted apps. |
| **Provisioning** | SCIM 2.0 (`/scim/v2` Users and Groups, filters, PATCH), tenant-wide or org-scoped tokens; groups map to teams. |
| **Auditing** | Every mutation runs in an *audited transaction*: it cannot commit without an audit event. Append-only, queryable, filterable, with per-tenant retention. |
| **Actions v2** | Webhook / call / async targets with signed requests; executions on events (`event:user.*`), functions (`function:pre_access_token`, `pre_id_token`, `pre_userinfo`) and API requests; transactional outbox with retries. |
| **Hosted UI** | React (Vite + React Router): login with every stage, account self-service (profile, password, TOTP, passkeys, recovery codes, sessions, connected apps, tokens, activity) and a full admin console. Themed per tenant and per org (colors, dark mode, logo, CSS, texts), or replaced by your own UI via the flow API. |
| **Operations** | One static-ish binary plus Postgres (Redis optional), optional built-in HTTPS with on-demand ACME certificates (TLS-ALPN-01) for every tenant, org and custom domain, distroless non-root image, health/readiness probes, `oauthz healthcheck`, Prometheus metrics, JSON logs, audit events streamed as JSON Lines to SIEM/log endpoints (HTTP, TCP, file, stdout; filtered, at-least-once), OpenTelemetry traces (OTLP, W3C trace context), graceful shutdown, rate limiting (shared through Redis), CORS per tenant, strict security headers, SSRF guard for outbound calls, background purge and audit retention, master key rotation without downtime (`oauthz rekey`), secrets from `<NAME>_FILE`, cursor pagination on list endpoints. |

### Endpoints

| Path | |
|---|---|
| `/.well-known/openid-configuration`, `/oauth/{authorize,par,token,device_authorization,userinfo,introspect,revoke,logout,jwks}` | OIDC provider (per issuer host) |
| `/login/start`, `/login/flows/{id}/…`, `/login/callback` | browser login flow JSON API (drives the hosted UI or your own) |
| `/api/v1/…` | management API (PAT, `oauthz:api` access token, or the browser session with `X-OAuthz-CSRF`) |
| `/scim/v2/…` | SCIM 2.0 |
| `/ui/…` | hosted UI (`/ui/login`, `/ui/account`, `/ui/console`) |
| `/healthz`, `/readyz`, `/metrics`, `/tls/ask?domain=` | probes, Prometheus, on-demand TLS check for reverse proxies |

Every route has a well-known name (`token`, `authorize`, `api`, `login`, `ui`, …) and can be served under another
path with `OAUTHZ_ROUTE_<NAME>` or `OAUTHZ_ROUTES` (JSON); discovery, links, cookies and the hosted UI follow. See
[Routes](docs/OPERATIONS.md#routes).

The management API covers tenants, tenant settings and providers, orgs (+ members, policy, branding),
domains, users (+ state, password, sessions, credentials, MFA reset, memberships, identities, tokens),
teams, custom roles, impersonation, projects, apps, service accounts and tokens, IdPs, SCIM tokens, signing keys, ReBAC,
Actions and audit. Its OpenAPI 3.1 document is served at `/api/v1/openapi.json` (generated from the router by
`scripts/gen-openapi.py`, with response schemas checked against every response in the test suite; after changing a
response shape, re-record them as described in `scripts/infer-response-schemas.py`).

## Deploy

The container image bundles the server and the hosted UI:

```bash
docker build -t oauthz .
# behind a Docker Hub rate limit: docker build --build-arg BASE_REGISTRY=mirror.gcr.io/library -t oauthz .
```

Ready-made configurations live in [`examples/`](examples/):

| | |
|---|---|
| [`examples/env/`](examples/env/) | annotated production and development environment files |
| [`examples/docker-compose/`](examples/docker-compose/) | Postgres + Redis + two replicas + Caddy; and a one-container trial |
| [`charts/oauthz/`](charts/oauthz/) | Helm chart: installs with no values (bundled Postgres, generated master key and passwords); external Postgres, Redis, ingress, built-in TLS, routes, HPA, PDB |
| [`examples/kubernetes/`](examples/kubernetes/) | Kustomize: Deployment (restricted PSS), Service, PDB, HPA, Ingress, NetworkPolicy, Redis |
| [`examples/reverse-proxy/`](examples/reverse-proxy/) | Caddy (wildcard + on-demand TLS for custom domains) and nginx |
| [`examples/webhook-receiver/`](examples/webhook-receiver/) | verifying signed Actions requests and adding token claims |

See [`docs/OPERATIONS.md`](docs/OPERATIONS.md) for the production checklist, backups, key rotation, upgrades and monitoring.

First start: the server creates the default tenant and a super-admin service account and writes its
token to `OAUTHZ_BOOTSTRAP_PAT_FILE` (mode 0600). Use it to create your first admin user:

```bash
PAT=$(cat bootstrap-admin.pat)
curl -H "authorization: Bearer $PAT" -H 'content-type: application/json' https://auth.example.com/api/v1/users \
     -d '{"email":"you@example.com","email_verified":true,"password":"<a long password>"}'
TENANT=$(curl -s -H "authorization: Bearer $PAT" https://auth.example.com/api/v1/me | jq -r .tenant_id)
curl -H "authorization: Bearer $PAT" -H 'content-type: application/json' https://auth.example.com/api/v1/authz/tuples \
     -d "{\"writes\":[\"tenant:$TENANT#admin@user:<user id>\"]}"
```

Then sign in at `https://auth.example.com/ui/`.

## Development

```bash
docker compose up -d                       # Postgres + Redis
set -a && . examples/env/development.env && set +a
(cd ui && npm ci && npm run build)         # or: npm run dev (proxies to :8080)
cargo run -p oauthz-server                 # binary: oauthz, serves ./ui/dist at /ui
```

With the development env, emails and SMS (including one-time codes) are written to the server log.

Tests (the HTTP tests need a Postgres server and create a throwaway database):

```bash
OAUTHZ_TEST_DATABASE_URL=postgres://oauthz:oauthz@localhost:5432/postgres cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
(cd ui && npm run build)
```

Set `OAUTHZ_TEST_REDIS_URL=redis://localhost:6379` to include the shared rate-limit
test. Browser tests (Playwright) start the server on a fresh database and drive the
hosted UI:

```bash
(cd ui && npx playwright install chromium)
OAUTHZ_TEST_DATABASE_URL=postgres://oauthz:oauthz@localhost:5432/postgres scripts/e2e.sh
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
ui/             hosted UI (React, Vite, React Router)
migrations/     Postgres migrations
examples/       deployment and integration samples
docs/           design, specification, operations
```
