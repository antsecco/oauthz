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

Early foundation. What exists today:

| Area | State |
|---|---|
| `oauthz-zid`: zid generation, parsing, typed ids, serde | ✅ done, tested |
| `oauthz-authz`: schema DSL, validation, check engine (direct, computed, tuple-to-userset, union/intersection/exclusion, wildcards, cycle-safe), built-in platform schema, in-memory store | ✅ done, tested |
| `oauthz-domain`: entities, membership policy inheritance and evaluation with step-up, branding inheritance, PAT/secret generation | ✅ done, tested |
| Postgres schema (`migrations/0001_init.sql`) | ✅ initial version |
| `oauthz-server`: config, migrations, default tenant bootstrap, Host → tenant/org resolution (custom domains, `{tenant}.{base}`, `{org}.{tenant}.{base}`), OIDC discovery, `/api/v1/context`, `/api/v1/branding`, health | ✅ done, integration tested |

### Roadmap

The discovery document already advertises the endpoints below, but they **do not exist yet**:

1. Signing keys and JWKS (per tenant, with rotation); ID and access tokens.
2. OAuth endpoints: authorize (code + PKCE), token, userinfo, revoke, introspect, logout, PAR, device flow, token exchange, client credentials.
3. Login flow API and React login app (identify → password/passkey → MFA → consent → org picker), with step-up from membership policies.
4. Passkeys (`webauthn-rs`), TOTP, email/SMS OTP, magic links.
5. Social and SSO connectors: generic OIDC/OAuth2, provider presets, SAML.
6. Management API (`/api/v1/...`, OpenAPI via `utoipa`) for tenants, orgs, teams, projects, apps, users, service accounts, PATs, domains, and authz tuples, plus the React admin console.
7. Postgres-backed `TupleStore` with a reverse index for `list_objects`.
8. Custom domain verification (DNS TXT) and optional built-in ACME.
9. Redis integration (sessions, rate limiting, cache invalidation).
10. Audit log export, webhooks, SCIM.

## Development

```bash
docker compose up -d          # Postgres + Redis
cp .env.example .env && set -a && . ./.env && set +a
cargo run -p oauthz-server    # binary: oauthz
curl localhost:8080/.well-known/openid-configuration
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
crates/server   HTTP server (binary `oauthz`)
migrations/     Postgres migrations
docs/           design documents
```
