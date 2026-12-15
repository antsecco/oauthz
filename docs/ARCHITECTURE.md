# oauthz — Architecture

A self-hostable, OIDC-compliant identity, authentication and authorization
platform written in Rust (backend) with a React UI.

> Status: implemented. This document is the source of truth for design
> decisions and describes the code on this branch.

---

## 1. Goals

- OpenID Connect / OAuth 2.1 provider: authorization code + PKCE, refresh
  tokens, client credentials, device authorization, backchannel
  authentication (CIBA), token exchange (RFC 8693), introspection, revocation, dynamic client registration,
  back/front-channel logout, PAR, DPoP.
- Multi-tenant: many isolated tenants in one deployment.
- Rich hierarchy: tenants → (nested) organizations → teams, projects.
- Relationship-based authorization (Zanzibar-style) for per-entity
  entitlements, exposed through a simple check/list API.
- Every login method: password, passkeys (WebAuthn), TOTP, email/SMS OTP,
  magic links, social (Google, GitHub, Apple, Microsoft, generic OIDC/OAuth2),
  enterprise SSO (OIDC, SAML 2.0), LDAP / Active Directory (password sign-in
  checked against the directory with a search-then-bind or a DN template).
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

- **Tenants are created only by super admins.** Super admins are principals
  of the default tenant holding `system:platform#super_admin`. They use the
  system API (`/api/v1/system/tenants`) and gain no implicit access inside
  other tenants. On first start, the configured bootstrap human user is made
  super admin and tenant admin; its password is provided through
  `OAUTHZ_BOOTSTRAP_ADMIN_EMAIL` and `OAUTHZ_BOOTSTRAP_ADMIN_PASSWORD`
  (mode 0600, never logged). Creating a tenant can also provision a
  `tenant-admin` service account and return its token once.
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

Every org can have its own URL: root orgs get `{org}.{tenant}.{base}`
automatically, and any org (nested ones included) can add custom domains.
The org API returns each org's sign-in `urls`. Hostnames under the
deployment base domain cannot be claimed as custom domains.

Custom domains are verified with a DNS TXT record
(`_oauthz-challenge.<domain>` = token) or HTTP-01. TLS can either be
terminated by a fronting proxy or by oauthz itself (`OAUTHZ_TLS_LISTEN`),
which orders certificates on demand from an ACME CA with TLS-ALPN-01 for every
host it serves and keeps them, sealed, in Postgres for all replicas. The OIDC issuer is **per host**, so each custom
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
  subject)` and schema-validated, atomic tuple writes and deletes. Tuples
  live in Postgres, so a check reads committed state (no consistency tokens
  are needed). `list_objects` expands backwards from the subject through
  the subject index (usersets, computed relations, tuple-to-userset links)
  and confirms each candidate with `check`, so its cost follows what the
  subject can reach, not the number of objects.
- A built-in schema models platform permissions (who can manage which org),
  and tenants can extend it with their own types for their own products.
- Roles are sugar: a role is a named set of relations granted at a scope.
  A custom role (`role:<id>`, table `roles`) belongs to the tenant or an org
  and lists the built-in relations it imports. Each import is a tuple
  `<scope>#<perm>@role:<id>#assignee`; assigning the role writes
  `role:<id>#assignee@<principal>`. Nothing else in the engine changes. You
  may only put permissions into a role, or assign it, that you hold yourself
  on that scope (tenant admins may delegate anything).
- `impersonator` is its own relation on `system`, `tenant` and `org` (org
  impersonation flows down from parent orgs and from the tenant). Super admins
  hold it on the platform; tenant and org admins do **not** imply it.

### 6.1 Impersonation

1. `POST /api/v1/users/{id}/impersonate` (or `/system/tenants/{id}/impersonate`
   for platform support) checks `can_impersonate` and the escalation guards
   (no super admins, no self, no users with more rights than the
   impersonator, no nesting, recent authentication required), records
   `impersonation.requested` in both tenants and returns a URL with a
   single-use ticket (120 s) for the target tenant's host.
2. `GET /login/impersonate?ticket=` creates a session for the target with
   `sessions.impersonation_id` set, moves the impersonator's cookie to
   `__Host-oauthz_session_prev` (no prefix on http), and records `impersonation.started`.
3. While it runs, `Auth` carries the impersonation: audit actors get
   `impersonator`, tokens get `act` {sub, impersonation_id, name, email,
   tenant_id}, and `forbid_impersonation()` blocks credential, MFA, consent,
   token and secret changes.
4. Stop, logout, session revocation, an admin's `DELETE /impersonations/{id}`
   or expiry (housekeeping) ends it, revokes its session and tokens, and
   restores the impersonator's session. The UI shows a banner and watermark
   on every page while `/me` reports an impersonation.

## 7. Authentication

- **Flows**: the login UI is a client of a server-driven *flow API*
  (`/api/v1/flows/{id}`). The server returns the current step (identify,
  password, passkey, choose IdP, MFA, consent, org picker, …) plus allowed
  actions. The UI only renders steps, so any UI (ours, a customized one, a
  native mobile app) can drive login safely.
- **Building blocks** (`crates/authn`, used by the login flow):
  - TOTP (RFC 6238, verified against the RFC test vectors), with replay
    protection: the last accepted time step is stored per credential.
  - Email/SMS one-time codes. Codes are stored as an HMAC under a server-held
    key, bound to the challenge id, with a TTL and an attempt limit.
  - CAPTCHA: reCAPTCHA v2, reCAPTCHA v3 (score and action checks), hCaptcha,
    Cloudflare Turnstile. Every provider also checks the hostname.
  - Passkeys (`webauthn-rs`): registration, login, and usernameless login
    with conditional UI. The relying party is the sign-in host, so each
    custom domain is its own RP.
  - Delivery: SMTP (lettre), the HTTP APIs of common email services
    (`sender::api`; SES requests are signed with AWS SigV4), Twilio, and a
    generic signed-HTTP provider for email and SMS (any vendor), plus a log
    provider for development.
- **Social / SSO**: generic OIDC and OAuth2 connectors, a table of presets
  for well-known providers (`login/social.rs`: issuer or endpoints, scopes,
  client authentication, claim paths), a SAML 2.0 SP (`oauthz_authn::saml`: a narrow XML-DSig
  verifier with its own exclusive C14N over `roxmltree`, so no libxml2/xmlsec
  dependency; XML Encryption for encrypted assertions, RSA-OAEP and AES-GCM/CBC
  on aws-lc-rs; HTTP-Redirect signing; Single Logout in both directions). Each
  SAML IdP gets its own SP key pair (sealed) and certificate, published in the
  SP metadata. IdPs can be tenant- or
  org-scoped. Account linking happens on verified email or an explicit link.
- **Sessions**: server-side, stored in Postgres, cached in Redis when it is
  configured. Each session records an auth event log (method, IdP, time) used
  for `auth_time`, `amr`, `acr` and requirement checks.
- **Passwords**: argon2id; a per-tenant policy (minimum length, optional
  breached-password check by k-anonymity range query, failing open).
  Forgotten passwords are reset with an emailed recovery code; administrators
  can instead send a single-use invitation link (only its hash is stored).

## 8. Machine identities

- **Service accounts**: a principal of type `sa`, belonging to a tenant and
  optionally an org. They authenticate with client credentials, private_key_jwt,
  or a PAT.
- **Personal access tokens**: opaque tokens `oaz_pat_<random>`, stored only
  as a SHA-256 hash. Scoped (scopes + optional org restriction), with an
  expiry and a last-used timestamp. They can be exchanged for a short-lived
  JWT via token exchange, or used directly as bearer tokens (introspected).

## 9. Tokens and keys

- Signing keys per tenant (RS256 default; ES256 and EdDSA available),
  generated lazily on first use, sealed at rest, with rotation. Rotated
  keys stay published for 24 h. JWKS is published per issuer. `kid` is the
  RFC 7638 thumbprint.
- Access tokens: JWT, RFC 9068 profile (`typ: at+jwt`), 15 min, with
  `tenant_id`, `org_id` and `sid`. Revocation deny-lists the `jti`, and
  tokens bound to an ended session are rejected.
- ID tokens: 1 h, with `nonce`, `at_hash`, `auth_time`, `amr`
  (RFC 8176), `sid` and `org_id`.
- Refresh tokens: opaque (`oaz_rt_…`, stored hashed), rotating within a
  family, with reuse detection that revokes the family. Bound to the
  session and org, and re-checked on every use: user active, session
  live, still a member.
- Authorization codes: 60 s, single use, bound to client, redirect URI,
  PKCE challenge, session and org. Replaying a code revokes what it
  produced.
- Login flows are bound to the browser by a random `SameSite=Lax` cookie
  scoped to `/login`. Only its hash is stored.
- Client authentication: `client_secret_basic`, `client_secret_post`,
  `private_key_jwt` (assertions verified against the app's registered JWK
  set, single-use `jti`) or `none`; an app may pin one method. Client keys
  are post-quantum: registration accepts only ML-DSA (FIPS 204) public keys
  (`kty` `AKP`), and assertions and DPoP proofs signed with anything else
  are refused (`oauthz_oidc::pq`). oauthz's own token signing keys stay
  classical (RS256, ES256, EdDSA) until client libraries can verify ML-DSA.
- DPoP (RFC 9449): a proof at the token endpoint binds the access token
  (`cnf.jkt`, `token_type: DPoP`) and a public client's refresh token to the
  proof key. UserInfo and the management API then require the `DPoP` scheme
  with a fresh proof (`ath`, matching key) on every request. Proof and
  assertion `jti`s are recorded in `used_jtis` until they could no longer be
  accepted.
- Mutual TLS (RFC 8705): `tls_client_auth` (a chain to
  `OAUTHZ_CLIENT_CERT_CA_FILE` and the registered subject) and
  `self_signed_tls_client_auth` (a certificate registered in `jwks` as
  `x5c`). The certificate comes from the HTTPS listener (whose `optional`
  mode accepts any certificate in the handshake and leaves the decision to
  the application) or from a header that only listed proxy addresses may
  set (`client_cert.rs`). Apps with
  `tls_client_certificate_bound_access_tokens` get `cnf.x5t#S256` in their
  access tokens (and public clients' refresh tokens), checked by UserInfo
  and the management API next to DPoP's `cnf.jkt`.
- Request objects (JAR, RFC 9101): `request` at `/oauth/authorize` or
  `/oauth/par` is verified against the app's registered ML-DSA keys
  (`oauthz_oidc::proof::verify_request_object`) and its parameters replace
  the query or form. A pushed signed request is stored marked as signed, so
  apps with `require_signed_request_object` accept it; a plain pushed request
  is stored flat, all strings, and cannot imitate the mark. Request objects
  by reference are not fetched.
- PAR (`/oauth/par`) stores the authorization parameters for 60 s behind a
  single-use `request_uri` bound to the client; `/oauth/authorize` then runs
  its normal checks on them.
- Device grant: `/oauth/device_authorization` issues a device code and a
  short user code; the user approves at `/ui/device` under the same rules as
  an authorization request (account, org restriction, membership, policy).
- Backchannel authentication (OpenID CIBA, poll and ping modes): a
  confidential client names a user at `/oauth/bc-authorize` (`login_hint` or
  `id_token_hint`) and gets an `auth_req_id`. The user hears of it by email,
  SMS or, through the audited `user.backchannel_authentication_requested`
  event, an Actions target, and approves at `/ui/ciba` from their own
  session under the device grant's rules; only that user can open the
  request. The client polls the token endpoint, or in ping mode is called
  back with the `auth_req_id` (its callback details are stored sealed).
  The tokens come from the approving session.
- Token exchange (RFC 8693) lets a confidential client trade a user access
  token issued to or for it for one with fewer scopes or another app of the
  tenant (or a registered RFC 8707 resource indicator) as audience. The
  result keeps `sub`, `sid`, `org_id` and `act`, never outlives the original,
  and has no refresh or ID token. With an `actor_token` (for example the
  client's own client-credentials token) it is delegated: a nested `act`
  names the actor on top of any earlier actor.
- Resource indicators (RFC 8707): an app may register a `resource_uri`;
  `resource` on any token request makes that URI the access token's `aud`.
- Front-channel logout: `/oauth/logout` renders hidden iframes to the
  session's apps' `frontchannel_logout_uri` (with `iss` and `sid`) before
  redirecting; back-channel logout tokens are sent for every session end.
- Actions `function:pre_access_token` / `pre_id_token` / `pre_userinfo`
  may add claims. Protected claims (`iss`, `sub`, `aud`, `exp`, …) cannot
  be changed.

## 10. API

- REST + JSON, resource-oriented, under `/api/v1`. Every resource is
  addressed by its zid: `GET /api/v1/orgs/zid:eu1:org:…`.
- Keyset list pagination (`?after=<id>&limit=<n>`, responses carry `next`;
  permission-filtered lists page over what the caller can see), filtering,
  and errors in RFC 9457 `application/problem+json` format.
- An OpenAPI 3.1 document at `/api/v1/openapi.json`, generated from the
  router and the handlers' request types by `scripts/gen-openapi.py`. A test
  fails if a routed operation is missing from it (or a documented one is no
  longer routed), and CI checks the committed file is current. Response
  schemas are inferred from the responses the HTTP test suite records
  (`scripts/infer-response-schemas.py`, completed with the Rust field
  types), and the suite checks every successful response against them, so
  a changed response shape fails the tests until the schemas are
  regenerated. There is no
  bundled interactive viewer; any OpenAPI tool can load the URL.
- Admin APIs authenticate with OAuth2 bearer tokens (the platform's own
  tokens), so the admin console is just another OIDC client.

## 11. UI

- `ui/` is one React + TypeScript single-page app (Vite, React Router) with three areas
  under the `/ui` base path:
  - `/ui/login?flow=<id>`: the hosted login. It drives the browser login flow purely
    through the JSON flow API (`/login/flows/{id}/…`), so a custom login UI hosted
    elsewhere can do exactly the same.
  - `/ui/account`: self-service (profile, verification, password, TOTP, passkeys,
    recovery codes, sessions, connected apps, personal access tokens, activity).
  - `/ui/console`: administration, gated by the permissions in `/api/v1/me`. The
    server enforces every permission independently.
- The server serves the built bundle from `OAUTHZ_UI_DIR` (the container image ships
  it at `/usr/share/oauthz/ui`), with an SPA fallback and immutable caching for hashed
  assets. The UI calls the management API with the session cookie and the
  `X-OAuthz-CSRF` header; a `reauthentication_required` error sends the user through
  `/login/start?prompt=login` and back.
- **Per-tenant / per-org customization**, resolved through org-tree inheritance:
  1. Theme tokens (colors, radius, fonts, logo, favicon, dark-mode overrides).
  2. Text/i18n overrides for every string (`texts[locale][key]`).
  3. Custom CSS.
- A fully custom login app, built from `ui/` or from scratch, replaces the bundle in
  `OAUTHZ_UI_DIR` for the whole instance (not per tenant) and drives the flow API on the
  same origin. A tenant can instead set `custom_login_url`: flows are sent to that page,
  which drives the flow API cross-origin with a flow handle (an HMAC of the flow and its
  browser binding, carried in the URL fragment), and the flow is finished back on oauthz
  at `/login/flows/{id}/resume`, where only the binding cookie counts and the user
  confirms the account (so a leaked handle cannot pick it; once a handle has been used,
  the flow records it and no cookie-only path finishes without that confirmation). Only the tenant
  sets it, because users are tenant-wide; see
  [UI_CUSTOMIZATION.md](UI_CUSTOMIZATION.md#a-login-page-on-another-origin).
- The UI fetches `GET /api/v1/branding` (resolved for the current host) at boot, so a
  custom domain gets its org's look without a rebuild.

## 12. Storage

- PostgreSQL is the source of truth, accessed with plain `sqlx`
  (migrations in `migrations/`). We considered an Ent-style ORM:
  SeaORM 2.0 is the closest Rust match, with an entity-first schema. We
  chose plain SQL anyway because Ent's privacy policies and hooks are
  replaced here by ReBAC and audited transactions, and the hot paths
  (`SKIP LOCKED` outbox, partial unique indexes, GIN ancestry, tuple graph
  queries) are clearer in SQL.
- Secrets at rest are sealed with AES-256-GCM under a master keyring
  (`OAUTHZ_MASTER_KEYS`, newest first). Each ciphertext names its key, so
  keys rotate without downtime: `oauthz rekey` re-seals everything under the
  newest key. Hash keys (OTP codes, recovery codes) derive from a secret kept
  sealed in `deployment_secrets`, so they do not change on rotation.
- Redis is optional. Today it shares rate-limit windows across replicas
  (falling back to per-process windows if it is unreachable). The Actions
  worker is woken through Postgres `LISTEN/NOTIFY`.
- See §15 for auditing and §16 for Actions.

## 13. Crate layout

| crate            | purpose                                               |
|------------------|-------------------------------------------------------|
| `oauthz-zid`     | zid type: generation, parsing, serde                  |
| `oauthz-authz`   | ReBAC schema, tuple store trait, check engine         |
| `oauthz-domain`  | entities, policies, domain logic (storage-agnostic)   |
| `oauthz-store`   | Postgres repositories, audited transactions, outbox   |
| `oauthz-authn`   | TOTP, OTP, CAPTCHA, passkeys, email/SMS delivery      |
| `oauthz-tls`     | the TLS policy (TLS 1.3 only, ML-KEM key exchange, strict or loose), the process-wide rustls provider, the Postgres TLS relay |
| `oauthz-logic`   | dependency-free security decisions, Kani-verified     |
| `oauthz-oidc`    | keys/JWKS (aws-lc-rs), JWS/JWT, PKCE, redirect/scope, client assertions and DPoP proofs |
| `oauthz-server`  | axum HTTP server, OIDC endpoints, API, SCIM 2.0, SAML/LDAP sign-in, config; the `oauthz` binary (`serve`, `healthcheck`, `rekey`, `version`, and the management CLI in `cli.rs`) |

## 14. Decisions log

- User profile: free-form `metadata` JSON (no per-tenant schema).
- Storage: plain sqlx + Postgres (see §12).
- Core model: CRUD plus a transactional audit log, not event sourcing.
- UI: Vite + React Router.
- SCIM 2.0 inbound provisioning is required (§17).
- JOSE: implemented directly on aws-lc-rs (no JWT crate), for control over
  algorithm confusion and key formats.
- Verification: security decisions live in `oauthz-logic`, which has no
  dependencies and is proven with Kani. Other crates delegate to it, so
  the proofs cover production paths (see SPECIFICATION.md §27).
- Impersonation is a separate permission, not part of `admin`, and starts
  only from an interactive session with a reason and a time limit; tokens
  say who is acting with RFC 8693 `act`.
- Requirements are written in EARS in `docs/SPECIFICATION.md`, per flow
  and per flow combination.
- Observability: Prometheus metrics, JSON logs, and OpenTelemetry traces
  configured only by the standard `OTEL_*` variables (OTLP/HTTP, W3C trace
  context in and out). Spans never record query strings.
- TLS: one policy (`oauthz-tls`) for every connection, installed as the
  process-wide rustls provider so libraries that build their own
  configurations (lettre, ldap3, instant-acme, the OTLP exporter) follow it.
  The provider holds only TLS 1.3 suites, so nothing can negotiate TLS 1.2.
  Post-quantum strict by default: key exchange is where "record now, decrypt
  later" bites, so it moves first; certificates stay classical until CAs and
  clients support ML-DSA. sqlx takes no TLS configuration, so it is built
  without TLS and Postgres TLS goes through a relay on a private Unix socket.
- Token exchange is limited to downscoping, audience changes and delegation
  of tokens the client already holds; impersonation by exchange is
  deliberately not offered (impersonation starts from a reviewed browser
  session with its banner, watermark and time limit).

## 15. Auditing

Auditing is enforced by the write path, not left to convention:

- Every repository write takes an `AuditedTx`. Its `commit()` inserts the
  recorded events **in the same transaction** as the change, and refuses to
  commit a transaction that recorded no event (`StoreError::Unaudited`).
- Each event stores: type (from a typed catalog, e.g. `org.created`),
  tenant, org, actor (type, id, and the credential used, e.g. a PAT id),
  resource (type and id), request id, client IP, user agent, payload, and
  time.
- `audit_events` is append-only at the database level: a trigger rejects
  `UPDATE` and `DELETE`. Deletion happens only through retention
  (`oauthz.audit_retention`) or when the tenant is deleted.
- Security events with no data change (failed logins, OTP sent) use
  `audit::record`.
- Query API: `GET /api/v1/audit`, filterable by type or group (`org.*`),
  actor, resource and org, with cursor pagination. Tenant admins see
  everything; org admins see their org's events.
- System operations (tenant creation) are recorded both in the system
  tenant and in the affected tenant.
- Streaming (`audit_stream.rs`): an `AFTER INSERT` trigger on
  `audit_events` queues each event for every sink registered in
  `audit_sinks` (`audit_sink_queue`, same transaction). Per-sink workers
  claim the oldest queued rows with `FOR UPDATE SKIP LOCKED`, ship them as
  JSON Lines (HTTP, TCP, file, stdout) while holding the locks, and delete
  them only after the sink accepted the batch: at-least-once delivery that
  survives crashes and scales across replicas.

## 16. Actions (webhooks), modeled on Zitadel Actions v2

- **Targets**: an endpoint, a type, a timeout, `interrupt_on_error`, and an
  HMAC signing key that is sealed at rest and shown once. Types:
  - `webhook`: waits for a 2xx response.
  - `call`: waits, and the response body replaces the payload.
  - `async`: fire and forget.
- **Executions**: a condition mapped to an ordered list of targets.
  Conditions:
  - `event:*`, `event:<group>.*`, `event:<type>`
  - `function:<pre_userinfo|pre_access_token|pre_id_token|pre_saml_response>`
  - `request:` / `response:` with `*`, `<service>.*` or `<operation>`
- **Event delivery** uses a transactional outbox. Committing an
  `AuditedTx` inserts one delivery row per matching target, in the same
  transaction, and sends a NOTIFY. Workers claim deliveries with
  `FOR UPDATE SKIP LOCKED` and a lease, so multiple nodes are safe and a
  crashed worker's batch is retried. Failures back off exponentially
  (5 s to 1 h, 10 attempts). Delivery history is exposed per target.
- **Synchronous calls** (`invoke_sync`) run the most specific matching
  execution's `call` targets in order, chaining the payload through them.
  Function hooks are invoked from token/userinfo issuance (once those
  exist). Request/response interception is defined in the model but not
  yet wired into the API middleware.
- **Signatures**: `Oauthz-Signature: t=<unix>,v1=<hex HMAC-SHA256(key, "t.body")>`.
  A verifier lives in `oauthz_domain::webhook`.

## 17. SCIM 2.0

- One SCIM endpoint per issuer at `/scim/v2/`, covering `Users`, `Groups`
  (mapped to teams), `ServiceProviderConfig`, `Schemas` and `ResourceTypes`.
- Authentication: a SCIM bearer token (`oaz_scim_…`, stored hashed), created
  in the console. A tenant-wide token manages every user; an org-bound token
  sees only that org's members, adds users it creates to the org (membership
  source `scim`), maps Groups to the org's teams, and on DELETE removes the
  membership only.
- Every change runs in an audited transaction like any other mutation.
