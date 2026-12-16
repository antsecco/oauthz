# Changelog

All notable changes are listed here, newest first. Versions follow
[Semantic Versioning](https://semver.org/); while in alpha, any release may
change the configuration, API or database schema (migrations are applied
automatically on start).

## Unreleased
- Helm chart: `/tmp` is now a disk-backed `emptyDir` instead of a
  memory-backed one, so it no longer counts against the pod's memory.
- The hosted console has a new layout: the sidebar groups its pages (Identity,
  Applications, Authentication, Access control, Integrations, Monitoring,
  Tenant) with icons, and shows the signed-in person at its foot. Tenant
  settings are split into Sign-in & sessions, General and Branding pages, an
  organization's sections sit in a grouped side menu, and forms line their
  fields up on a grid.
- Security: setup-link, impersonation and system routes are now rate-limited
  like the rest of the API. Every route draws from a budget by default, except
  health probes, metrics, `/tls/ask`, the static UI and `/.well-known/` metadata.
- Signing in with an email address, and linking a provider by email, no longer
  depend on the address's case: `Bob@Example.com` finds `bob@example.com`.
- Fixed: the token endpoint no longer holds a database transaction (and the
  lock on a code, refresh token, device code or CIBA request) while it mints
  tokens. Minting reads keys and settings and runs the `pre_access_token` and
  `pre_id_token` Actions functions; under load, requests holding one pooled
  connection while waiting for another could exhaust the pool. A redemption
  now checks and mints first, checks the user's membership again, then locks
  the row and stores the result only if it is unchanged and unexpired
  (starting over, up to three times, if it changed). Device and CIBA polls
  that race each other still answer `slow_down`.
  Revocation and CIBA's `/oauth/bc-authorize` (which now notifies the user
  before storing the request) likewise open no transaction before their
  reads.
- Fixed: device and CIBA grants refuse tokens to a user who left the
  request's organization after approving, as authorization codes already did.
- Fixed (CIBA): `client_notification_token` must be an RFC 6750 bearer token;
  a ping goes only to the endpoint registered when the request was made; the
  decision event names the request's organization; a decision after the
  request expired is refused; only an endpoint's origin is logged (also for
  back-channel logout), as its path or query may hold a credential; a non-2xx answer to a
  ping is logged as a failure; an HTTP email or SMS provider that answers a
  redirect has not delivered the message.
- The TypeScript SDK's `usersCreate` now requires a `username` or an `email`,
  as the server does, and the OpenAPI document says so. The API reference names
  the setup-link and registration-token revocation endpoints correctly.
- The React SDK workspace picker supports custom captions and select controls,
  including Ant Design Select.

- Added the `@oauthz/react` SDK with OIDC sign-in and sign-out buttons, an
  immediate workspace picker, and a route guard that checks for session revocation.
- Tenant and organization branding can set a logo link. The link inherits
  from the parent branding and defaults to `/`.

- Added: client-initiated backchannel authentication (OpenID CIBA Core,
  poll and ping modes). A confidential app with the
  `urn:openid:params:grant-type:ciba` grant asks at `/oauth/bc-authorize` to
  sign in a user it names (`login_hint` or `id_token_hint`), with an optional
  `binding_message`. The user is told by email, SMS or an Actions webhook
  (the app's `backchannel_user_notification`) and approves on the new
  `/ui/ciba` page. Apps set the delivery mode and ping endpoint in the
  console, the API, dynamic client registration and Terraform.

- Added: a Workspace page to select a working organization and optional project.
  OAuth sign-ins through the session carry the selected IDs in token claims
  and validation responses.

- Added: register OAuth clients directly under a tenant or organization,
  with their own client IDs and redirect URIs. Organization-owned clients
  default to their owner's organization context.

- Added: signed-in users can create organizations they own and manage direct
  project roles from the console.
- Fixed: recently registered users can sign in with their email and password
  before email verification. When email delivery is configured, sign-in
  prompts for verification.
- Changed: first start now requires a configured human platform admin. The
  bootstrap account receives a random PAT written to the existing one-time
  PAT file; Helm can read the account email and password from a Kubernetes
  Secret.
- Changed: TOTP is the default required MFA factor. Email OTP and magic links
  default to off, and email sign-in, verification and MFA are unavailable
  without a configured email provider.
- Fixed: built-in HTTPS accepts a trusted `X-Forwarded-Host` as the public
  authority when a gateway connects using an internal service hostname.
- Changed: CI tests the Rust workspace and builds and smoke-tests each image
  architecture on a matching native runner, then publishes one
  multi-architecture image.
- Removed: the separate Minimal image build and its CI, release tags, and
  release assets.

- Fixed: the chart's test pod stays after a passing `helm test`, so
  `helm test --logs` can always read it (the next run replaces it).
- Added: mutual-TLS client authentication and certificate-bound tokens
  (RFC 8705). Apps can authenticate with `tls_client_auth` (a certificate
  from a trusted CA with the registered subject) or
  `self_signed_tls_client_auth` (a certificate registered in `jwks`), and
  have their tokens bound to the certificate
  (`tls_client_certificate_bound_access_tokens`, `cnf.x5t#S256`), in the
  console, the API, dynamic client registration and Terraform. Certificates
  come from the HTTPS listener, where the new `OAUTHZ_MTLS=optional` asks for
  them without requiring them, or from a TLS-terminating proxy:
  `OAUTHZ_CLIENT_CERT_HEADER` and `OAUTHZ_CLIENT_CERT_PROXIES`.
  `OAUTHZ_CLIENT_CERT_CA_FILE` sets the CAs for `tls_client_auth`.
- Added: setup links. An org admin creates a time-limited link (Setup links
  in the org's console page, or `/api/v1/orgs/{id}/setup-links`) that lets a
  customer's IT admin, without an account, configure the org's SAML or OIDC
  identity provider and create its SCIM tokens on the hosted UI's setup
  page. The token stays in the URL fragment; links can be revoked, and what
  they configured stays. New route name `setup` (`/setup`).
- Added: a TypeScript SDK (`sdk/typescript`, `@oauthz/sdk`) with a typed
  method for every management API operation, generated from `openapi.json`,
  cursor pagination and RFC 9457 errors as `OauthzError`. See `docs/SDK.md`.
- Added: a Terraform provider (`terraform/`) for organizations, projects and
  apps, with import and drift detection. It reads the CLI's settings
  (`OAUTHZ_URL`, `OAUTHZ_TOKEN[_FILE]`, client certificates for mutual TLS).
  It is built from this repository until it moves to a
  `terraform-provider-oauthz` repository for the registry. See
  `docs/TERRAFORM.md`.
- Added: a management CLI. `oauthz <group> <command>` calls the management
  API of a tenant (`OAUTHZ_URL`, with `OAUTHZ_TOKEN` or `OAUTHZ_TOKEN_FILE`):
  a command for every operation, built from the bundled OpenAPI document,
  with typed options, `--data`, `--paginate` and `oauthz api` for any
  request. Tokens go only over HTTPS or to this machine; a client certificate
  (`OAUTHZ_CERT_FILE`, `OAUTHZ_KEY_FILE`) reaches servers under mutual TLS.
  See `docs/CLI.md`.

- Added: rich authorization requests (RFC 9396). Tenants declare
  `authorization_details_types` (settings, or the console's Login &
  sessions page) and apps list the types they may request; clients send
  `authorization_details` at `/oauth/authorize`, in pushed requests and
  signed request objects, and with client credentials. Users consent to each
  detail on every request; the details come back in the token response, the
  access token's `authorization_details` claim and introspection, and can be
  narrowed at the token endpoint. Discovery advertises
  `authorization_details_types_supported`.
- Added: dynamic client registration (RFC 7591) and client management
  (RFC 7592). Project editors create initial access tokens (console:
  project → Registration tokens, or
  `/api/v1/projects/{id}/registration-tokens`), optionally expiring or
  limited in uses; apps register at `/oauth/register` (advertised as
  `registration_endpoint`) under the console's rules and manage themselves
  with their registration access token. New route name: `register`.
- Changed: the logos in `assets/` are under the
  [Ant Security brand licence](https://github.com/antsecco/brand/blob/main/LICENSE),
  not the Elastic License 2.0 (`assets/LICENSE`).
- Added: sign-in analytics. `GET /api/v1/analytics/sign-ins?days=N` and a
  console page (Security → Sign-in analytics) show successful and failed
  sign-ins, the success rate, MFA adoption, the method mix, failure reasons
  and a daily trend, counted from the audit log. Step-ups are counted apart.
- Added: signed request objects (JAR, RFC 9101). Clients may send the
  authorization request as a JWT signed with one of their registered ML-DSA
  keys, in `request` at `/oauth/authorize` or pushed to `/oauth/par`; only
  the object's parameters are used. Apps can require it
  (`require_signed_request_object`, needs `jwks`; a console checkbox).
  Discovery now advertises `request_parameter_supported` and
  `request_object_signing_alg_values_supported`. Invalid objects are
  refused with `invalid_request_object` (previously every request object
  was refused with `invalid_request`).

- Added: sign-in risk signals. Each sign-in scores points for a new device
  (recognised by a long-lived device cookie), a new network and recent
  failed attempts; tenants choose (`risk` in the tenant settings) whether a
  risky sign-in is allowed, asked for a second factor or blocked, and can
  email users about sign-ins from new devices. Users see and remove their
  known devices on the account's Devices & sessions page
  (`/api/v1/me/devices`). Off by default.

- Added: a tenant's own sign-in page. With `custom_login_url` set in the
  tenant's branding, sign-ins go to that page, which drives the login flow
  API from its origin with a flow handle; the flow is finished on oauthz,
  only in the browser that started it. Organizations can no longer set
  `custom_login_url`.

- Changed: client keys must be post-quantum. Apps register only ML-DSA
  (FIPS 204) public keys for `private_key_jwt` (JWK `kty` `AKP`, `alg`
  `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`), and client assertions and DPoP
  proofs signed with RSA, EC or Ed25519 keys are refused. Discovery
  advertises only the ML-DSA algorithms for client signatures. Apps
  registered with classical keys must replace them; until then their
  `private_key_jwt` authentication fails. oauthz's own token signing keys are
  unchanged.
- Changed: the container image runs a static (musl) binary on distroless
  `static-debian13` instead of glibc on `base-nossl-debian12` plus libgcc.
  The image no longer contains libc, libgcc or gcc-12-base, which accounted
  for 44 of the 48 scanner findings in the last image; the rest (CA
  certificates, time zone data) are fixed by base image refreshes.
  The static binary uses mimalloc, which keeps its throughput level with the
  glibc build (musl's own allocator cut it to a third under load).
- Fixed: multi-architecture image builds on `main` could fail when amd64 and
  arm64 unpacked the same crate into a shared Cargo cache at once.
- Docs: `docs/UI_CUSTOMIZATION.md`, a guide to branding, themes, custom CSS,
  text overrides and serving your own UI build. The console's hint for the
  custom login page URL now says the server does not redirect there yet.
- Added: `OAUTHZ_CONFIG_FILE`, a YAML file of settings under the same names
  as the environment variables (which win over it). `oauthz.yaml` lists every
  setting with its default; `docs/CONFIGURATION.md` explains them and
  `docs/QUICKSTART.md` goes from nothing to a first sign-in.
- Added: sign-in presets for well-known providers, configured with a client ID
  and secret: LinkedIn, Slack, Twitch, Salesforce, Yahoo, LINE, Kakao, Dropbox,
  Hugging Face, Facebook, X, Discord, Amazon, Spotify, Bitbucket, Reddit, Zoom,
  PayPal, Atlassian and NAVER, and Okta, Auth0, OneLogin and ZITADEL by their
  `domain`, Keycloak and Amazon Cognito by their issuer.
- Added: generic OAuth 2.0 claim mappings may name nested claims
  (`data.id`, `images.0.url`), and `trust_email` applies to OAuth 2.0 and
  OpenID Connect providers too.
- Added: email through the APIs of SendGrid, Mailgun, Postmark, Amazon SES,
  Resend, Brevo, SparkPost, Mailjet and Mailchimp Transactional, configured with
  an API key and sender (tenant console or `OAUTHZ_EMAIL_PROVIDER`).
- Added: post-quantum TLS. `OAUTHZ_PQC_ENABLED` (default true) and
  `OAUTHZ_PQC_MODE` (`strict`, the default, or `loose`; Helm `pqc.enabled`,
  `pqc.mode`) set what every TLS connection may negotiate, from one place,
  the new `oauthz-tls` crate. Strict allows only ML-KEM key exchange
  (`X25519MLKEM768` and others) and 256-bit ciphers; loose prefers them.
- Changed: every TLS connection, inbound and outbound, is TLS 1.3 only;
  TLS 1.2 peers are refused.
- Changed: Postgres TLS follows the same policy through a local relay
  (sqlx is built without TLS). In strict mode a database off the host must
  use `sslmode=require`, `verify-ca` or `verify-full`; the Compose examples
  and the chart's bundled Postgres set `OAUTHZ_PQC_MODE=loose`, and the chart
  refuses strict mode with the bundled Postgres.
- Changed: in strict mode SAML encrypted assertions need 256-bit content
  encryption, and SP metadata no longer offers `aes128-gcm`.
- Changed: LDAP always trusts the public roots plus
  `OAUTHZ_CLIENT_TLS_CA_FILE`, not the system store; SMTP builds its TLS
  settings only for `tls` and `starttls`.

- Fixed: replacing a SCIM group's members also removed the team's
  service-account members, which SCIM does not manage; they are now kept.
- Fixed: on first start, if the default tenant's creation event could not
  be recorded, the tenant stayed without it and later starts never
  recorded it; the tenant and its event are now committed together.
- Security: serde_json is updated to 1.0.157 (RUSTSEC-2026-0649,
  RUSTSEC-2026-0650: unchecked `RawValue` input and stack overflow on
  deeply nested JSON).
- Fixed: the OpenAPI document described an impersonation's `actor_email`
  as always a string; it is `null` when the impersonator has no email
  address.
- Fixed: with built-in HTTPS, a request without a `Host` header was
  answered by the default tenant instead of the tenant named in the TLS
  server name it connected with.
- Fixed: a DPoP proof or `private_key_jwt` client assertion with an
  extreme `iat` overflowed the freshness check: debug builds panicked,
  and release builds let such a DPoP proof through to a later check
  that happened to refuse it. Both checks now refuse it.
- Fixed: a SAML Single Logout request that could not end the browser's
  session answered PartialLogout but still cleared its session cookie;
  the cookie now stays until the session has really ended.
- Changing your password now sends a back-channel logout to the apps of
  the other sessions it ends.
- Fixed: token, introspection and revocation requests answered
  `invalid_client` when the client could not be looked up for a storage
  fault (and `invalid_grant` when the user could not be), and revoking an access token answered 200 without revoking it
  when the signing keys could not be loaded; both now answer 500
  `server_error`.
- Fixed: a token exchange answered `invalid_grant` or `invalid_target`
  when the subject's user or the audience app could not be looked up for a
  storage fault; it now answers 500 `server_error`.
- Fixed: starting a one-minute impersonation reported a 120-second ticket
  (`ticket_expires_in`); the ticket lasts only as long as the
  impersonation, and the response now says 60.
- Fixed: a `function:` execution that lists a target more than once
  calls it once per listing; the repeats were dropped.
- Fixed: impersonations whose session had already been purged were not
  expired; they now expire and record their end once.
- Fixed: an instance waiting for another's ACME order could overrun its
  time budget by up to two seconds.
- The OpenAPI document allows `admin: null` in the response to creating
  a tenant without `create_admin`.
- The token endpoint answers a `grant_type` it does not implement with
  `unsupported_grant_type`; it answered `unauthorized_client`.
- The client certificate (`OAUTHZ_CLIENT_TLS_CERT_FILE`) is presented
  to SMTP relays; building the SMTP TLS settings failed with
  `BadEncoding` whenever one was configured, so no email was sent.
- Fixed: redeeming an impersonation link after the user was
  deactivated or the impersonator signed out answered 500 instead of
  refusing it; it now ends the impersonation and records why.
- Fixed: impersonation housekeeping failed, and stopped expiring
  impersonations, when an expired link had never been redeemed.
- GitHub providers accept their endpoints, for GitHub Enterprise Server, and
  Microsoft providers accept `issuer`, for national clouds.
- SCIM filters on the work email (`emails[type eq "work"].value eq "…"`)
  are accepted; they were rejected as malformed. Other email selectors
  are refused with `invalidFilter`.
- GitHub providers find the `/emails` endpoint after the userinfo path
  when its URL has a query string.
- Approving consent asked for by `prompt=consent` completes the
  authorization; it ended in `access_denied`.
- A locked account can no longer sign in with an emailed code as its first
  step: the code is answered like a wrong one, as for a password.
- **New look for the hosted UI.** The default theme uses the new oauthz mark
  and colours (near-black and orange); where a tenant or org sets no logo,
  the sign-in pages and console show the mark. The dark-mode logo
  (`logo_dark_url`) is now used. Tenants that set a primary colour keep it.
- **Mutual TLS is required by default.** `oauthz serve` refuses to start
  without `OAUTHZ_TLS_LISTEN`, a server certificate (`OAUTHZ_TLS_CERT_FILE`,
  `OAUTHZ_TLS_KEY_FILE`, or ACME) and the CA client certificates must chain to
  (`OAUTHZ_TLS_CA_FILE`), unless `OAUTHZ_MTLS=disabled`. Every TLS connection
  must present a client certificate from that CA. Deployments behind a
  TLS-terminating proxy set `OAUTHZ_MTLS=disabled`; the development env file
  and compose files already do.
- Outbound TLS settings: `OAUTHZ_CLIENT_TLS_CA_FILE` adds trusted CAs and
  `OAUTHZ_CLIENT_TLS_CERT_FILE` / `_KEY_FILE` a client certificate for
  identity providers, webhooks, SMTP, LDAP, audit sinks, SMS and CAPTCHA APIs.
- Helm: `mtls.enabled` (default `true`) with `mtls.server.{ca,cert,key}`, and
  `clients.{ca,cert,key}` for outbound TLS, each a Secret name and file name,
  mounted under `/etc/oauthz/tls/server/` and `/etc/oauthz/tls/client/`. An
  install without them fails unless `mtls.enabled=false`; the ingress points
  at the HTTPS port when the server terminates TLS.
- The container image is based on distroless `base-nossl` plus libgcc instead
  of `cc`: the server never used OpenSSL, and dropping it removes
  CVE-2026-84782 (`libssl3`) and every future OpenSSL finding from the image.
- The Minimal build is published as `ghcr.io/antsecco/oauthz-minimal`, tagged
  by releases next to the Dockerfile image.
- Releases link their images and chart, name every file
  `oauthz-<version>-…`, and carry SBOMs of both images and the source, SLSA
  provenance, signed build attestations (`gh attestation verify`), the Minimal
  build inputs and checksums of all files.
- Nightly patch releases: when a refreshed base image fixes vulnerabilities in
  the newest release, the next patch version is released with it.

## 0.1.0-alpha.1

The first public pre-release.

### Identity and access

- Multi-tenant OpenID Connect provider: tenants at `<tenant>.<base>`, root
  orgs at `<org>.<tenant>.<base>`, verified custom domains, each its own
  issuer with rotating RS256/ES256/EdDSA keys.
- Nested organizations, teams, projects and apps; service accounts and
  personal access tokens.
- Zanzibar-style ReBAC with a platform schema, check and tuple APIs, and
  custom roles at tenant and org level.
- Audited impersonation at platform, tenant and org level, with the RFC 8693
  `act` claim, time limits, blocked sensitive actions and a visible banner.

### Sign-in

- Passwords (Argon2id, lockout, breached-password check, policy), passkeys,
  email and SMS codes, magic links, TOTP, recovery codes, self-registration,
  invitations and password reset.
- Social and enterprise SSO: Google, Microsoft, GitHub, GitLab, Apple, any
  OIDC or OAuth 2.0 provider, SAML 2.0 (signed requests, encrypted
  assertions, Single Logout) and LDAP / Active Directory, with home-realm
  discovery and just-in-time users.
- Tenant MFA modes and per-org policies (SSO-only, allowed methods, MFA, max
  auth age, email domains, IP allow-lists) enforced by step-up; consent;
  reCAPTCHA, hCaptcha and Turnstile.

### Protocols

- OAuth 2.1 / OIDC: authorization code with PKCE, PAR, refresh token rotation
  with reuse detection, client credentials, device authorization, token
  exchange with delegation, resource indicators, `private_key_jwt`, DPoP with
  server nonces, userinfo, introspection, revocation, RP-initiated,
  back-channel and front-channel logout.
- SCIM 2.0 users and groups; Actions v2 (signed webhooks, event and token
  hooks) with a transactional outbox.

### Management and UI

- Management API with an OpenAPI 3.1 document checked against every test
  response; cursor pagination; RFC 9457 errors.
- Hosted React UI: every login stage, account self-service and a full admin
  console, themed per tenant and org.

### Operations

- Every write in an audited transaction; append-only, hash-chained audit log
  with export, retention, and streaming as JSON Lines to HTTP, TCP, file and
  stdout sinks (filtered, at-least-once).
- Built-in HTTPS with on-demand ACME certificates for every tenant, org and
  custom domain; configurable public paths for every endpoint.
- Distroless non-root image (amd64, arm64), Helm chart that installs with no
  values, Compose and Kustomize examples.
- Prometheus metrics, JSON logs, OpenTelemetry traces, Redis-shared rate
  limits, SSRF guard, security headers, graceful shutdown, master key rotation
  (`oauthz rekey`).
- Release pipeline: `dev` builds from every merge, releases (started from the
  Actions tab or by a version tag) that re-tag the tested image, and
  vulnerability reports and SBOMs attached to each release.
- Build everything with [Minimal](https://minimal.dev) as well as with Docker:
  `scripts/minimal-build.sh` (`minimal.toml`, `packages/oauthz/`), checked on
  amd64 and arm64 in CI.
