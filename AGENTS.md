# AGENTS.md

Guidance for coding agents (and humans) working in this repository. Read it
before changing code; `make help` lists the shorthands used below.

## What this is

oauthz is a multi-tenant OpenID Connect / OAuth 2.x provider with ReBAC
authorization, a management API, SCIM, SAML/OIDC/LDAP federation, Actions
(webhooks), impersonation and a hosted React UI. One Rust binary (`oauthz`)
plus Postgres; Redis is optional (shared rate limits, cache invalidation).

Start with `docs/ARCHITECTURE.md` (design), `docs/SPECIFICATION.md` (EARS
requirements, each traced to a test) and `docs/OPERATIONS.md` (configuration).
`docs/README.md` indexes the rest; the root README stays short (description,
quick start, links), so details belong in `docs/`.

## Layout

| Path | |
|---|---|
| `crates/zid` | `zid` identifiers (typed, region-tagged) |
| `crates/authz` | ReBAC schema DSL and check engine |
| `crates/domain` | entities, validation, the master-key `Sealer` |
| `crates/store` | Postgres persistence; every write goes through an `AuditedTx` |
| `crates/tls` | the TLS policy: TLS 1.3 only, post-quantum key exchange, the Postgres TLS relay |
| `crates/authn` | passwords, TOTP, OTP, CAPTCHA, passkeys, email/SMS senders |
| `crates/logic` | dependency-free security decisions, proved with Kani |
| `crates/oidc` | keys, JWKS, JWT, PKCE, redirect and scope rules, OAuth errors |
| `crates/server` | axum server: `oauth/`, `login/`, `api/`, `scim.rs`, `tls.rs`, `paths.rs`, … |
| `ui/` | hosted UI (React, Vite, React Router, Playwright tests in `ui/e2e`) |
| `migrations/` | sqlx migrations, applied at start-up; never edit a released one |
| `charts/oauthz` | Helm chart |
| `examples/` | env files, compose, Kustomize, reverse proxies, webhook receiver |
| `minimal.toml`, `packages/oauthz` | the [Minimal](https://minimal.dev) build (`scripts/minimal-build.sh`) |
| `scripts/` | OpenAPI generation, response-schema inference, e2e runner, SAML fixtures |

## Commands

```bash
make dev-deps        # docker compose up -d (Postgres :5432, Redis :6379)
make build           # debug build of the server
make ui              # npm ci + build of the hosted UI (ui/dist)
make run             # run the server with examples/env/development.env
make test            # cargo test --workspace (needs OAUTHZ_TEST_DATABASE_URL)
make lint            # fmt check, clippy -D warnings, OpenAPI check, oxlint, tsc
make coverage        # cargo llvm-cov over unit + integration tests (fails below .coverage-min)
make e2e             # Playwright browser tests (builds the UI first)
make image           # docker build -t oauthz:dev .
make helm-lint       # helm lint + template the chart with and without values
make minimal         # image + binary built with Minimal (Linux, needs mip)
```

Before every commit run, and make pass:

```bash
cargo fmt --all
cargo clippy --workspace --all-targets --locked -- -D warnings
python3 scripts/gen-openapi.py --check
(cd ui && npm run lint && npx tsc --noEmit -p .)
OAUTHZ_TEST_DATABASE_URL=postgres://oauthz:oauthz@localhost:5432/postgres cargo test --workspace --locked
```

`make check` runs all of them. CI (`.github/workflows/ci.yml`) also runs the HTTP
tests with `OAUTHZ_TEST_CACHE_TTL_SECS=10`, the UI build with `npm audit`, the
browser tests, `cargo audit`, `cargo deny`, Kani and the Helm checks, and
GitHub code scanning runs CodeQL.

**Coverage only goes up.** The tests run under `cargo llvm-cov`, and CI fails
when line coverage drops below `.coverage-min` (target: 100%). New code comes
with tests that cover it; when coverage rises, raise `.coverage-min` to CI's
figure rounded down to one decimal (CI's toolchain is the reference; a local
run can count lines slightly differently, and timing-dependent paths vary a
little between runs). `make coverage` shows it per crate and writes an
HTML report to `coverage-html/`. On `main`, CI publishes the results to the
`quality` branch, which the README's badges and Quality section read.

## Tests

* HTTP tests (`crates/server/tests/http.rs`) create a throwaway database per
  test from `OAUTHZ_TEST_DATABASE_URL`; without it they pass vacuously, so set
  it. `OAUTHZ_TEST_REDIS_URL` adds the shared rate-limit test.
* Every 2xx JSON response under `/api/v1/` is checked against
  `openapi.json`. After adding a route run `python3 scripts/gen-openapi.py`;
  after changing a response shape re-record schemas as described in
  `scripts/infer-response-schemas.py`.
* A new behaviour gets a requirement in `docs/SPECIFICATION.md` naming the
  test that verifies it. Never skip, ignore or weaken a test to get green.
* Browser tests: `scripts/e2e.sh` starts the server on a fresh database and
  runs Playwright against the built UI.

## Conventions

* **Writes are audited.** Store functions that write take `&mut AuditedTx`
  and record an `EventType` in the same transaction; add new event types to the
  catalog in `crates/store/src/audit.rs`. Reads take `&PgPool`.
  Committed events are also streamed to the configured sinks
  (`audit_stream.rs`); nothing extra is needed for a new event type.
* **SQL** uses bound parameters. Dynamic SQL needs `sqlx::AssertSqlSafe` and a
  comment on why the interpolated part is safe (identifiers from code, never
  input).
* **Secrets** (client secrets, IdP secrets, private keys) are sealed with the
  `Sealer` before they are stored, and `oauthz rekey` must re-seal any new kind
  (`crates/store/src/deployment.rs`). Tokens and codes are stored hashed.
  Never log a secret or a token.
* **Tenancy.** Every query is scoped by `tenant_id`; handlers take the
  `Tenancy` extractor (resolved from the Host) and authorize with ReBAC
  (`auth.rs`) before touching data. A user must never reach another tenant's or
  org's data; add a test when you add an endpoint.
* **URLs.** Never hard-code a public path when generating a URL, a redirect or
  a cookie path: use `s.config.routes` (`url`, `public`, `public_url`, `get`) so
  operator route mappings (`paths.rs`, `OAUTHZ_ROUTE_*`) are honoured. In the UI
  wrap internal paths with `pub()` from `ui/src/lib/routes.ts`.
* **TLS** is configured only through `oauthz-tls` (`Policy`): never build a
  rustls configuration or pick a crypto provider elsewhere.
* **Outbound HTTP** goes through the SSRF-guarded client in the server state.
* **Errors**: management API answers RFC 9457 problem JSON (`ApiError`);
  OAuth endpoints answer OAuth errors (`OAuthError`).
* **Config** comes from `OAUTHZ_*` environment variables (`config.rs`), over
  an optional YAML file of the same names (`OAUTHZ_CONFIG_FILE`); secrets can
  be read from a file with `<NAME>_FILE`. A new setting goes in
  `config::SETTINGS` and `oauthz.yaml` with its default (tests fail until
  both list it); document it in `docs/OPERATIONS.md` and
  `examples/env/production.env`, and expose it in the Helm chart when
  operators need it.
* **Style**: `rustfmt.toml` (max width 160); clippy clean with `-D warnings`;
  no `unwrap()` on input in request paths; comments say why, not what.
* **Dependencies**: keep `cargo audit` free of vulnerabilities; prefer crates
  already in the tree.

## Git

* Branch from `main`; open a pull request; CI must be green before merging
  (squash).
* Commit messages: imperative subject, a body that says why.
* User-visible changes get a line under `Unreleased` in `docs/CHANGELOG.md`.
* Every merge to `main` publishes the `dev` image, chart and pre-release;
  releases re-tag that image: the `Release` workflow, run from the Actions tab
  or by pushing a `v<version>` tag (`docs/RELEASING.md`,
  `scripts/set-version.sh`). Don't add a rebuild to the release path. Nightly
  patch releases (`nightly-patch.yml`) put the newest release's files on a
  refreshed base image, so keep the image's layout in the Dockerfile's `app`
  stage.
