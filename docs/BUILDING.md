# Building from source

## Prerequisites

| | |
|---|---|
| Rust | stable, 1.97 or newer (`rustup`) |
| Node.js | 22, for the hosted UI and the TypeScript SDK |
| Go | 1.24 or newer, for the Terraform provider |
| Docker | for Postgres/Redis in development and for the image |
| Postgres | 14 or newer (16 in development) |
| Optional | Helm 3 (chart), Playwright's Chromium (browser tests), [Kani](https://model-checking.github.io/kani/) (proofs), `cargo-audit`, the `terraform` CLI (applying the provider's example) |

`make help` lists every shorthand used below.

## Run it locally

```bash
make dev-deps        # docker compose up -d: Postgres :5432, Redis :6379
make ui              # npm ci + build of the hosted UI into ui/dist
make run             # cargo run with examples/env/development.env
```

The server listens on `http://localhost:8080` and serves the UI from
`./ui/dist` at `/ui`. With the development environment, emails and SMS
(including one-time codes) are written to the server log, and the bootstrap
token to `./bootstrap-admin.pat`. For UI work, `make ui-dev` starts Vite with
hot reload, proxying the API to `:8080`.

## Build

| Command | Output |
|---|---|
| `make build` | debug binary `target/debug/oauthz` |
| `make release` | optimised binary `target/release/oauthz` |
| `make ui` | `ui/dist` |
| `make image` | container image `oauthz:dev` (`IMAGE=… TAG=…` to change) |
| `make package` | `dist/oauthz-<version>-<target>.tar.gz`: binary, UI, examples |
| `make helm-package` | `dist/oauthz-<version>.tgz` |
| `make dist` | both |
| `make minimal` | the image and binary built with [Minimal](#building-with-minimal), in `dist/minimal/` |

The image build needs no local toolchain: `docker build -t oauthz .` (behind a
Docker Hub rate limit add `--build-arg BASE_REGISTRY=mirror.gcr.io/library`).
It compiles the UI and a static (musl) server binary in build stages and copies
them into a distroless `static` runtime image, which has no libc, libgcc or
OpenSSL to patch. The static binary uses mimalloc instead of musl's allocator,
which is slow when many threads allocate at once.

The binary takes a subcommand: `serve` (default), `healthcheck`, `rekey`,
`bootstrap-token`, `version`, `help`, and the management commands
([CLI.md](CLI.md)).

## Building with Minimal

[Minimal](https://minimal.dev) is a second way to build everything, next to
the Dockerfile. Every tool (Rust, Node, the C toolchain, glibc) comes from a
pinned commit of the Minimal package registry (`minimal.toml`), and the UI and
server are compiled from source in Minimal's hermetic build box
(`packages/oauthz/`). The output is an OCI image and the server binary:

```bash
# Linux only; install Minimal from https://minimal.dev (provides mip)
scripts/minimal-build.sh        # or: make minimal
```

| File in `dist/minimal/` | |
|---|---|
| `oauthz-<version>-image-linux-<arch>.tar` | OCI image archive: `skopeo copy oci-archive:<file> docker-daemon:oauthz:minimal` loads it into Docker; `skopeo copy oci-archive:<file> docker://<registry>/<image>:<tag>` pushes it |
| `oauthz-<version>-linux-<arch>` | the server binary (it uses Minimal's glibc, so run it from the image) |
| `SHA256SUMS-<arch>` | checksums |

Minimal builds natively: it builds for the machine's architecture, so build
the arm64 image on an arm64 machine. The build uses the files git tracks or
would track, committed or not, and the same tree reuses the cached build.

The image has the same layout, entrypoint and environment as the Docker one
(`/usr/bin/oauthz` instead of `/usr/local/bin/oauthz`), but it records no
user and no writable state directory. Run it as `65532` with a writable
`/var/lib/oauthz`, as the Helm chart does:

```bash
docker run --user 65532:65532 --read-only --tmpfs /var/lib/oauthz:uid=65532,gid=65532 \
  -p 8080:8080 --env-file production.env <image>
```

The project's tasks run in Minimal's sandbox too: `mip run build` (release
build), `mip run ui`, `mip run lint`, `mip run test`. The `Minimal build`
workflow (`.github/workflows/minimal.yml`) builds on amd64 and arm64 on every
push and runs the image against Postgres; on `main` it publishes the image as
`ghcr.io/antsecco/oauthz-minimal`, which releases tag next to the Dockerfile's
image ([RELEASING.md](RELEASING.md)).

## Test

The HTTP tests create a throwaway database per test on a Postgres server:

```bash
export OAUTHZ_TEST_DATABASE_URL=postgres://oauthz:oauthz@localhost:5432/postgres
make test            # cargo test --workspace
make test-cached     # the HTTP tests again with in-process caches on
make lint            # fmt check, clippy -D warnings, OpenAPI and SDK freshness, oxlint, tsc, gofmt, go vet
make e2e             # Playwright browser tests against a fresh server, then the Terraform scenario
make sdk             # TypeScript SDK tests (fail below 100% coverage) and build
make terraform       # Terraform provider tests (fail below 100% coverage) and build
make audit           # cargo audit and npm audit
make kani            # formal proofs of the security decisions and identifiers
make helm-lint       # lint and render the chart
```

Without `OAUTHZ_TEST_DATABASE_URL` the HTTP tests pass without running, so set
it. `OAUTHZ_TEST_REDIS_URL=redis://localhost:6379` adds the shared rate-limit
test. Browser tests need `(cd ui && npx playwright install chromium)` once;
`make e2e` then runs the Terraform provider's scenario against the same
server (`E2E_TERRAFORM=0` skips it, `E2E_TERRAFORM_CLI=1` also applies the
example with the `terraform` CLI).

## Repository layout

```
crates/zid      zid identifiers
crates/authz    ReBAC engine
crates/domain   entities and domain logic, the master-key sealer
crates/store    Postgres persistence, audited transactions, outbox, audit stream queue
crates/authn    passwords, TOTP, OTP, CAPTCHA, passkeys, email/SMS
crates/logic    Kani-verified security decisions (no dependencies)
crates/oidc     keys, JWKS, JWT, PKCE, redirect/scope rules
crates/server   HTTP server (binary `oauthz`)
ui/             hosted UI (React, Vite, React Router; Playwright tests in ui/e2e)
sdk/typescript/ TypeScript SDK (operations generated from openapi.json)
terraform/      Terraform provider (Go)
migrations/     Postgres migrations, applied at start-up
charts/oauthz/  Helm chart
examples/       deployment and integration samples
scripts/        OpenAPI and SDK generation, schema inference, e2e runner, SAML fixtures
docs/           documentation
```
