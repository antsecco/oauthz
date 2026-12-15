<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo.svg" alt="oauthz" height="64">
  </picture>
</h1>

**→ [Quickstart](docs/QUICKSTART.md)**: running and signing in within five minutes. ·
**[Configuration](docs/CONFIGURATION.md)**: every setting, with defaults in [`oauthz.yaml`](oauthz.yaml).

[![CI](https://github.com/antsecco/oauthz/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/antsecco/oauthz/actions/workflows/ci.yml?query=branch%3Amain) [![Coverage](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fantsecco%2Foauthz%2Fquality%2Fbadges%2Fcoverage.json)](https://github.com/antsecco/oauthz/blob/quality/QUALITY.md) [![CodeQL alerts](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fantsecco%2Foauthz%2Fquality%2Fbadges%2Fcodeql.json)](https://github.com/antsecco/oauthz/blob/quality/QUALITY.md)

A self-hostable, multi-tenant OpenID Connect and OAuth 2.1 provider with
relationship-based authorization, written in Rust. One container plus
Postgres.

- **Multi-tenant**: isolated tenants, each its own issuer with its own users,
  keys, identity providers and custom domains; nested organizations, teams and
  projects that inherit settings, branding and policies.
- **Every way to sign in**: passwords, passkeys, email and SMS codes, magic
  links, TOTP, social login, OIDC, SAML 2.0 and LDAP, with per-org policies
  (SSO-only, MFA, re-authentication, email domains, IP allow-lists) enforced
  by step-up.
- **Standards**: OAuth 2.1 / OIDC with PKCE, PAR, DPoP, device flow, CIBA,
  token exchange, back- and front-channel logout; SCIM 2.0.
- **Authorization**: Zanzibar-style ReBAC with custom roles, service accounts,
  personal access tokens and audited impersonation.
- **Built to operate**: every write audited (hash-chained, streamed as JSON
  Lines to your SIEM), signed webhooks and token hooks, built-in HTTPS with
  ACME, Prometheus metrics, OpenTelemetry, a hosted React UI themed per
  tenant and org, and a Helm chart. Mutual TLS is required unless explicitly disabled.

> **Alpha.** Configuration, API and schema may still change between releases.

## Quick start

Try it on your machine with Docker Compose (everything on
`http://localhost:8080`; emails and one-time codes go to the log). The
[Quickstart](docs/QUICKSTART.md) walks through it to your first sign-in:

```bash
git clone https://github.com/antsecco/oauthz && cd oauthz/examples/docker-compose
export OAUTHZ_MASTER_KEY=$(openssl rand -base64 32)
export OAUTHZ_BOOTSTRAP_ADMIN_EMAIL=you@example.com
export OAUTHZ_BOOTSTRAP_ADMIN_PASSWORD='use-a-long-unique-password'
docker compose -f compose.quickstart.yaml up -d --wait
```

Or on Kubernetes:

```bash
kubectl create secret generic oauthz-bootstrap-admin --from-env-file=admin-secret.env
helm install oauthz oci://ghcr.io/antsecco/charts/oauthz --version 0.1.0-alpha.1 \
  --set mtls.enabled=false --set pqc.mode=loose \
  --set bootstrapAdmin.existingSecret=oauthz-bootstrap-admin
kubectl exec deploy/oauthz -- oauthz bootstrap-token
```

Outside these trials mutual TLS is required: the server refuses to start
without its CA, certificate and key unless `OAUTHZ_MTLS=disabled`
([Mutual TLS](docs/OPERATIONS.md#mutual-tls)).

The `admin-secret.env` file contains `email=...` and `password=...`. The
account is created as platform super admin on first start. The random PAT
belongs to that user; details are in
[self-hosting](docs/SELF_HOSTING.md#first-start-your-first-admin). Then sign
in at `/ui/`.

Images: `ghcr.io/antsecco/oauthz:0.1.0-alpha.1` (a release) or `:dev` (the head
of `main`), for linux/amd64 and linux/arm64. Each
[release](https://github.com/antsecco/oauthz/releases) carries the chart,
binaries, SBOMs, provenance and its vulnerability reports.

## Quality

Every push runs the checks below in CI; a pull request merges only when all
pass. The badges show the latest results on `main`, and
[QUALITY.md](https://github.com/antsecco/oauthz/blob/quality/QUALITY.md) has
the full report (coverage per crate, open alerts), rebuilt on every merge.

**Static analysis**

| | Tool | Result |
|---|---|---|
| Rust lints | `cargo clippy -D warnings`, `rustfmt` | [![Rust tests](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fantsecco%2Foauthz%2Fquality%2Fbadges%2Frust-tests.json)](https://github.com/antsecco/oauthz/blob/quality/QUALITY.md) |
| Security analysis | CodeQL (GitHub code scanning) on every push and weekly | [![CodeQL alerts](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fantsecco%2Foauthz%2Fquality%2Fbadges%2Fcodeql.json)](https://github.com/antsecco/oauthz/blob/quality/QUALITY.md) |
| UI lints | oxlint (correctness, suspicious, React hooks, jsx-a11y), `tsc` | [![UI lint](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fantsecco%2Foauthz%2Fquality%2Fbadges%2Fui-lint.json)](https://github.com/antsecco/oauthz/blob/quality/QUALITY.md) |
| Formal proofs | Kani model checking of the security decisions (`oauthz-logic`, `zid`) | [![Kani](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fantsecco%2Foauthz%2Fquality%2Fbadges%2Fkani.json)](https://github.com/antsecco/oauthz/blob/quality/QUALITY.md) |
| Dependencies | `cargo audit`, `cargo deny` (advisories, licences, sources), `npm audit` | [![Dependencies](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fantsecco%2Foauthz%2Fquality%2Fbadges%2Fdependencies.json)](https://github.com/antsecco/oauthz/blob/quality/QUALITY.md) |
| Images and chart | Trivy (vulnerabilities, misconfiguration) on every release | [![Trivy alerts](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fantsecco%2Foauthz%2Fquality%2Fbadges%2Ftrivy.json)](https://github.com/antsecco/oauthz/blob/quality/QUALITY.md) |

**Dynamic analysis**

| | How | Result |
|---|---|---|
| Unit and integration tests | Rust unit tests; HTTP tests against a throwaway Postgres per test (and Redis), every `/api/v1` response checked against `openapi.json`, run with caches off and on | [![Rust tests](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fantsecco%2Foauthz%2Fquality%2Fbadges%2Frust-tests.json)](https://github.com/antsecco/oauthz/blob/quality/QUALITY.md) |
| Code coverage | `cargo llvm-cov` over unit and integration tests; CI fails below [`.coverage-min`](.coverage-min); target 100% | [![Coverage](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fantsecco%2Foauthz%2Fquality%2Fbadges%2Fcoverage.json)](https://github.com/antsecco/oauthz/blob/quality/QUALITY.md) |
| Browser tests | Playwright against the built UI and a real server | [![Browser tests](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fantsecco%2Foauthz%2Fquality%2Fbadges%2Fe2e.json)](https://github.com/antsecco/oauthz/blob/quality/QUALITY.md) |
| Deployment | Helm install and upgrade in kind, including mutual TLS with client certificates | [![Helm](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fantsecco%2Foauthz%2Fquality%2Fbadges%2Fhelm.json)](https://github.com/antsecco/oauthz/blob/quality/QUALITY.md) |

## Documentation

| | |
|---|---|
| [Quickstart](docs/QUICKSTART.md) | from nothing to signing in, on your machine |
| [Configuration](docs/CONFIGURATION.md) · [`oauthz.yaml`](oauthz.yaml) | every setting, its default and where it can be set |
| [Features](docs/FEATURES.md) | what oauthz does |
| [UI customization](docs/UI_CUSTOMIZATION.md) | branding, themes, custom CSS, translations, your own UI |
| [Self-hosting](docs/SELF_HOSTING.md) | Helm, Docker Compose, Kustomize, binaries, going live |
| [Operations](docs/OPERATIONS.md) | TLS, routes, providers, backups, upgrades, monitoring |
| [API](docs/API.md) · [CLI](docs/CLI.md) · [SDK](docs/SDK.md) · [Terraform](docs/TERRAFORM.md) | endpoints, management API, authentication; the command line, TypeScript and Terraform clients |
| [Building](docs/BUILDING.md) | build, run and test from source |
| [Contributing](docs/CONTRIBUTING.md) | how to send a change |
| [Releasing](docs/RELEASING.md) | dev builds, releases, image tags, vulnerability scans |
| [Security](docs/SECURITY.md) | reporting vulnerabilities |
| [Architecture](docs/ARCHITECTURE.md) · [Specification](docs/SPECIFICATION.md) | design and requirements |
| [Changelog](docs/CHANGELOG.md) | changes by release |

All docs: [docs/README.md](docs/README.md).

## License

[Elastic License 2.0](LICENSE). The logos in [`assets/`](assets/) are under the
[Ant Security brand licence](https://github.com/antsecco/brand/blob/main/LICENSE).
