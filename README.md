# oauthz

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
- **Standards**: OAuth 2.1 / OIDC with PKCE, PAR, DPoP, device flow, token
  exchange, back- and front-channel logout; SCIM 2.0.
- **Authorization**: Zanzibar-style ReBAC with custom roles, service accounts,
  personal access tokens and audited impersonation.
- **Built to operate**: every write audited (hash-chained, streamed as JSON
  Lines to your SIEM), signed webhooks and token hooks, built-in HTTPS with
  ACME, Prometheus metrics, OpenTelemetry, a hosted React UI themed per
  tenant and org, and a Helm chart. Mutual TLS is required unless explicitly disabled.

> **Alpha.** Configuration, API and schema may still change between releases.

## Quick start

Try it on your machine with Docker Compose (everything on
`http://localhost:8080`; emails and one-time codes go to the log):

```bash
git clone https://github.com/antsecco/oauthz && cd oauthz/examples/docker-compose
export OAUTHZ_MASTER_KEY=$(openssl rand -base64 32)
docker compose -f compose.quickstart.yaml up -d
docker compose -f compose.quickstart.yaml exec oauthz oauthz bootstrap-token
```

Or on Kubernetes:

```bash
helm install oauthz oci://ghcr.io/antsecco/charts/oauthz --version 0.1.0-alpha.1 --set mtls.enabled=false
kubectl exec deploy/oauthz -- oauthz bootstrap-token
```

Outside these trials mutual TLS is required: the server refuses to start
without its CA, certificate and key unless `OAUTHZ_MTLS=disabled`
([Mutual TLS](docs/OPERATIONS.md#mutual-tls)).

The printed token is a super-admin token for the management API: use it to
create your first admin user
([SELF_HOSTING.md](docs/SELF_HOSTING.md#first-start-your-first-admin)), then
sign in at `/ui/`.

Images: `ghcr.io/antsecco/oauthz:0.1.0-alpha.1` (a release) or `:dev` (the head
of `main`), for linux/amd64 and linux/arm64; `ghcr.io/antsecco/oauthz-minimal`
is the same built with [Minimal](https://minimal.dev). Each
[release](https://github.com/antsecco/oauthz/releases) carries the chart,
binaries, SBOMs, provenance and its vulnerability reports.

## Documentation

| | |
|---|---|
| [Features](docs/FEATURES.md) | what oauthz does |
| [Self-hosting](docs/SELF_HOSTING.md) | Helm, Docker Compose, Kustomize, binaries, going live |
| [Operations](docs/OPERATIONS.md) | configuration reference, TLS, backups, upgrades, monitoring |
| [API](docs/API.md) | endpoints, management API, authentication |
| [Building](docs/BUILDING.md) | build, run and test from source |
| [Contributing](docs/CONTRIBUTING.md) | how to send a change |
| [Releasing](docs/RELEASING.md) | dev builds, releases, image tags, vulnerability scans |
| [Security](docs/SECURITY.md) | reporting vulnerabilities |
| [Architecture](docs/ARCHITECTURE.md) · [Specification](docs/SPECIFICATION.md) | design and requirements |
| [Changelog](docs/CHANGELOG.md) | changes by release |

All docs: [docs/README.md](docs/README.md).

## License

[Elastic License 2.0](LICENSE).
