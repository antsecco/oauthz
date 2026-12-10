# Contributing

Thanks for helping. This page is the short version; [AGENTS.md](../AGENTS.md)
holds the full conventions (it is written for coding agents and humans alike)
and [BUILDING.md](BUILDING.md) how to build and test.

## Workflow

1. Open an issue for anything larger than a small fix, so the design can be
   agreed first ([ARCHITECTURE.md](ARCHITECTURE.md) explains the current one).
2. Branch from `main`, make the change with tests, and open a pull request.
3. CI must be green: formatting, clippy with `-D warnings`, the OpenAPI
   check, the Rust tests (twice: with and without caches), the UI build and
   `npm audit`, the TypeScript SDK (generated table, lint, types, tests at
   100% coverage, `npm audit`), the Terraform provider (`gofmt`, `go vet`,
   tests at 100% coverage, `govulncheck`), the browser tests (with the
   provider against the same server and the `terraform` CLI applying its
   example), `cargo audit`, Kani proofs, the Helm chart (lint, render,
   install into kind) and the image build.
4. Pull requests are squash-merged. Every merge publishes a `dev` build (see
   [RELEASING.md](RELEASING.md)).

Before pushing:

```bash
make check           # make lint, cargo test, make sdk, make terraform
```

## What a change needs

- **Tests.** HTTP behaviour goes in `crates/server/tests/http.rs` (with
  `OAUTHZ_TEST_DATABASE_URL` set, or the tests do not run); UI flows in
  `ui/e2e`. Never skip or weaken a test to get green.
- **A requirement.** New behaviour gets an entry in
  [SPECIFICATION.md](SPECIFICATION.md) (EARS wording) naming the test that
  verifies it.
- **Audit events.** Every write runs in an `AuditedTx` and records an event
  from the catalog in `crates/store/src/audit.rs`.
- **Tenant isolation.** Every query is scoped to the tenant, and every
  endpoint is authorized; add a test that another tenant or org cannot reach it.
- **API docs.** After adding a route, `make openapi`; after changing a
  response shape, re-record the schemas (`scripts/infer-response-schemas.py`).
- **Configuration.** New `OAUTHZ_*` settings are documented in
  [OPERATIONS.md](OPERATIONS.md) and `examples/env/production.env`, and exposed
  in the Helm chart when operators need them.
- **Migrations** are append-only: add a new numbered file in `migrations/`,
  never edit a released one.
- **Changelog.** User-visible changes get a line under `Unreleased` in
  [CHANGELOG.md](CHANGELOG.md).

## Commits

Imperative subject line, and a body that says why. Keep unrelated changes in
separate pull requests.

## Security issues

Do not open public issues for vulnerabilities; see [SECURITY.md](SECURITY.md).

## License

oauthz is under the [Elastic License 2.0](../LICENSE). By contributing you
agree that your contribution is licensed under it.
