# oauthz quality report

Generated 2026-12-12 03:33 UTC from [`4dc8d417226f`](https://github.com/antsecco/oauthz/commit/4dc8d417226fcadbd16e13c6bd70bce47486e524) on `main` by [this CI run](https://github.com/antsecco/oauthz/actions/runs/48924605929).

## Checks

| Check | Result | What it covers |
|---|---|---|
| Rust tests | ✅ passing | unit and HTTP integration tests against Postgres and Redis, run twice (caches off and on); also fmt, clippy `-D warnings` and the OpenAPI check |
| UI lint and build | ✅ passing | oxlint (correctness, suspicious, React hooks, jsx-a11y), `tsc`, Vite build and `npm audit` |
| Browser tests | ✅ passing | Playwright against the built UI and a real server |
| Dependency checks | ✅ passing | `cargo audit` (RustSec) and `cargo deny` (licences, advisories, sources) |
| Kani proofs | ✅ passing | bounded model checking of `oauthz-logic` and `zid` |
| Helm chart | ✅ passing | lint, refused combinations, install and upgrade in kind, mTLS with client certificates |

## Code coverage

Rust line coverage over unit and integration tests: **100.00%** (regions 94.44%, functions 100.00%). CI fails below **100.00%** (`.coverage-min`); the target is 100%. The HTML report and `lcov.info` are the `coverage` artifact of [the run](https://github.com/antsecco/oauthz/actions/runs/48924605929).

| Crate | Lines | Regions | Functions |
|---|---:|---:|---:|
| `authn` | 100.0% (2127/2127) | 98.5% (3927/3985) | 100.0% (360/360) |
| `authz` | 100.0% (682/682) | 96.4% (1006/1044) | 100.0% (99/99) |
| `domain` | 100.0% (880/880) | 99.6% (1413/1418) | 100.0% (145/145) |
| `logic` | 100.0% (425/425) | 99.9% (855/856) | 100.0% (76/76) |
| `oidc` | 100.0% (821/821) | 98.7% (1942/1968) | 100.0% (153/153) |
| `server` | 100.0% (13744/13745) | 93.4% (23741/25428) | 100.0% (2361/2361) |
| `store` | 100.0% (4252/4252) | 91.4% (4137/4528) | 100.0% (665/665) |
| `tls` | 100.0% (244/244) | 97.9% (365/373) | 100.0% (69/69) |
| `zid` | 100.0% (234/234) | 98.8% (323/327) | 100.0% (55/55) |
| **Total** | **100.0%** (23409/23410) | **94.4%** (37709/39927) | **100.0%** (3983/3983) |

## Open code-scanning alerts

0 open. By tool: none. By severity: none.

Details: [Security → Code scanning](https://github.com/antsecco/oauthz/security/code-scanning).
