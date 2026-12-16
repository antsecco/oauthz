# oauthz quality report

Generated 2026-12-16 00:09 UTC from [`ff4a8f467d7e`](https://github.com/antsecco/oauthz/commit/ff4a8f467d7e7fe07903792005e31ede33121ab9) on `main` by [this CI run](https://github.com/antsecco/oauthz/actions/runs/49679228671).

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

Rust line coverage over unit and integration tests: **100.00%** (regions 94.57%, functions 100.00%). CI fails below **100.00%** (`.coverage-min`); the target is 100%. The HTML report and `lcov.info` are the `coverage` artifact of [the run](https://github.com/antsecco/oauthz/actions/runs/49679228671).

| Crate | Lines | Regions | Functions |
|---|---:|---:|---:|
| `authn` | 100.0% (2149/2149) | 98.5% (3967/4026) | 100.0% (365/365) |
| `authz` | 100.0% (682/682) | 96.4% (1006/1044) | 100.0% (99/99) |
| `domain` | 100.0% (920/920) | 99.7% (1484/1489) | 100.0% (151/151) |
| `logic` | 100.0% (425/425) | 99.9% (855/856) | 100.0% (76/76) |
| `oidc` | 100.0% (1116/1116) | 98.8% (2411/2441) | 100.0% (198/198) |
| `server` | 100.0% (14855/14855) | 93.5% (25545/27307) | 100.0% (2525/2525) |
| `store` | 100.0% (4609/4609) | 91.5% (4495/4911) | 100.0% (722/722) |
| `tls` | 100.0% (280/280) | 98.0% (392/400) | 100.0% (76/76) |
| `zid` | 100.0% (234/234) | 98.8% (323/327) | 100.0% (55/55) |
| **Total** | **100.0%** (25270/25270) | **94.6%** (40478/42801) | **100.0%** (4267/4267) |

## Open code-scanning alerts

0 open. By tool: none. By severity: none.

Details: [Security → Code scanning](https://github.com/antsecco/oauthz/security/code-scanning).
