# API

oauthz serves every tenant from the same process; the `Host` of a request
selects the tenant (and root org or custom domain), which is also the OIDC
issuer.

## Endpoints

| Path | |
|---|---|
| `/.well-known/openid-configuration`, `/oauth/{authorize,par,token,device_authorization,userinfo,introspect,revoke,logout,jwks}` | OIDC provider (per issuer host) |
| `/login/start`, `/login/flows/{id}/…`, `/login/callback` | browser login flow JSON API (drives the hosted UI or your own) |
| `/api/v1/…` | management API (PAT, `oauthz:api` access token, or the browser session with `X-OAuthz-CSRF`) |
| `/scim/v2/…` | SCIM 2.0 |
| `/ui/…` | hosted UI (`/ui/login`, `/ui/account`, `/ui/console`) |
| `/healthz`, `/readyz`, `/metrics`, `/tls/ask?domain=` | probes, Prometheus, on-demand TLS check for reverse proxies |

Every route has a well-known name (`token`, `authorize`, `api`, `login`, `ui`, …) and can be served under another
path with `OAUTHZ_ROUTE_<NAME>` or `OAUTHZ_ROUTES` (JSON); discovery, links, cookies and the hosted UI follow. See
[Routes](OPERATIONS.md#routes).

## Management API

The management API covers tenants, tenant settings and providers, orgs (+ members, policy, branding),
domains, users (+ state, password, sessions, credentials, MFA reset, memberships, identities, tokens),
teams, custom roles, impersonation, projects, apps, service accounts and tokens, IdPs, SCIM tokens, signing keys, ReBAC,
Actions, audit and sign-in analytics (`GET /api/v1/analytics/sign-ins?days=N`: success and failure counts, MFA adoption,
method mix, failure reasons and a daily series, from the audit log, for principals who may read the tenant's audit log). Its OpenAPI 3.1 document is served at `/api/v1/openapi.json`; it is generated from the router
and every response in the test suite is checked against it.

## Authentication

| Caller | How |
|---|---|
| Scripts and services | A personal access token or a service account token: `Authorization: Bearer <token>`. PAT scopes can restrict a token to reads. |
| Apps acting for a user | An access token with the `oauthz:api` scope. |
| The hosted UI (or your own) | The browser session cookie plus the `X-OAuthz-CSRF: 1` header. |

Errors are [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) problem
documents (`application/problem+json`); OAuth endpoints answer OAuth error
objects. List endpoints use cursor pagination (`limit`, `after` → `next`).

## Login flow API

The hosted UI drives sign-in through a JSON API that your own UI can use as
well: `GET /login/start` (or `/oauth/authorize`) creates a flow bound to the
browser, `GET /login/flows/{id}` describes the next stage (identify,
password, second factor, enrolment, consent, …) and `POST
/login/flows/{id}/<step>` submits it. The flow ends with a redirect to the
app or to the account pages.

Where the tenant sets a custom login page (`custom_login_url`, see
[UI_CUSTOMIZATION.md](UI_CUSTOMIZATION.md#a-login-page-on-another-origin)),
the browser is sent there instead, as
`<custom_login_url>?flow=<id>&issuer=<issuer>#handle=<handle>`. That page
calls the same endpoints on the issuer with the handle in the
`X-OAuthz-Flow-Handle` header and no cookies; CORS allows only the page's
origin. When the last step is done the answer is `{"status": "complete",
"redirect_to": "<issuer>/login/flows/{id}/resume"}`: the page sends the
browser there, where the user confirms the account and oauthz finishes the
flow (a same-origin `POST` to the same URL) only with the flow cookie of the
browser that started it. A stolen handle can neither sign anyone in nor
choose the account a browser signs in to.

## Signed webhooks (Actions)

See [`examples/webhook-receiver/`](../examples/webhook-receiver/) for verifying
signed requests, consuming events and adding claims to tokens.
