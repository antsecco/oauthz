# API

oauthz serves every tenant from the same process; the `Host` of a request
selects the tenant (and root org or custom domain), which is also the OIDC
issuer.

## Endpoints

| Path | |
|---|---|
| `/.well-known/openid-configuration`, `/oauth/{authorize,par,token,device_authorization,bc-authorize,userinfo,introspect,revoke,logout,jwks,register}` | OIDC provider (per issuer host) |
| `/login/start`, `/login/flows/{id}/…`, `/login/callback` | browser login flow JSON API (drives the hosted UI or your own) |
| `/api/v1/…` | management API (PAT, `oauthz:api` access token, or the browser session with `X-OAuthz-CSRF`) |
| `/scim/v2/…` | SCIM 2.0 |
| `/setup/…` | self-service SSO and SCIM setup, authenticated by a setup link |
| `/ui/…` | hosted UI (`/ui/login`, `/ui/account`, `/ui/console`) |
| `/healthz`, `/readyz`, `/metrics`, `/tls/ask?domain=` | probes, Prometheus, on-demand TLS check for reverse proxies |

Every route has a well-known name (`token`, `authorize`, `api`, `login`, `ui`, …) and can be served under another
path with `OAUTHZ_ROUTE_<NAME>` or `OAUTHZ_ROUTES` (JSON); discovery, links, cookies and the hosted UI follow. See
[Routes](OPERATIONS.md#routes).

## Management API

The management API covers tenants, tenant settings and providers, orgs (+ members, policy, branding),
domains, users (+ state, password, sessions, credentials, MFA reset, memberships, identities, tokens),
teams, custom roles, impersonation, projects, apps, registration tokens, service accounts and tokens, IdPs, SCIM tokens, signing keys, ReBAC,
Actions, audit and sign-in analytics (`GET /api/v1/analytics/sign-ins?days=N`: success and failure counts, MFA adoption,
method mix, failure reasons and a daily series, from the audit log, for principals who may read the tenant's audit log). Its OpenAPI 3.1 document is served at `/api/v1/openapi.json`; it is generated from the router
and every response in the test suite is checked against it. The `oauthz` binary has a command for each
operation ([CLI.md](CLI.md)).

## Authentication

| Caller | How |
|---|---|
| Scripts and services | A personal access token or a service account token: `Authorization: Bearer <token>`. PAT scopes can restrict a token to reads. |
| Apps acting for a user | An access token with the `oauthz:api` scope. |
| The hosted UI (or your own) | The browser session cookie plus the `X-OAuthz-CSRF: 1` header. |

Errors are [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) problem
documents (`application/problem+json`); OAuth endpoints answer OAuth error
objects. List endpoints use cursor pagination (`limit`, `after` → `next`).

## Self-service organizations and project access

A signed-in user can create a top-level organization from the hosted console.
The creation request (`POST /api/v1/orgs` with no parent) grants the creator
owner membership in the new org. Self-service creation requires a browser
session authenticated within the tenant's trust boundary.

Project owners, including administrators of the owning org, can list direct
user grants with `GET /api/v1/projects/{id}/members`. Use
`PUT /api/v1/projects/{id}/members/{user}` with a `role` of `owner`, `editor`,
or `viewer` to replace that user's direct grant. `DELETE` removes their
direct grant. Inherited access remains in effect.

## Workspace identity

Use **Workspace** (`/ui/account/workspace`) to choose an organization you
belong to and, optionally, one of its projects you can access. The picker
can create an organization or a project using the caller's existing
permissions. It uses
`GET /api/v1/orgs?member_only=true` and lists projects within the selected
organization.

`PUT /api/v1/me/workspace` saves `org_id` and the optional `project_id` on
the caller's browser session. The cookie and CSRF header are required.
Send both IDs as null to clear the workspace. `GET /api/v1/me` returns
`workspace.org_id` and `workspace.project_id` for that session or for a
user OAuth access token with the `oauthz:api` scope.

When an OAuth authorization uses that browser session, the request host or
an explicit `org_id` takes precedence. A project carries through only
when it belongs to the resulting organization. The client must allow that
organization. Access and ID tokens include the available `org_id` and
`project_id` claims. UserInfo and introspection return the token's context,
and refreshing a token keeps its original context. After the user switches
workspaces, start a new authorization to receive tokens for the new
workspace. Online validation of an OAuth token fails if the user loses
access to its organization or project.

## OAuth client ownership

Register a tenant-owned client with `POST /api/v1/apps` as a tenant admin,
or an organization-owned client with `POST /api/v1/orgs/{id}/apps` as an
admin of that organization. Both accept the same fields as
`POST /api/v1/projects/{id}/apps`, including the client's explicit redirect
URIs. Every registration generates its own `client_id`.

`GET /api/v1/apps` lists visible clients. Use `scope=tenant` for directly
tenant-owned clients or `org_id={id}` for directly organization-owned
clients. In the response, `project_id` and `org_id` identify the direct
owner. Both are null for a tenant-owned client.

Use a tenant issuer for a tenant-wide sign-in. For an organization-owned
client, oauthz defaults to the owning organization when the authorization
request has no organization context. Calls through an org host or with an
explicit `org_id` must stay within the owner's subtree. Sign-in follows
the resulting organization's membership and sign-in policy.

## Dynamic client registration

Apps can register themselves (RFC 7591) with an **initial access token**,
created per project in the console or with `POST
/api/v1/projects/{id}/registration-tokens` (`name`, optional `expires_in`
seconds up to a year and `max_uses`; the token is shown once). Listing and
revoking (`DELETE /api/v1/registration-tokens/{id}`) need the same right to
edit the project.

```bash
curl -X POST https://auth.example.com/oauth/register \
  -H "Authorization: Bearer $INITIAL_ACCESS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"client_name": "My app", "redirect_uris": ["https://app.example.com/cb"]}'
```

The app lands in the token's project and follows the console's rules:
`authorization_code` needs redirect URIs, `private_key_jwt` needs `jwks` of
ML-DSA keys (`jwks_uri` and software statements are refused), and the
`oauthz:api` scope cannot be registered. The client type follows from the
metadata: `token_endpoint_auth_method: none` makes a public client (`native`
with `application_type: native`, a device client with only the device grant,
otherwise a single-page app); a client that authenticates is a web app, or a
service if it only uses `client_credentials`. Defaults are RFC 7591's:
`authorization_code`, `client_secret_basic`. A refused registration does not
spend a use of the token.

The response carries the `client_secret` (confidential clients), a
`registration_access_token` and the `registration_client_uri`, where the
client reads (`GET`), replaces (`PUT`, with its `client_id`; omitted fields
take their defaults, and it cannot switch between public and confidential or
native and web) or deletes (`DELETE`) itself (RFC 7592). Revoking the initial
access token leaves the apps it registered in place.

## Setup links

An org admin can hand the org's single sign-on and SCIM setup to a
customer's IT admin who has no account: **Setup links** in the org's console
page, or `POST /api/v1/orgs/{id}/setup-links` (`name`, optional `expires_in`
seconds from an hour to 30 days, default 7 days, and `sso` / `scim`, both
true by default). The response's `url` (shown once) opens the hosted UI's
setup page with the token in the URL fragment, so it never reaches a server
log or a `Referer`. Listing and revoking (`DELETE /api/v1/setup-links/{id}`)
need the same `can_manage` on the org.

The page calls `/setup` with the token as a Bearer token:

| Request | |
|---|---|
| `GET /setup` | the org, expiry, permissions, service-provider values to enter at the IdP, the configured IdP and the link's SCIM tokens |
| `PUT /setup/idp` | create or replace the org's IdP (`saml`, `oidc`, `microsoft`, `google`, `okta`, `onelogin`, `auth0`); omit `client_secret` to keep it |
| `DELETE /setup/idp` | remove it |
| `POST /setup/scim-tokens`, `DELETE /setup/scim-tokens/{id}` | create (shown once) and revoke org-bound SCIM tokens |

What a link configures belongs to the org: its IdP only signs in accounts
confined to the org, and its SCIM tokens only reach the org's members. It
stays when the link expires or is revoked, and audit events name the link as
the actor's credential.

## Rich authorization requests

Clients can ask for fine-grained permissions with `authorization_details`
(RFC 9396) instead of, or beside, scopes: a JSON array of objects, each with
a `type`. A tenant administrator first declares the types (tenant settings,
`authorization_details_types`, or the console's Login & sessions page):

```json
[{"type": "payment_initiation", "description": "Make a payment from your account",
  "actions": ["initiate", "status"], "locations": ["https://pay.example.com"],
  "fields": ["instructedAmount", "creditorName"]}]
```

`description` is what users see when asked to consent; non-empty `actions`
and `locations` bound what a detail may list; `fields` names the members a
detail may hold beyond the common ones (`type`, `locations`, `actions`,
`datatypes`, `identifier`, `privileges`). Each app then lists the types it
may request (`authorization_details_types`, also as registration metadata).
Discovery advertises the declared types as
`authorization_details_types_supported`.

The parameter is accepted at `/oauth/authorize` (URL-encoded JSON), in
pushed requests and in signed request objects (as a JSON array), up to 10
details and 8 KiB; anything else is refused with
`invalid_authorization_details`. Users are asked to consent on every request
that carries details, even when signed in (`prompt=none` gets
`consent_required`). The granted details come back in the token response and
the access token's `authorization_details` claim; at the token endpoint a
client may ask for a subset of those granted (each detail exactly as
granted), for the code or on refresh, and the refresh token keeps the whole
grant. Introspection reports them. Client credentials requests may carry
details too (checked the same way, no consent); the device grant and token
exchange refuse them.

### Backchannel authentication (CIBA)

A confidential app registered for `urn:openid:params:grant-type:ciba`
(OpenID CIBA Core 1.0) asks to sign a user in without a browser redirect:

```bash
curl -u "$CLIENT_ID:$CLIENT_SECRET" https://auth.example.com/oauth/bc-authorize \
  -d scope="openid email" -d login_hint=alice -d binding_message="Ticket 4711"
# {"auth_req_id": "…", "expires_in": 300, "interval": 5}
```

The hint is `login_hint` (a user id, username or verified email) or
`id_token_hint` (an ID token issued to the app); `login_hint_token` and user
codes are not supported. `requested_expiry` shortens or lengthens the wait up
to 600 seconds. The user is asked according to the tenant setting
`ciba.notify`: an email (default) or SMS with the binding message and a link
to `/ui/ciba`, or nothing but the `user.ciba_requested` event, whose data
carries `approval_url` for an Actions webhook to deliver. The app then
redeems the request at the token endpoint with
`grant_type=urn:openid:params:grant-type:ciba&auth_req_id=…`
(`authorization_pending`, `slow_down`, `access_denied`, `expired_token` until
then). With `backchannel_token_delivery_mode: ping` the app also sends a
`client_notification_token`; once the user answers, the server tries once
(no retry, 5 s timeout, through the outbound policy) to POST
`{"auth_req_id"}` to its `backchannel_client_notification_endpoint` with
`Authorization: Bearer <client_notification_token>`. The callback is a hint:
the app may still poll, and redeems the request at the token endpoint either
way.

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
