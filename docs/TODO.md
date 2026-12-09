# To do

Features still missing from oauthz, in the order agreed so far. Each one
ships in its own pull request with requirements in
[SPECIFICATION.md](SPECIFICATION.md), tests, and 100% line coverage. Remove
an item (and mention it in [CHANGELOG.md](CHANGELOG.md)) when it merges.

Status: **next** is being worked on; **later** waits for prioritisation.

| # | Item | Status | Notes |
|---|---|---|---|
| 5 | Per-tenant custom login page (`custom_login_url`) | done | Send the browser to the tenant's own sign-in page, which drives the flow API with a flow handle; the flow still finishes on oauthz with its binding cookie. |
| 6 | Sign-in risk signals | done | Known devices, "new sign-in" emails, a risk score that can require step-up or block, per tenant policy. Impossible travel waits for a decision on IP geolocation (an optional GeoIP database, off by default). |
| 1 | Dynamic client registration (RFC 7591/7592) | next | `ARCHITECTURE.md` already lists it as a goal. Registration needs an initial access token; registered apps follow the same rules as console apps (ML-DSA keys only). Batched with the logo licence note below. |
| 2 | Signed request objects (JAR, RFC 9101) | later | `request` and PAR `request_uri`, signed with the app's ML-DSA key; optional per-app requirement. |
| 3 | Rich authorization requests (RAR, RFC 9396) | later | `authorization_details` at authorize, PAR and token; tenant-declared types; consent shows each detail. |
| 4 | mTLS client authentication and certificate-bound tokens (RFC 8705) | later | Built-in TLS or a forwarded-certificate header from an explicitly trusted proxy. |
| 7 | Client-initiated backchannel authentication (CIBA) | later | Poll and ping modes; notification by email, SMS or an Actions webhook. |
| 8 | Sign-in analytics | later | Success and failure rates, MFA adoption, method mix, failed-login trend, from the audit log. |
| 9 | Self-service SSO and SCIM setup for a customer's IT admin | later | A time-limited setup link scoped to one org's IdP and SCIM token. |
| 10 | Management CLI | later | `oauthz` subcommands over the management API. |
| 11 | TypeScript SDK and Terraform provider | later | SDK generated from `openapi.json`; the Terraform registry expects a separate `terraform-provider-oauthz` repository. |
| 12 | Logo licence | next (with 1) | `assets/` logos are covered only by the Elastic License 2.0; point them at the [brand licence](https://github.com/antsecco/brand/blob/main/LICENSE). |

## Open decisions

- Terraform provider: separate repository (as the registry expects) or in
  this repository for now.
- ML-DSA as an opt-in signing algorithm for oauthz's own tokens (RS256 stays
  the default), or classical only.
- IP geolocation for impossible-travel detection: optional and off by
  default, or left out.

Localisation of the hosted UI (built-in translations) is out of scope for
now; tenants can already override the hosted UI's text keys per language
(see [UI_CUSTOMIZATION.md](UI_CUSTOMIZATION.md#texts-and-translations)).
