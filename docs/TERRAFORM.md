# Terraform provider

`terraform/` holds a Terraform (and OpenTofu) provider for one tenant's
organizations, projects and apps, built on the
[management API](API.md#management-api).

```hcl
terraform {
  required_providers {
    oauthz = { source = "antsecco/oauthz" }
  }
}

provider "oauthz" {} # OAUTHZ_URL and OAUTHZ_TOKEN (or OAUTHZ_TOKEN_FILE)

resource "oauthz_org" "acme" {
  slug = "acme"
  name = "Acme"
}

resource "oauthz_project" "shop" {
  org_id = oauthz_org.acme.id
  slug   = "shop"
  name   = "Shop"
}

resource "oauthz_app" "storefront" {
  project_id    = oauthz_project.shop.id
  name          = "Storefront"
  app_type      = "spa"
  redirect_uris = ["https://shop.example/callback"]
}
```

A fuller example is [`terraform/examples/basic`](../terraform/examples/basic/main.tf).

## Installing

The provider is not on the Terraform registry yet: the registry publishes
providers only from a repository named `terraform-provider-oauthz`. Until
then, build it and point Terraform at the build with a development
override:

```bash
make terraform     # tests, then builds terraform/terraform-provider-oauthz
```

```hcl
# ~/.terraformrc
provider_installation {
  dev_overrides {
    "antsecco/oauthz" = "/path/to/oauthz/terraform"
  }
  direct {}
}
```

With an override, skip `terraform init` and run `plan` and `apply` directly.

## Provider settings

Every setting can also come from the environment variable the
[CLI](CLI.md) reads.

| Argument | Environment | |
|---|---|---|
| `url` | `OAUTHZ_URL` | the tenant's URL, e.g. `https://acme.auth.example.com` |
| `token` | `OAUTHZ_TOKEN` | a personal or service-account token (`oaz_pat_…`), or an OAuth access token with the `oauthz:api` scope; sensitive |
| `token_file` | `OAUTHZ_TOKEN_FILE` | a file holding the token; used when `token` is not set, and wins over `OAUTHZ_TOKEN` |
| `ca_file` | `OAUTHZ_CA_FILE` | the server's CA (PEM) when it is not publicly trusted, trusted next to the public roots |
| `cert_file`, `key_file` | `OAUTHZ_CERT_FILE`, `OAUTHZ_KEY_FILE` | a client certificate and its key (PEM) for servers that require mutual TLS, the server's default |

As the CLI does, the provider uses TLS 1.3, sends the token only over HTTPS
or to this machine (plain http is accepted for loopback addresses and
`localhost` names, which are pinned to 127.0.0.1 and bypass any proxy), and
does not follow redirects: a redirect is an error naming where it points.

The token's owner needs the same rights as for the change in the console or
the API; a super admin's token can manage everything in the tenant.

## Resources

### `oauthz_org`

| Argument | |
|---|---|
| `slug` | short name, unique in the tenant; changing it replaces the organization |
| `name` | display name |
| `parent_id` | optional parent organization; changing it replaces the organization |

Exports `id`.

### `oauthz_project`

| Argument | |
|---|---|
| `org_id` | the owning organization; changing it replaces the project |
| `slug` | short name, unique in the organization; changing it replaces the project |
| `name` | display name |

Exports `id`.

### `oauthz_app`

| Argument | |
|---|---|
| `project_id` | the project; changing it replaces the app |
| `name` | display name, shown on the consent screen |
| `app_type` | `web`, `spa`, `native`, `service` or `device`; changing it replaces the app |
| `description` | optional |
| `redirect_uris`, `post_logout_redirect_uris` | lists of URIs |
| `allowed_scopes` | scopes beyond the standard OpenID Connect ones |
| `grant_types` | defaults to the app type's usual grants (kept when left out later): `client_credentials` for `service`, otherwise `authorization_code` and `refresh_token`. A `device` app must list `urn:ietf:params:oauth:grant-type:device_code` itself |
| `allowed_orgs` | organization ids whose members may sign in; empty allows all |
| `authorization_details_types` | RAR types the app may request ([API.md](API.md#rich-authorization-requests)) |
| `require_consent`, `require_dpop`, `require_par`, `require_signed_request_object` | flags, false when left out |
| `backchannel_logout_uri`, `frontchannel_logout_uri`, `resource_uri` | optional URIs |
| `token_endpoint_auth_method` | e.g. `private_key_jwt`, `tls_client_auth` |
| `tls_client_auth_subject_dn`, `tls_client_auth_san_dns`, `tls_client_auth_san_uri`, `tls_client_auth_san_ip`, `tls_client_auth_san_email` | the certificate subject for `tls_client_auth` (RFC 8705); set one |
| `tls_client_certificate_bound_access_tokens` | flag: bind the app's tokens to its TLS client certificate |
| `backchannel_token_delivery_mode`, `backchannel_client_notification_endpoint` | CIBA: `poll` or `ping`, and ping's callback URL |
| `backchannel_user_notification` | CIBA: how the user hears of a request, `email` (the default when left out), `sms` or `actions` |
| `jwks` | the app's public keys as JSON, e.g. `jsonencode({ keys = [...] })`; compared by meaning, not text |

Exports `id`, `client_id`, `confidential` and, for a confidential app,
`client_secret` (sensitive). The API shows a secret only when the app is
created, so the secret is in the state of the run that created the app, and
null after an import. Rotating it (in the console or with
`oauthz apps rotate-secret`) invalidates the old secret at once and does not
update the state: the state keeps the old value (or null after an import).
Take the new secret from the rotation's answer and give it to the app's
deployments yourself.

Leaving an argument out clears it on the next apply (lists become empty,
flags false, strings unset), except `grant_types`, which keeps the server's
value.

### Import

Every resource imports by id:

```bash
terraform import oauthz_org.acme zid:eu1:org:…
terraform import oauthz_app.storefront zid:eu1:app:…
```

## Testing

`make terraform` runs the tests and fails below 100% statement coverage.
They drive the provider over the plugin protocol the way Terraform does
(validate, plan, apply, read, import) and enforce Terraform's own rules: the
applied state matches every known planned value, nothing stays unknown, and
a plan right after an apply proposes no change. They run against an
in-memory stand-in for the API (including one behind mutual TLS) and, with
`OAUTHZ_TF_URL` and `OAUTHZ_TF_TOKEN` set, against a real server:
`scripts/e2e.sh` does that after the browser tests. In CI the browser-test
job also applies, re-plans and destroys `terraform/examples/basic` with the
`terraform` CLI (`E2E_TERRAFORM_CLI=1`), and the `terraform` job runs
`gofmt`, `go vet` and `govulncheck`.
