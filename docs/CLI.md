# Management CLI

The `oauthz` binary also drives the [management API](API.md#management-api)
of a running tenant. Its commands come from the OpenAPI document built into
the binary, so they always match the server version they ship with, and
every operation has one.

```bash
export OAUTHZ_URL=https://acme.auth.example.com
export OAUTHZ_TOKEN_FILE=~/.config/oauthz/token   # or OAUTHZ_TOKEN
oauthz users list --q ann
oauthz orgs create --name Acme --slug acme
oauthz users set-state zid:eu1:user:01… --state disabled
```

Mutual TLS is the server's default: it then asks every client for a
certificate from its client CA, the CLI included. Give one with
`OAUTHZ_CERT_FILE` and `OAUTHZ_KEY_FILE`, and the server's CA with
`OAUTHZ_CA_FILE` if it is not publicly trusted.

The image's own binary works too. The image has no shell to set variables
in, so give the settings as options, and reach the local listener under the
tenant's host name (the tenant comes from the `Host` header):

```bash
kubectl exec deploy/oauthz -- oauthz --url https://acme.auth.example.com:8443 \
  --resolve acme.auth.example.com:127.0.0.1 --ca-file /path/to/server-ca.pem \
  --cert-file /path/to/client.pem --key-file /path/to/client-key.pem \
  --token-file /path/to/token keys list
```

With `OAUTHZ_MTLS=disabled` and no HTTPS listener, the plain listener
answers instead: `--url http://acme.auth.example.com:8080`, without the
certificate options. Under mutual TLS the plain listener only redirects to
HTTPS; the CLI does not follow redirects (the token stays where it was
sent) and names the URL to use.

## Commands

`oauthz help` lists the groups, `oauthz <group>` its commands and
`oauthz <group> <command> --help` one command's arguments and options.

| Group | Commands |
|---|---|
| `users` | `list`, `create`, `get`, `update`, `delete`, `set-state`, `set-password`, `invite`, `unlock`, `reset-mfa`, `credentials`, `remove-credential`, `identities`, `memberships`, `sessions`, `end-session`, `end-sessions`, `tokens`, `revoke-token` |
| `orgs` | `list`, `create`, `get`, `update`, `delete`, `members`, `add-member`, `set-member-roles`, `remove-member` |
| `projects`, `apps` | projects with `list-apps` and `create-app`; apps with `list`, `get`, `update`, `delete`, `rotate-secret` |
| `teams`, `roles`, `domains`, `idps`, `scim-tokens`, `registration-tokens`, `setup-links`, `service-accounts` | `list`, `create` and, where the API has them, `get`, `update`, `delete`, `verify` (domains), `revoke` (SCIM and registration tokens, setup links) and their members, assignees or tokens |
| `tenant` | `get`, `update`, `settings`, `set-settings`, `providers`, `set-provider`, `delete-provider`, `test-provider` |
| `keys`, `audit`, `analytics`, `authz`, `actions`, `impersonations`, `me`, `discovery` | signing keys, the audit log (`export` prints NDJSON), sign-in analytics (`sign-ins`), ReBAC checks and tuples, webhooks, impersonation, your own account, and the context, branding and OpenAPI documents |
| `system` | platform super-admin: tenants and platform impersonators |

* Path parameters are positional arguments, in the order of the path:
  `oauthz orgs remove-member <id> <principal>`.
* Query parameters and request body fields are options: `--name value` or
  `--name=value`; `-` and `_` are the same in names. A field the schema types
  as a string takes the text as is, a boolean `true` or `false`, a number a
  number, a list a JSON array or one item per option, and repeated options
  add up (`--redirect-uris https://a/cb --redirect-uris https://b/cb`); other fields
  take JSON, or else the text. Query options are checked the same way
  (`--limit` takes a whole number). Fields the schema does not list are sent
  too.
* `--data` gives the whole body as JSON, `@file` or `@-` (standard input);
  field options are set over it.
* `--paginate` on a list command fetches every page (by cursor, the audit
  log's sequence number, or offset) and prints one list; a page that comes
  back again, or without the list, stops it with an error.
* `oauthz api <METHOD> <PATH>` sends any request, e.g.
  `oauthz api GET /api/v1/users --q ann`: options go in the query of a GET,
  HEAD or DELETE and in the JSON body of other methods.

Responses are printed as indented JSON (other content, such as the audit
export's NDJSON, as it arrives, so an export of any size needs no memory). A refusal prints the status and the problem's title,
detail and code on standard error and exits with 1; a wrong command line
exits with 2 without sending anything.

## Settings

| Setting | |
|---|---|
| `OAUTHZ_URL` or `--url` | The tenant's URL: its host (`<slug>.<base domain>`, an org host or a custom domain), with a path prefix if a proxy adds one. |
| `OAUTHZ_TOKEN`, `OAUTHZ_TOKEN_FILE` or `--token-file` | A personal or service-account token (`oaz_pat_…`). There is no option for the token itself: arguments are visible to other users of the machine. |
| `OAUTHZ_CA_FILE` or `--ca-file` | Extra trusted CA certificates (PEM), next to the public roots. |
| `OAUTHZ_CERT_FILE` and `OAUTHZ_KEY_FILE`, or `--cert-file` and `--key-file` | A client certificate and its key (PEM), for a server that requires mutual TLS (the default). Both or neither. |
| `OAUTHZ_PQC_ENABLED`, `OAUTHZ_PQC_MODE` | The TLS policy, as for the server: post-quantum key exchange, strict by default. Set `OAUTHZ_PQC_MODE=loose` to reach a proxy that offers only classical key exchange. |
| `--resolve HOST:ADDRESS` | Connect to ADDRESS for HOST, without DNS (a tenant before its DNS exists, or one instance behind a load balancer). The connection then bypasses any proxy, which would resolve HOST itself. |

The options before the group (`oauthz --url … users list`) win over the
environment. The token is sent only over HTTPS, or over plain HTTP to this
machine; anything else is refused before connecting. What counts is the
address the connection goes to: a loopback address, `localhost` or
`*.localhost` (which connect to 127.0.0.1 or ::1 without asking DNS or a
proxy), unless `--resolve` points the name elsewhere (the last
`--resolve` for a name wins; an IP address in the URL is used as it is). Plain HTTP never goes through a proxy
(`HTTP_PROXY`), which would carry the token off the machine.
