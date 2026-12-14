# Configuration

oauthz reads its configuration at start-up. Everything has a default except
three required settings: the region, the database URL and the master key.

[`oauthz.yaml`](../oauthz.yaml), at the root of the repository, lists every
setting with its default and an explanation. It is the reference for this
page, and a starting point for your own file.

## Where settings come from

Each setting has one name, such as `OAUTHZ_PUBLIC_URL`, used everywhere:

| Source | Example | Use it for |
|---|---|---|
| Environment variable | `OAUTHZ_PUBLIC_URL=https://auth.example.com` | containers, systemd, CI |
| `<NAME>_FILE` | `OAUTHZ_MASTER_KEY_FILE=/run/secrets/master-key` | secrets mounted as files |
| Configuration file | `OAUTHZ_PUBLIC_URL: https://auth.example.com` in the file named by `OAUTHZ_CONFIG_FILE` | everything that is not secret |
| Default | `http://localhost:8080` | what `oauthz.yaml` shows |

Earlier sources win: a variable set in the environment overrides the file,
and the file overrides the default. An empty value, or `null` in the file,
counts as unset.

### The configuration file

```bash
cp oauthz.yaml /etc/oauthz/oauthz.yaml   # then edit
OAUTHZ_CONFIG_FILE=/etc/oauthz/oauthz.yaml oauthz
```

- Keys are the setting names, at the top level of the file. A key that is
  not a setting stops the server with an error, so a typo does not go
  unnoticed.
- Settings that take JSON (`OAUTHZ_EMAIL_PROVIDER`, `OAUTHZ_SMS_PROVIDER`,
  `OAUTHZ_AUDIT_SINKS`, `OAUTHZ_ROUTES`) can be written as YAML maps and
  lists.
- The `<NAME>_FILE` forms of the secrets below work in the file too.
- Keep secrets out of the file: the database URL, master keys, provider
  credentials, Redis passwords and the metrics token belong in the
  environment or in `<NAME>_FILE`.
- `RUST_LOG` and the `OTEL_*` variables are read by libraries before the
  file is, so set them in the environment.

### Secrets from files

These settings also accept `<NAME>_FILE`, a path to a file whose trimmed
contents are the value (e.g. a Kubernetes or Docker secret):
`DATABASE_URL`, `REDIS_URL`, `OAUTHZ_MASTER_KEY`, `OAUTHZ_MASTER_KEYS`,
`OAUTHZ_EMAIL_PROVIDER`, `OAUTHZ_SMS_PROVIDER`, `OAUTHZ_METRICS_TOKEN` and
`OAUTHZ_AUDIT_SINKS`. A `<NAME>_FILE` wins over `<NAME>`.

## Settings by topic

Defaults and explanations for each are in [`oauthz.yaml`](../oauthz.yaml);
the linked sections go into depth.

| Topic | Settings | More |
|---|---|---|
| Required | `OAUTHZ_REGION`, `DATABASE_URL`, `OAUTHZ_MASTER_KEY` / `OAUTHZ_MASTER_KEYS` | [Key rotation](OPERATIONS.md#key-rotation) |
| Serving | `OAUTHZ_LISTEN`, `OAUTHZ_PUBLIC_URL`, `OAUTHZ_DEFAULT_TENANT_SLUG`, `OAUTHZ_BOOTSTRAP_ADMIN_EMAIL`, `OAUTHZ_BOOTSTRAP_ADMIN_PASSWORD`, `OAUTHZ_UI_DIR`, `OAUTHZ_REQUEST_TIMEOUT_SECS`, `OAUTHZ_MAX_BODY_BYTES`, `OAUTHZ_RUN_WORKERS` | [Topology](OPERATIONS.md#topology) |
| HTTPS and mutual TLS | `OAUTHZ_MTLS`, `OAUTHZ_TLS_*`, `OAUTHZ_ACME_*`, `OAUTHZ_HTTP_REDIRECT` | [DNS and TLS](OPERATIONS.md#dns-and-tls), [Mutual TLS](OPERATIONS.md#mutual-tls) |
| OAuth client certificates (RFC 8705) | `OAUTHZ_CLIENT_CERT_CA_FILE`, `OAUTHZ_CLIENT_CERT_HEADER`, `OAUTHZ_CLIENT_CERT_PROXIES` | [OAuth client certificates](OPERATIONS.md#oauth-client-certificates-rfc-8705) |
| Post-quantum TLS | `OAUTHZ_PQC_ENABLED`, `OAUTHZ_PQC_MODE` | [Post-quantum TLS](OPERATIONS.md#post-quantum-tls) |
| Outbound TLS | `OAUTHZ_CLIENT_TLS_*` | [Outbound TLS](OPERATIONS.md#outbound-tls) |
| Proxies and networking | `OAUTHZ_TRUST_PROXY_HEADERS`, `OAUTHZ_TRUSTED_PROXY_HOPS`, `OAUTHZ_ALLOW_PRIVATE_OUTBOUND` | [Production checklist](OPERATIONS.md#production-checklist) |
| Database and cache | `OAUTHZ_DB_MAX_CONNECTIONS`, `REDIS_URL`, `OAUTHZ_CACHE_TTL_SECS` | [Caching](OPERATIONS.md#caching) |
| Security | `OAUTHZ_RATE_LIMIT_PER_MINUTE`, `OAUTHZ_DPOP_NONCE`, `OAUTHZ_BREACH_RANGE_URL`, `OAUTHZ_CAPTCHA_VERIFY_URL` | [DPoP nonces](OPERATIONS.md#dpop-nonces) |
| Email and SMS | `OAUTHZ_EMAIL_PROVIDER`, `OAUTHZ_SMS_PROVIDER`, `OAUTHZ_ALLOW_LOG_PROVIDER` | [Email delivery](OPERATIONS.md#email-delivery) |
| Observability | `OAUTHZ_LOG_FORMAT`, `OAUTHZ_METRICS`, `OAUTHZ_METRICS_TOKEN`, `OAUTHZ_AUDIT_SINKS`, `RUST_LOG`, `OTEL_*` | [Monitoring](OPERATIONS.md#monitoring), [Audit streaming](OPERATIONS.md#audit-streaming) |
| Routes | `OAUTHZ_ROUTES`, `OAUTHZ_ROUTE_<NAME>` | [Routes](OPERATIONS.md#routes) |

Tenant-level settings (sign-in methods, MFA, branding, identity providers,
a tenant's own email and SMS providers) are not here: they live in the
database and are changed in the console or through the
[management API](API.md).

## Other ways to deploy

- **Helm**: the chart's [`values.yaml`](../charts/oauthz/values.yaml) sets
  these for you and takes any other as `extraEnv`
  ([chart README](../charts/oauthz/README.md)).
- **Docker Compose and env files**:
  [`examples/env/production.env`](../examples/env/production.env) is a
  production starting point in env-file form.
