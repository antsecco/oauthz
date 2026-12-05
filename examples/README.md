# Examples

| Directory | What it is |
|---|---|
| [`env/production.env`](env/production.env) | Every environment variable, annotated, with production values to replace. |
| [`env/development.env`](env/development.env) | Local development against `docker compose up -d` (repo root). Codes go to the log. |
| [`docker-compose/compose.yaml`](docker-compose/compose.yaml) | Self-hosted stack: Postgres, Redis, two oauthz replicas, Caddy with automatic TLS. |
| [`docker-compose/compose.dev.yaml`](docker-compose/compose.dev.yaml) | One-command trial on `http://localhost:8080`. |
| [`kubernetes/`](kubernetes/) | Kustomize base: hardened Deployment, Service, PDB, HPA, Ingress (cert-manager), NetworkPolicy, Redis. Create the Secret yourself (see `secret.example.yaml`). |
| [`reverse-proxy/Caddyfile`](reverse-proxy/Caddyfile) | Wildcard TLS for tenants and orgs, on-demand TLS for custom domains guarded by `/tls/ask`. |
| [`reverse-proxy/nginx.conf`](reverse-proxy/nginx.conf) | nginx with an extra login rate limit and internal-only metrics. |
| [`webhook-receiver/`](webhook-receiver/) | Verifying signed Actions requests, consuming audit events and adding token claims. |

Replace every `CHANGE_ME` and `example.com`. Read [`../docs/OPERATIONS.md`](../docs/OPERATIONS.md) before going live.

## Impersonated sessions in your app

When support staff impersonate a user, the ID token, access token and userinfo carry an
RFC 8693 `act` claim next to the user's own `sub`:

```json
{
  "sub": "zid:…:user:…",
  "act": {
    "sub": "zid:…:user:…",
    "impersonation_id": "zid:…:imp:…",
    "name": "Sam Support",
    "email": "sam@example.com",
    "tenant_id": "zid:…:tenant:…"
  }
}
```

Treat `sub` as the user whose data is shown, and `act.sub` as the person acting. Show your
own notice, log `act.sub` with every change, and refuse what support must never do (payments,
deleting the account, changing contact details). The tokens stop working when the
impersonation ends; back-channel logout is sent for its session.
