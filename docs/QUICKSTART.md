# Quickstart

From nothing to signing in, on your machine, in about five minutes. You need
Docker with Compose, `openssl`, `curl` and `jq`.

## 1. Start oauthz

```bash
git clone https://github.com/antsecco/oauthz && cd oauthz/examples/docker-compose
export OAUTHZ_MASTER_KEY=$(openssl rand -base64 32)
export OAUTHZ_BOOTSTRAP_ADMIN_EMAIL=you@example.com
read -rsp 'Password for you@example.com: ' OAUTHZ_BOOTSTRAP_ADMIN_PASSWORD; echo
docker compose -f compose.quickstart.yaml up -d --wait
```

This runs oauthz and Postgres on `http://localhost:8080` (this machine only)
and returns once oauthz is ready. Emails and one-time
codes go to the log (`docker compose -f compose.quickstart.yaml logs oauthz`).

## 2. Configure the first admin

```bash
PAT=$(docker compose -f compose.quickstart.yaml exec -T oauthz oauthz bootstrap-token)
```

This random PAT belongs to the bootstrapped human super-admin user and is
written once to the configured PAT file. Keep it safe.

For Kubernetes, store these values in a Secret and set the chart's
`bootstrapAdmin.existingSecret`. The user is created only when no platform
super admin exists. Restarting with changed Secret values does not change the
existing account.

## 3. Sign in

Open <http://localhost:8080/ui/> and sign in as `you@example.com`. In the
admin console, create an organization, a project in it and an app in the
project: the app's client ID and secret, with the discovery URL
`http://localhost:8080/.well-known/openid-configuration`, are what your
application's OIDC library needs.

## Next

- [Configuration](CONFIGURATION.md): every setting, with defaults in
  [`oauthz.yaml`](../oauthz.yaml).
- [Self-hosting](SELF_HOSTING.md): Helm, Kubernetes and going live.
  Outside this trial, mutual TLS is required unless you set
  `OAUTHZ_MTLS=disabled` ([Mutual TLS](OPERATIONS.md#mutual-tls)).
- [API](API.md): the management API and OAuth endpoints.

Stop and remove everything with
`docker compose -f compose.quickstart.yaml down -v`.
