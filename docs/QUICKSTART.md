# Quickstart

From nothing to signing in, on your machine, in about five minutes. You need
Docker with Compose, `openssl`, `curl` and `jq`.

## 1. Start oauthz

```bash
git clone https://github.com/antsecco/oauthz && cd oauthz/examples/docker-compose
export OAUTHZ_MASTER_KEY=$(openssl rand -base64 32)
docker compose -f compose.quickstart.yaml up -d --wait
```

This runs oauthz and Postgres on `http://localhost:8080` (this machine only)
and returns once oauthz is ready. Emails and one-time
codes go to the log (`docker compose -f compose.quickstart.yaml logs oauthz`).

## 2. Get the admin token

```bash
PAT=$(docker compose -f compose.quickstart.yaml exec -T oauthz oauthz bootstrap-token)
```

It is a super-admin token for the management API, written once on the first
start. Keep it safe.

## 3. Create your admin user

```bash
BASE=http://localhost:8080
read -rsp 'Password for you@example.com: ' PASSWORD; echo
USER_ID=$(jq -n --arg p "$PASSWORD" '{email:"you@example.com",email_verified:true,password:$p}' |
  curl -s -H "authorization: Bearer $PAT" -H 'content-type: application/json' $BASE/api/v1/users -d @- | jq -r .id)
unset PASSWORD
TENANT=$(curl -s -H "authorization: Bearer $PAT" $BASE/api/v1/me | jq -r .tenant_id)
curl -s -H "authorization: Bearer $PAT" -H 'content-type: application/json' $BASE/api/v1/authz/tuples \
  -d "{\"writes\":[\"tenant:$TENANT#admin@user:$USER_ID\"]}"
```

## 4. Sign in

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
