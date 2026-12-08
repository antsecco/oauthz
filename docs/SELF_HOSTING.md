# Self-hosting

oauthz is one container (the server and the hosted UI) plus Postgres 14 or
newer. Redis is optional: it shares rate limits and cache invalidation across
replicas. This page covers installing it; [OPERATIONS.md](OPERATIONS.md) is the
configuration and operations reference (every setting, TLS, backups, key
rotation, upgrades, monitoring, audit streaming).

- [Releases and images](#releases-and-images)
- [Try it locally](#try-it-locally)
- [Kubernetes with Helm](#kubernetes-with-helm)
- [Docker Compose](#docker-compose)
- [Other ways to run it](#other-ways-to-run-it)
- [First start: your first admin](#first-start-your-first-admin)
- [Before going live](#before-going-live)

## Releases and images

| Artifact | Where |
|---|---|
| Container image (linux/amd64, linux/arm64) | `ghcr.io/antsecco/oauthz` |
| The same, built with [Minimal](BUILDING.md#building-with-minimal) | `ghcr.io/antsecco/oauthz-minimal` |
| Helm chart (OCI) | `oci://ghcr.io/antsecco/charts/oauthz`, and a `.tgz` on each GitHub release |
| Binaries (linux-gnu amd64 / arm64, with the UI) | assets of each GitHub release |
| Vulnerability reports, SBOMs, provenance | files of each GitHub release, and the repository's code scanning alerts |

Image tags:

| Tag | Meaning |
|---|---|
| `0.1.0-alpha.1` (a release version) | a release; never moves |
| `latest` | the newest stable (non pre-release) release |
| `dev` | the head of `main`; moves with every merge |
| `0.1.0-dev.<n>` | a build of `main` (`n` is the CI run); never moves |
| `sha-<commit>` | the build of that commit |

A release does not rebuild anything: its tags point at the very image that was
built, tested and scanned when its commit landed on `main`. Each GitHub release
(and the rolling `dev` pre-release) links its images and chart, lists the
vulnerabilities found in them and in its dependencies, and carries the full
reports, SBOMs, provenance and checksums
([RELEASING.md](RELEASING.md#what-a-release-contains)). Nightly patch releases
put the newest release on a refreshed base image when that fixes
vulnerabilities.

Pin an image by digest in production: `ghcr.io/antsecco/oauthz@sha256:…`
(the digest is in each release's notes).

## Try it locally

With Docker Compose, everything on `http://localhost:8080` (emails and one-time
codes are written to the log):

```bash
cd examples/docker-compose
export OAUTHZ_MASTER_KEY=$(openssl rand -base64 32)
docker compose -f compose.quickstart.yaml up -d --wait
docker compose -f compose.quickstart.yaml exec oauthz oauthz bootstrap-token
```

Then create your first admin (below) and sign in at `http://localhost:8080/ui/`.

## Kubernetes with Helm

Mutual TLS is required by default: give the chart the Secrets with the
server's CA, certificate and key (`mtls.server.*`, see the
[chart's README](../charts/oauthz/README.md#mutual-tls)), or turn it off for a
trial as below. The bundled Postgres needs `pqc.mode=loose`, since it does not
serve post-quantum TLS ([Post-quantum TLS](OPERATIONS.md#post-quantum-tls)).
Otherwise no values are needed: one replica, a bundled Postgres
with a persistent volume, and a generated master key and database password that
are kept across upgrades and on uninstall.

```bash
helm install oauthz oci://ghcr.io/antsecco/charts/oauthz --version 0.1.0-alpha.1 --set mtls.enabled=false --set pqc.mode=loose
kubectl rollout status deploy/oauthz
kubectl exec deploy/oauthz -- oauthz bootstrap-token
```

For production set a public URL and region, use your own Postgres and enable
the ingress; the [chart's README](../charts/oauthz/README.md) has a complete
production example, every value, built-in TLS, route mapping and audit
streaming.

## Docker Compose

[`examples/docker-compose/compose.yaml`](../examples/docker-compose/compose.yaml)
runs Postgres, Redis, two oauthz replicas and Caddy with automatic TLS for the
tenant subdomains:

```bash
cd examples/docker-compose
cp ../env/production.env oauthz.env      # then replace every CHANGE_ME
echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)" > .env
docker compose up -d
docker compose exec oauthz-1 oauthz bootstrap-token
```

## Other ways to run it

| | |
|---|---|
| [`examples/kubernetes/`](../examples/kubernetes/) | Kustomize base: hardened Deployment (restricted pod security), Service, PDB, HPA, Ingress, NetworkPolicy, Redis. Create the Secret yourself (`secret.example.yaml`). |
| [`examples/reverse-proxy/`](../examples/reverse-proxy/) | Caddy (wildcard TLS for tenants, on-demand TLS for custom domains) and nginx. Or let oauthz terminate TLS itself with ACME ([built-in HTTPS](OPERATIONS.md#built-in-https-no-proxy)). |
| [`examples/env/production.env`](../examples/env/production.env) | Every environment variable, annotated. |
| Container | `docker run -p 8443:8443 -p 8080:8080 -v ./tls:/etc/oauthz/tls/server:ro --env-file production.env ghcr.io/antsecco/oauthz:0.1.0-alpha.1` (with `ca.crt`, `tls.crt`, `tls.key` in `./tls`; [mutual TLS](OPERATIONS.md#mutual-tls) is required unless `OAUTHZ_MTLS=disabled`) |
| Binary | Unpack `oauthz-<version>-linux-<arch>.tar.gz` from a release and run `OAUTHZ_UI_DIR=./ui ./oauthz serve` with the environment set. It needs glibc 2.36 or newer (Debian 12, Ubuntu 22.10, RHEL 10). |

The image is distroless (no shell), runs as user 65532 with a read-only root
filesystem, and only writes the first-start token to `/var/lib/oauthz`.

## First start: your first admin

On its first start against an empty database, oauthz creates the default
tenant and a super-admin service account, and writes that account's token to
`OAUTHZ_BOOTSTRAP_PAT_FILE` (`/var/lib/oauthz/bootstrap-admin.pat` in the
image). Print it with `oauthz bootstrap-token` and keep it safe: it is written
once. Use it to create your own admin user:

```bash
BASE=https://auth.example.com          # your OAUTHZ_PUBLIC_URL
PAT=<the bootstrap token>
USER_ID=$(curl -s -H "authorization: Bearer $PAT" -H 'content-type: application/json' $BASE/api/v1/users \
  -d '{"email":"you@example.com","email_verified":true,"password":"<a long password>"}' | jq -r .id)
TENANT=$(curl -s -H "authorization: Bearer $PAT" $BASE/api/v1/me | jq -r .tenant_id)
curl -s -H "authorization: Bearer $PAT" -H 'content-type: application/json' $BASE/api/v1/authz/tuples \
  -d "{\"writes\":[\"tenant:$TENANT#admin@user:$USER_ID\"]}"
```

Then sign in at `$BASE/ui/` and continue in the admin console.

## Before going live

Work through the [production checklist](OPERATIONS.md#production-checklist):
a stable `OAUTHZ_REGION`, a backed-up master key, TLS, Postgres backups, a real
email provider, metrics and alerts, and audit streaming to your SIEM.
