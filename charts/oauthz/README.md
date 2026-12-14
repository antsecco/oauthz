# oauthz Helm chart

Installs [oauthz](../../README.md): a multi-tenant OpenID Connect / OAuth 2
provider with ReBAC authorization, SCIM, federation and a hosted UI.

```bash
helm install oauthz oci://ghcr.io/antsecco/charts/oauthz --version 0.1.0-alpha.1
# from a checkout: helm install oauthz charts/oauthz
# the head of main: --version is the newest 0.1.0-dev.<n> (see docs/RELEASING.md)
```

Mutual TLS is required by default, so an install names the Secrets with the
server's CA, certificate and key ([Mutual TLS](#mutual-tls)), or turns it off
explicitly for a trial: `--set mtls.enabled=false`. The bundled Postgres does
not serve post-quantum TLS, so with it set `--set pqc.mode=loose` (the chart
refuses the default `strict` there; use `externalDatabase` with
`sslmode=verify-full` for strict). Nothing else is needed.
The defaults give one replica, a bundled Postgres (StatefulSet with an 8Gi
volume), a generated master key and database password (kept across
upgrades), and a ClusterIP service. Then:

Before installing against an empty database, create a Kubernetes Secret with
`email` and `password` keys and set `bootstrapAdmin.existingSecret` to its
name. oauthz creates that user as the platform and default-tenant admin; its
random PAT is available once with `oauthz bootstrap-token`.

```bash
kubectl rollout status deploy/oauthz
kubectl exec deploy/oauthz -- oauthz bootstrap-token     # first-start admin PAT
```

## Mutual TLS

With `mtls.enabled` (the default) the server terminates TLS on
`tls.containerPort` (service port `service.httpsPort`) and accepts only clients
presenting a certificate issued by the CA. Each of the three files comes from
its own Secret, under the file name (key) you give, and is mounted at a fixed
path:

```yaml
mtls:
  enabled: true
  server:
    ca:   { secretName: oauthz-client-ca,  key: ca.crt }    # -> /etc/oauthz/tls/server/ca.crt
    cert: { secretName: oauthz-server-crt, key: tls.crt }   # -> /etc/oauthz/tls/server/tls.crt
    key:  { secretName: oauthz-server-key, key: tls.key }   # -> /etc/oauthz/tls/server/tls.key
```

The secrets may be the same Secret with different keys (a
`kubernetes.io/tls` Secret holds `tls.crt` and `tls.key`, and cert-manager
adds `ca.crt`). Leave `cert` and `key` empty to use `tls.existingSecret`, or
ACME with `tls.enabled`. The certificate must name the public host (and
`*.<host>` for tenants); `config.publicUrl` must be https and defaults to
`https://<release>.<namespace>.svc.cluster.local`.

* Probes and metrics stay on the plain port, which redirects everything else
  to HTTPS (`tls.httpRedirect` must stay on).
* An ingress in front must pass TLS through (ingress-nginx:
  `nginx.ingress.kubernetes.io/ssl-passthrough: "true"`); the chart points the
  ingress at the HTTPS port. A `LoadBalancer` service works as is.
* The chart refuses to render without the CA and a server certificate source,
  and `mtls.enabled=false` sets `OAUTHZ_MTLS=disabled`.
* `mtls.mode: optional` asks for client certificates without requiring them,
  for OAuth clients using RFC 8705; behind a TLS-terminating ingress set
  `clientCertificates.header` and `.proxies` instead
  ([OAuth client certificates](../../docs/OPERATIONS.md#oauth-client-certificates-rfc-8705)).

Outbound connections (identity providers, webhooks, SMTP, LDAP, audit sinks,
SMS and CAPTCHA APIs) have their own, optional section, again one Secret and
file name each:

```yaml
clients:
  ca:   { secretName: corp-ca,          key: ca.crt }   # -> /etc/oauthz/tls/client/ca.crt, trusted next to the public roots
  cert: { secretName: oauthz-outbound,  key: tls.crt }  # -> /etc/oauthz/tls/client/tls.crt, presented when a server asks
  key:  { secretName: oauthz-outbound,  key: tls.key }  # -> /etc/oauthz/tls/client/tls.key
```

See [docs/OPERATIONS.md](../../docs/OPERATIONS.md#mutual-tls).

## Production

```yaml
replicaCount: 3
config:
  publicUrl: https://auth.example.com
  region: eu1                      # never change after the first start
  emailProvider: {"provider": "smtp", "host": "smtp.example.com", "port": 587, "security": "starttls",
                  "username": "oauthz", "password": "…", "from": "Login <login@example.com>"}
masterKey:
  existingSecret: oauthz-master-key   # key OAUTHZ_MASTER_KEYS; back it up
postgresql:
  enabled: false
externalDatabase:
  existingSecret: oauthz-db           # key DATABASE_URL
redis:
  enabled: true                       # or url / existingSecret for an external one
mtls:
  server:
    ca:   { secretName: oauthz-client-ca, key: ca.crt }
    cert: { secretName: oauthz-tls, key: tls.crt }      # auth.example.com and *.auth.example.com
    key:  { secretName: oauthz-tls, key: tls.key }
ingress:
  enabled: true
  className: nginx
  annotations: { nginx.ingress.kubernetes.io/ssl-passthrough: "true" }
  hosts:
    - { host: auth.example.com, paths: [{ path: /, pathType: Prefix }] }
    - { host: "*.auth.example.com", paths: [{ path: /, pathType: Prefix }] }   # tenants
autoscaling: { enabled: true, minReplicas: 3, maxReplicas: 12 }
networkPolicy: { enabled: true }
metrics: { serviceMonitor: { enabled: true } }
```

Instead of an ingress, a `LoadBalancer` service can reach the server, which
can also order its certificates over ACME for every tenant and custom domain:

```yaml
config: { publicUrl: https://auth.example.com }
service: { type: LoadBalancer, externalTrafficPolicy: Local }
tls: { enabled: true, acme: { email: ops@example.com } }
mtls: { server: { ca: { secretName: oauthz-client-ca, key: ca.crt } } }
```

## Routes

Each public endpoint has a well-known name and can be served under another
path. Discovery, links, cookie paths and the hosted UI follow, and the
internal paths keep working:

```yaml
routes:
  authorize: /connect/authorize
  token: /connect/token
  userinfo: /connect/userinfo
  ui: /portal
  api: /manage/v1
```

Names: `authorize`, `token`, `par`, `device_authorization`, `device`,
`introspect`, `revoke`, `userinfo`, `end_session`, `jwks`, `register`, `login`,
`api`, `scim`, `ui`, `healthz`, `readyz`, `metrics`, `tls_ask`. See
[docs/OPERATIONS.md](../../docs/OPERATIONS.md#routes).

## Values

| Key | Default | |
|---|---|---|
| `image.repository` / `tag` / `digest` | `ghcr.io/antsecco/oauthz` / appVersion / – | server image |
| `replicaCount` | `1` | ignored with `autoscaling.enabled` |
| `config.publicUrl` | ingress host, else the service's cluster DNS name | `OAUTHZ_PUBLIC_URL` |
| `config.region` | `r1` | identifier region, fixed after the first start |
| `config.*` | see `values.yaml` | other `OAUTHZ_*` settings |
| `routes` | `{}` | route name → public path (`OAUTHZ_ROUTE_*`) |
| `auditSinks` / `auditSinksExistingSecret` | `[]` | stream audit events as JSON Lines (HTTP, TCP, file, stdout) |
| `extraEnv`, `extraEnvFrom` | `[]` | anything else, e.g. `OTEL_EXPORTER_OTLP_ENDPOINT` |
| `masterKey.existingSecret` / `value` | generated | kept on upgrade and uninstall |
| `bootstrapAdmin.existingSecret` | – | Secret with `email` and `password` keys for first-start platform admin |
| `metrics.enabled` / `token` / `serviceMonitor.enabled` | `true` / generated / `false` | `/metrics` with a bearer token |
| `postgresql.enabled` | `true` | bundled Postgres; `auth.*`, `persistence.*`, `resources` |
| `externalDatabase.url` / `existingSecret` | – | when `postgresql.enabled=false` |
| `redis.enabled` / `url` / `existingSecret` | `false` | shared rate limits across replicas |
| `service.type` / `port` | `ClusterIP` / `80` | |
| `ingress.*` | disabled | class, annotations, hosts, TLS |
| `mtls.enabled` | `true` | require client certificates; `false` sets `OAUTHZ_MTLS=disabled` |
| `mtls.mode` | `required` | `optional`: ask for client certificates without requiring them (RFC 8705) |
| `clientCertificates.header` / `.proxies` | – / `[]` | RFC 8705 behind a TLS-terminating ingress: the forwarded-certificate header and who may set it |
| `mtls.server.{ca,cert,key}.secretName` / `.key` | – / `ca.crt`, `tls.crt`, `tls.key` | one Secret and file name each, mounted in `/etc/oauthz/tls/server/` |
| `clients.{ca,cert,key}.secretName` / `.key` | – / `ca.crt`, `tls.crt`, `tls.key` | outbound CA and client certificate, mounted in `/etc/oauthz/tls/client/` |
| `tls.enabled` / `acme.*` / `existingSecret` | `false` | built-in HTTPS (on with `mtls.enabled`) |
| `autoscaling.*` | disabled | HPA on CPU (and memory) |
| `podDisruptionBudget.enabled` | on with more than one replica | |
| `networkPolicy.enabled` | `false` | also restricts the bundled Postgres and Redis to the server |
| `resources`, `podSecurityContext`, `securityContext`, probes | restricted, non-root, read-only root | |
| `nodeSelector`, `tolerations`, `affinity`, `topologySpreadConstraints` | spread over zones and nodes | |
| `extraVolumes`, `extraVolumeMounts` | `[]` | |

`helm test oauthz` checks that discovery answers; with mTLS, that probes answer
on the plain port and that the HTTPS port refuses a client without a
certificate.

## Audit streaming

Audit events are always stored in Postgres. To also ship them to your log
pipeline as JSON Lines:

```yaml
auditSinks:
  - { name: stdout, type: stdout }                       # picked up by the cluster's log collector
  - name: siem
    type: http
    url: https://siem.example.com/ingest
    headers: { Authorization: "Bearer …" }
    event_types: ["session.*", "user.*", "impersonation.*"]
```

See [docs/OPERATIONS.md](../../docs/OPERATIONS.md#audit-streaming) for every option.

## Uninstalling

`helm uninstall` keeps the master key Secret, the bundled Postgres password
Secret and the data volume (`data-<release>-postgresql-0`). Delete them by
hand to remove everything.
