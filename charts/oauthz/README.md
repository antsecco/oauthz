# oauthz Helm chart

Installs [oauthz](../../README.md): a multi-tenant OpenID Connect / OAuth 2
provider with ReBAC authorization, SCIM, federation and a hosted UI.

```bash
helm install oauthz oci://ghcr.io/antsecco/charts/oauthz --version 0.1.0-alpha.1
# from a checkout: helm install oauthz charts/oauthz
# the head of main: --version is the newest 0.1.0-dev.<n> (see docs/RELEASING.md)
```

No values are needed. The defaults give one replica, a bundled Postgres
(StatefulSet with an 8Gi volume), a generated master key and database
password (kept across upgrades), and a ClusterIP service. Then:

```bash
kubectl rollout status deploy/oauthz
kubectl exec deploy/oauthz -- oauthz bootstrap-token     # super-admin token
```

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
ingress:
  enabled: true
  className: nginx
  annotations: { cert-manager.io/cluster-issuer: letsencrypt }
  hosts:
    - { host: auth.example.com, paths: [{ path: /, pathType: Prefix }] }
    - { host: "*.auth.example.com", paths: [{ path: /, pathType: Prefix }] }   # tenants
  tls:
    - { secretName: oauthz-tls, hosts: [auth.example.com, "*.auth.example.com"] }
autoscaling: { enabled: true, minReplicas: 3, maxReplicas: 12 }
networkPolicy: { enabled: true }
metrics: { serviceMonitor: { enabled: true } }
```

Instead of an ingress, the server can terminate TLS itself and order
certificates over ACME for every tenant and custom domain:

```yaml
config: { publicUrl: https://auth.example.com }
service: { type: LoadBalancer, externalTrafficPolicy: Local }
tls: { enabled: true, acme: { email: ops@example.com } }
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
`introspect`, `revoke`, `userinfo`, `end_session`, `jwks`, `login`, `api`,
`scim`, `ui`, `healthz`, `readyz`, `metrics`, `tls_ask`. See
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
| `metrics.enabled` / `token` / `serviceMonitor.enabled` | `true` / generated / `false` | `/metrics` with a bearer token |
| `postgresql.enabled` | `true` | bundled Postgres; `auth.*`, `persistence.*`, `resources` |
| `externalDatabase.url` / `existingSecret` | – | when `postgresql.enabled=false` |
| `redis.enabled` / `url` / `existingSecret` | `false` | shared rate limits across replicas |
| `service.type` / `port` | `ClusterIP` / `80` | |
| `ingress.*` | disabled | class, annotations, hosts, TLS |
| `tls.enabled` / `acme.*` / `existingSecret` | `false` | built-in HTTPS |
| `autoscaling.*` | disabled | HPA on CPU (and memory) |
| `podDisruptionBudget.enabled` | on with more than one replica | |
| `networkPolicy.enabled` | `false` | also restricts the bundled Postgres and Redis to the server |
| `resources`, `podSecurityContext`, `securityContext`, probes | restricted, non-root, read-only root | |
| `nodeSelector`, `tolerations`, `affinity`, `topologySpreadConstraints` | spread over zones and nodes | |
| `extraVolumes`, `extraVolumeMounts` | `[]` | |

`helm test oauthz` checks that discovery answers.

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
