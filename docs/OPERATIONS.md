# Operating oauthz in production

## Topology

```
            ┌──────────── TLS (wildcard + custom domains) ────────────┐
 browsers → │ reverse proxy / ingress  (Caddy, nginx, ingress-nginx)  │
            └───────────────┬─────────────────────────────────────────┘
                            │ HTTP, X-Forwarded-For / -Proto
                  ┌─────────┴─────────┐
                  │ oauthz × N         │  stateless; any replica serves any host
                  └───┬───────────┬───┘
                      │           │
                 Postgres 14+   Redis (optional: shared rate limits)
```

* Every replica runs the HTTP server and, unless `OAUTHZ_RUN_WORKERS=false`, the
  Actions delivery worker and housekeeping. Deliveries are leased in Postgres, so
  several workers never send the same delivery twice at once.
* Migrations run at start-up inside a Postgres advisory lock (sqlx), so a rolling
  deployment can start several replicas at the same time.

## DNS and TLS

* `OAUTHZ_PUBLIC_URL=https://auth.example.com` serves the default tenant.
* Tenants are served at `https://<tenant>.auth.example.com`, root orgs at
  `https://<org>.<tenant>.auth.example.com`. Point `auth.example.com` and
  `*.auth.example.com` at the proxy and use a wildcard certificate (DNS-01).
  If you have nested subdomains for orgs, add `*.*.auth.example.com` or use
  custom domains instead.
* Custom domains: the customer adds a CNAME to your proxy and the TXT record shown
  in the console, then clicks *Verify*. Use on-demand TLS with
  `GET /tls/ask?domain=<host>`: it answers 200 only for hosts that oauthz serves.
* Set `OAUTHZ_TRUST_PROXY_HEADERS=true` only when every request comes through a
  trusted proxy. oauthz then uses a valid `X-Forwarded-Host` as the public request
  authority for tenant routing, even when the proxy connects with an internal
  service hostname. Without a valid forwarded host, TLS requests still require
  `Host` to match the TLS server name. Set `OAUTHZ_TRUSTED_PROXY_HOPS` to the number of
  proxies that append to `X-Forwarded-For` (default 1: a single load balancer).
  oauthz takes the client IP from that many entries from the right, so addresses
  a client prepends are ignored.

### Built-in HTTPS (no proxy)

oauthz can terminate TLS itself and get certificates from an ACME CA:

```
OAUTHZ_PUBLIC_URL=https://auth.example.com
OAUTHZ_TLS_LISTEN=0.0.0.0:443
OAUTHZ_LISTEN=0.0.0.0:80            # redirects to HTTPS (health/metrics stay plain)
OAUTHZ_ACME_EMAIL=ops@example.com   # optional account contact
# OAUTHZ_ACME_DIRECTORY=https://acme-staging-v02.api.letsencrypt.org/directory
# OAUTHZ_ACME_CA_FILE=/etc/oauthz/acme-ca.pem   # private ACME CA (e.g. step-ca)
# OAUTHZ_HTTP_REDIRECT=false                    # keep the plain listener serving
```

* Certificates are ordered **on demand** on the first TLS connection that names a
  host oauthz serves (the canonical host, existing tenant and root-org subdomains,
  verified custom domains; the same rule as `/tls/ask`), so no wildcard or DNS-01
  is needed. Other names never reach the CA. The first visit to a new host waits a
  few seconds for its certificate.
* Validation is TLS-ALPN-01 on the HTTPS port: port 443 must reach oauthz directly
  (a TCP load balancer is fine; a TLS-terminating one is not).
* The ACME account, certificates and keys (sealed with the master key, re-sealed
  by `oauthz rekey`) are stored in Postgres and shared by every replica; one
  replica orders while the others wait for the result, and a failed order backs
  off (1 minute doubling to 6 hours) instead of hitting CA rate limits.
* Certificates are renewed 30 days before expiry by the workers
  (`OAUTHZ_RUN_WORKERS`); certificates of hosts no longer served (a removed custom
  domain) are dropped.
* A request whose `Host` differs from the TLS server name is answered 421.
* The container runs as a non-root user: listen on high ports
  (`OAUTHZ_TLS_LISTEN=0.0.0.0:8443`, `OAUTHZ_LISTEN=0.0.0.0:8080`) and publish
  them as 443 and 80.
* With your own certificate instead: `OAUTHZ_TLS_CERT_FILE` and
  `OAUTHZ_TLS_KEY_FILE` (PEM; served for every host, typically a wildcard).

### Mutual TLS

Mutual TLS is **required by default**: `oauthz serve` refuses to start unless it
terminates TLS itself and has the CA that client certificates must chain to.

```
OAUTHZ_PUBLIC_URL=https://auth.example.com
OAUTHZ_TLS_LISTEN=0.0.0.0:8443
OAUTHZ_LISTEN=0.0.0.0:8080                       # health, readiness, metrics; redirects the rest
OAUTHZ_TLS_CA_FILE=/etc/oauthz/tls/server/ca.crt # CAs that issue client certificates
OAUTHZ_TLS_CERT_FILE=/etc/oauthz/tls/server/tls.crt
OAUTHZ_TLS_KEY_FILE=/etc/oauthz/tls/server/tls.key   # or neither, for ACME
```

| Variable | |
|---|---|
| `OAUTHZ_MTLS` | `required` (default), `optional` or `disabled`. Anything else is an error. |
| `OAUTHZ_TLS_CA_FILE` | PEM bundle of the CAs client certificates must chain to. Required with mTLS. |
| `OAUTHZ_TLS_CERT_FILE`, `OAUTHZ_TLS_KEY_FILE` | The server certificate chain and key (or ACME without them). |

* Every TLS handshake must present a client certificate that chains to
  `OAUTHZ_TLS_CA_FILE` and allows client authentication; any other connection
  ends in the handshake, before a request is read.
* The plain listener (`OAUTHZ_LISTEN`) only answers `healthz`, `readyz` and
  `metrics` (keep `OAUTHZ_METRICS_TOKEN` set) and redirects everything else to
  HTTPS. `OAUTHZ_HTTP_REDIRECT=false` is refused while mTLS is on, as it would
  serve the application without a client certificate.
* The ACME TLS-ALPN-01 challenge handshake is the one exception: the CA's
  validator presents no certificate, and the connection closes after it.
* Clients include browsers: every user who signs in through the hosted UI
  needs a client certificate from the CA installed in their browser or device.
* A TLS-terminating proxy in front cannot forward the client certificate:
  pass TLS through (TCP load balancer, ingress-nginx `ssl-passthrough`), or
  run without it: `OAUTHZ_MTLS=disabled`. Local development sets that in
  `examples/env/development.env` and the compose files.
* `OAUTHZ_MTLS=optional` asks every TLS client for a certificate but requires
  none and accepts any that proves possession of its key: nothing is checked
  in the handshake, so browsers sign in without certificates, and OAuth
  clients present theirs for [RFC 8705](#oauth-client-certificates-rfc-8705).
  It needs `OAUTHZ_TLS_LISTEN`; `OAUTHZ_HTTP_REDIRECT=false` is allowed.
* The Helm chart takes each file from its own Secret and key (`mtls.server.ca`,
  `.cert`, `.key`) and mounts them at `/etc/oauthz/tls/server/{ca.crt,tls.crt,tls.key}`
  ([chart README](../charts/oauthz/README.md#mutual-tls)).

### OAuth client certificates (RFC 8705)

OAuth clients can authenticate with a TLS client certificate instead of a
secret, and have their tokens bound to it (`cnf.x5t#S256`), so a stolen token
is useless without the certificate's key. The certificate reaches oauthz
from its own HTTPS listener (`OAUTHZ_MTLS=required` or `optional`) or from a
TLS-terminating proxy you trust:

| Variable | |
|---|---|
| `OAUTHZ_CLIENT_CERT_CA_FILE` | PEM bundle of the CAs `tls_client_auth` certificates must chain to. Default: `OAUTHZ_TLS_CA_FILE`. Without either, only `self_signed_tls_client_auth` is offered. |
| `OAUTHZ_CLIENT_CERT_HEADER` | The header the proxy forwards the client certificate in: RFC 9440 `Client-Cert` (`:base64 DER:`), URL-encoded PEM (nginx `$ssl_client_escaped_cert`, AWS ALB `X-Amzn-Mtls-Clientcert`), PEM or base64 DER. A PEM value may carry the intermediates; with RFC 9440 they come in `<header>-Chain` (`Client-Cert-Chain`), which is also removed from every request and believed only from the proxies. A proxy is matched by its address in either IPv4 or IPv4-mapped IPv6 form. |
| `OAUTHZ_CLIENT_CERT_PROXIES` | Comma-separated IPs or CIDR ranges of the proxies allowed to set that header. Set both or neither. |

* The header is believed only on a connection from one of
  `OAUTHZ_CLIENT_CERT_PROXIES` (the TCP peer, not `X-Forwarded-For`), and
  only when the connection itself presented no certificate; it is removed
  from every request before routing. The proxy must request the client
  certificate, check that the client holds its key (any TLS proxy does),
  and overwrite the header so clients cannot set it.
* An app's `token_endpoint_auth_method` decides how its certificate is
  checked: `tls_client_auth` needs a chain to `OAUTHZ_CLIENT_CERT_CA_FILE`
  and the registered subject (exactly one of `tls_client_auth_subject_dn`,
  `_san_dns`, `_san_uri`, `_san_ip`, `_san_email`);
  `self_signed_tls_client_auth` needs the certificate to be one in the
  app's `jwks` (`x5c`). Both are for confidential clients, which then send
  `client_id` and no secret.
* `tls_client_certificate_bound_access_tokens` binds the app's tokens to
  whatever certificate it presents (public clients included, whose refresh
  tokens are bound too): the token endpoint refuses its requests without
  one, and UserInfo and the management API refuse its tokens from a request
  without the same certificate. Bound tokens cannot be exchanged.
* Discovery lists the two methods and
  `tls_client_certificate_bound_access_tokens: true` only when a certificate
  can arrive (`tls_client_auth` only with CAs).

### Outbound TLS

Connections oauthz opens trust the public (Mozilla) roots. To reach servers
with certificates from a private CA, or ones that ask for a client
certificate:

| Variable | |
|---|---|
| `OAUTHZ_CLIENT_TLS_CA_FILE` | PEM bundle of extra CAs, trusted next to the public roots. |
| `OAUTHZ_CLIENT_TLS_CERT_FILE`, `OAUTHZ_CLIENT_TLS_KEY_FILE` | Client certificate chain and key presented when a server asks. Set both or neither. |

They apply to identity providers (OIDC, SAML metadata), Actions webhooks,
CAPTCHA, SMS and email APIs, SMTP, LDAP and the audit sinks (a sink's own
`ca_file` adds to them). LDAP uses the public roots plus that CA, not the
system store. Postgres takes its own in `DATABASE_URL`
(`sslmode=verify-full&sslrootcert=…&sslcert=…&sslkey=…`); the ACME directory
has `OAUTHZ_ACME_CA_FILE`. A certificate and key that do not match stop the
server at start-up. SMTP relays are shown only the end-entity certificate, not
the rest of the chain (a limit of the SMTP library), so a relay must trust the
certificate's issuer directly. The chart mounts them from `clients.ca`, `.cert` and
`.key` at `/etc/oauthz/tls/client/{ca.crt,tls.crt,tls.key}`.

### Post-quantum TLS

Every TLS connection oauthz accepts or opens (built-in HTTPS and mutual TLS,
the ACME challenge, identity providers, webhooks, CAPTCHA, SMS and email
APIs, SMTP, LDAP, ACME, OTLP, the audit sinks and Postgres) takes its
settings from one place, the `oauthz-tls` crate, and is **TLS 1.3 only**,
whatever the settings below say: no TLS 1.2 cipher suite is in the crypto
provider, so neither oauthz nor a library it uses can negotiate TLS 1.2.

| Variable | |
|---|---|
| `OAUTHZ_PQC_ENABLED` | `true` (default) or `false`. |
| `OAUTHZ_PQC_MODE` | `strict` (default) or `loose`. Anything else is an error. |

| | Key exchange (in order) | Ciphers |
|---|---|---|
| `strict` | ML-KEM only (FIPS 203): `X25519MLKEM768`, `SECP256R1MLKEM768`, `MLKEM1024`, `MLKEM768` | `TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256` |
| `loose` | The same, then `X25519`, `secp256r1`, `secp384r1` | The same, then `TLS13_AES_128_GCM_SHA256` |
| disabled | rustls's defaults (`X25519MLKEM768` first, classical after) | All three |

In strict mode a peer that offers no ML-KEM group or only AES-128 fails the
handshake. Current browsers (Chrome, Edge and Firefox since 2024, Safari since
2025), Go 1.24+, OpenSSL 3.5+ and rustls offer `X25519MLKEM768`;
older clients, load balancers that re-encrypt, SMTP relays, LDAP directories
and webhook receivers on older TLS stacks do not: test them before you deploy,
and use `loose` while they cannot. The start-up log line `TLS policy` names
what this instance negotiates.

**Postgres.** sqlx cannot take a TLS configuration, so oauthz builds it
without TLS and, when the database is reached over TLS, relays each
connection through a Unix socket in a private directory (mode 0700) that
opens the TLS connection under this policy. `sslmode` keeps libpq's meaning:
`require` encrypts without checking the certificate, `verify-ca` checks the
chain, `verify-full` also the name; `sslrootcert` replaces the public roots,
`sslcert` and `sslkey` present a client certificate. In strict mode a
database that is not on this host (a Unix socket or loopback address) must
use `require`, `verify-ca` or `verify-full`: `disable`, `allow` and `prefer`
(sqlx's default) stop the server at start-up. The server must offer ML-KEM:
PostgreSQL 18 built with OpenSSL 3.5 does with
`ssl_groups = 'X25519MLKEM768:X25519'`; also set
`ssl_min_protocol_version = 'TLSv1.3'` there so other clients cannot fall
back. Managed services generally do not offer ML-KEM yet: run `loose` with
them, which still prefers it. The Compose examples and the chart's bundled
Postgres serve no TLS and set `loose`.

**Data at rest.** Secrets stored in the database (signing keys, IdP and
provider secrets, TOTP seeds, ACME and TLS keys) are sealed with AES-256-GCM
under the master key, which keeps a 128-bit margin against Grover's
algorithm; tokens and codes are stored as SHA-256 hashes or HMACs, and
passwords with Argon2id. None of these relies on RSA or elliptic curves, so
they need no change. Encrypting the database's own files is the database's
or the disk's job.

**SAML.** In strict mode encrypted assertions must use 256-bit content
encryption (`aes256-gcm` or `aes256-cbc`), and the SP metadata stops offering
`aes128-gcm`. The content key itself is wrapped with RSA-OAEP: XML Encryption
has no post-quantum key transport yet. An IdP that signs but does not encrypt
assertions leaves them protected by TLS alone, from the IdP to the browser and
from the browser to oauthz.

**What stays classical.** Certificates and signatures: X.509 certificates
(RSA, ECDSA, Ed25519), JWT signatures (RS256, ES256, EdDSA) and SAML
signatures. Public CAs, browsers and JOSE libraries do not issue or verify
ML-DSA yet; a signature needs to resist forgery only while it is checked,
whereas key exchange protects recorded traffic for as long as it is kept.
TOTP uses HMAC-SHA-1 because authenticator apps require it, and the
breached-password check sends a SHA-1 prefix because that API defines it;
neither encrypts anything. Redis is reached without TLS (`rediss://` is not
supported): keep it on a private network.

## Routes

Every public endpoint has a well-known name, and each can be served under a
different path, e.g. to match an existing gateway's layout or an earlier
provider's URLs. Set one route per variable, or all of them as JSON:

```sh
OAUTHZ_ROUTE_TOKEN=/connect/token
OAUTHZ_ROUTE_UI=/portal
OAUTHZ_ROUTES='{"api": "/manage/v1", "login": "/auth"}'   # merged; OAUTHZ_ROUTE_* wins
```

| Name | Default | |
|---|---|---|
| `authorize` | `/oauth/authorize` | authorization endpoint |
| `token` | `/oauth/token` | token endpoint |
| `par` | `/oauth/par` | pushed authorization requests |
| `device_authorization` | `/oauth/device_authorization` | device authorization endpoint |
| `device` | `/oauth/device` (prefix) | device verification API |
| `backchannel_authentication` | `/oauth/bc-authorize` | CIBA backchannel authentication endpoint |
| `ciba` | `/oauth/ciba` (prefix) | CIBA approval API (hosted UI) |
| `introspect` | `/oauth/introspect` | token introspection |
| `revoke` | `/oauth/revoke` | token revocation |
| `userinfo` | `/oauth/userinfo` | UserInfo |
| `end_session` | `/oauth/logout` | RP-initiated logout |
| `jwks` | `/oauth/jwks` | signing keys |
| `register` | `/oauth/register` (prefix) | dynamic client registration (RFC 7591/7592) |
| `login` | `/login` (prefix) | sign-in flows, federation callbacks, SAML ACS |
| `api` | `/api/v1` (prefix) | management API |
| `scim` | `/scim/v2` (prefix) | SCIM 2.0 |
| `setup` | `/setup` (prefix) | self-service SSO and SCIM setup (setup links) |
| `ui` | `/ui` (prefix) | hosted UI |
| `healthz`, `readyz`, `metrics` | `/healthz`, `/readyz`, `/metrics` | probes and metrics |
| `tls_ask` | `/tls/ask` | on-demand TLS check for a fronting proxy |

* Requests to a public path are served as the route's internal path; the
  internal paths keep working too, so existing clients do not break.
* Everything the server generates uses the public paths: discovery, the
  `redirect_uri` shown for identity providers, SAML metadata, invitation and
  magic links, the SCIM base URL, cookie paths, DPoP `htu` checks and client
  assertion audiences (both forms are accepted), and the hosted UI (which
  reads them from a `<meta name="oauthz-routes">` tag in its page).
* Paths start with `/` and use letters, digits, `-`, `.`, `_`, `~` and `/`
  (a trailing `/` is dropped; no `..`, `//`, query or root); they may not touch
  `/.well-known` or overlap another route's public or internal path. A bad
  value or an unknown name stops the server at start-up.
* Identity providers and apps already registered with the old URLs (a
  `redirect_uri` at an upstream IdP, an SP's ACS URL) must be updated when
  you remap `login`.

## Production checklist

- [ ] `OAUTHZ_MASTER_KEY` (or `OAUTHZ_MASTER_KEYS`): 32 random bytes, stored in a
      secret manager **and backed up separately from the database**. Without it,
      sealed data (signing keys, IdP secrets, provider credentials, TOTP seeds) cannot
      be decrypted. Prefer `OAUTHZ_MASTER_KEY_FILE` pointing at a mounted secret:
      every secret setting (`DATABASE_URL`, `REDIS_URL`, the master keys,
      `OAUTHZ_EMAIL_PROVIDER`, `OAUTHZ_SMS_PROVIDER`, `OAUTHZ_METRICS_TOKEN`) can be
      read from `<NAME>_FILE` instead of the environment.
- [ ] Each tenant's password policy (*Console → Tenant → Settings*): minimum length
      and the breached-password check. The check sends only the first 5 characters of
      the password's SHA-1 to `OAUTHZ_BREACH_RANGE_URL` (default: the Pwned Passwords
      range API) and allows the password if that service cannot be reached.
- [ ] `OAUTHZ_REGION` chosen once; it is part of every identifier.
- [ ] Postgres over TLS (`sslmode=verify-full`), point-in-time recovery enabled. With the
      default `OAUTHZ_PQC_MODE=strict` the server must offer ML-KEM key exchange
      (see "Post-quantum TLS"); otherwise set `loose`.
- [ ] Clients, proxies, SMTP relays, LDAP directories and webhook receivers tested
      against TLS 1.3 with `X25519MLKEM768`, or `OAUTHZ_PQC_MODE=loose`.
- [ ] A real email provider (SMTP or HTTP), and SMS if SMS codes are enabled. Never `log`
      (it is refused on https unless `OAUTHZ_ALLOW_LOG_PROVIDER=true`).
- [ ] `OAUTHZ_METRICS_TOKEN` set, or `/metrics` blocked at the proxy.
- [ ] `OAUTHZ_ALLOW_PRIVATE_OUTBOUND=false` (default): webhooks and IdPs cannot reach
      internal addresses, and every outbound call must use https.
- [ ] Tenants with custom domains and passkeys: set *Shared passkey domain* before users
      enrol passkeys, so one passkey works on every sign-in domain.
- [ ] The bootstrap token file read, stored in your vault, and deleted from the volume.
      Create named admin users and, if you like, revoke the bootstrap token.
- [ ] Rate limits sized for your traffic (`OAUTHZ_RATE_LIMIT_PER_MINUTE`, per client IP;
      login attempts get half, device user-code lookups a quarter). Use Redis with more
      than one replica.
- [ ] Clients that can keep keys use `private_key_jwt` instead of client secrets, and
      public clients that call your APIs use DPoP (*Console → App → Client
      authentication / Require DPoP*). Resource servers that accept oauthz access
      tokens must honour `cnf.jkt` (RFC 9449) for DPoP-bound tokens. Both sign
      with ML-DSA keys only (`ML-DSA-44`, `-65` or `-87`, JWK `kty` `AKP`):
      RSA, EC and Ed25519 client keys are refused. ML-DSA proofs are large
      (an ML-DSA-87 `DPoP` header exceeds 10 KiB), so let a reverse proxy
      in front of oauthz accept header lines of at least 16 KiB: nginx
      `large_client_header_buffers 4 16k;`, ingress-nginx ConfigMap
      `large-client-header-buffers: "4 16k"`. `client_max_body_size` does
      not cover headers.
- [ ] CAPTCHA provider configured and `login.captcha` enabled if you allow
      self-registration.
- [ ] Audit retention set per tenant if required by your data policy.

## The container

* `gcr.io/distroless/static-debian13:nonroot` with a static oauthz binary: no
  libc, no shell, user 65532.
* Writable paths: `/var/lib/oauthz` (bootstrap token on first start) and `/tmp`
  (only the Unix socket of the relay that carries Postgres over TLS). The chart
  mounts a small disk-backed `emptyDir` there, not a memory-backed one.
  Run with a read-only root filesystem and all capabilities dropped.
* `oauthz healthcheck` checks `/readyz` locally (for `HEALTHCHECK` and exec probes).
  Prefer HTTP probes in Kubernetes: `/readyz` checks the database, `/healthz` only the process.
* On an empty database, set `OAUTHZ_BOOTSTRAP_ADMIN_EMAIL` and `OAUTHZ_BOOTSTRAP_ADMIN_PASSWORD` (or their `_FILE` forms) from a secret manager. The user is created as platform super admin and default-tenant admin. The chart accepts an existing Kubernetes Secret through `bootstrapAdmin.existingSecret` with `email` and `password` keys. A random PAT for that user is written once to `OAUTHZ_BOOTSTRAP_PAT_FILE`; print it with `oauthz bootstrap-token`.
* On SIGTERM the server stops accepting connections, finishes in-flight requests,
  lets the workers finish their round, then closes the pool. Give it 30 s or more
  (`terminationGracePeriodSeconds`), and a few seconds of `preStop` sleep so the
  load balancer drains first.

## Backups and restore

* Back up Postgres (all state lives there) and, separately, the master key.
* Restore: restore the database, start oauthz with the same `OAUTHZ_MASTER_KEY` and
  `OAUTHZ_REGION`. Sessions and refresh tokens in the backup become valid again;
  revoke them (`DELETE /api/v1/users/{id}/sessions`) if the backup is old.

## Key rotation

* **Token signing keys**: *Console → Signing keys → Rotate*, or
  `POST /api/v1/keys/rotate {"alg":"ES256"}`. The previous key stays in the JWKS
  until its tokens expire, so relying parties keep verifying.
* **Client secrets**: rotate per app; the old secret stops working immediately.
* **SAML IdP certificates**: add the IdP's new signing certificate next to the old one
  (an IdP takes up to five), switch the IdP over, then remove the old one. Responses
  verify against any configured certificate; the certificate in a response's `KeyInfo`
  is never trusted.
* **Master key**: rotate without downtime.
  1. Generate a key (`openssl rand -base64 32`) and deploy every replica with
     `OAUTHZ_MASTER_KEYS=<new>,<old>` (newest first). New secrets are sealed with the
     new key; both keys open existing ones.
  2. Run `oauthz rekey` once (same environment, e.g. a one-off job with the image).
     It re-seals every secret at rest (signing keys, webhook keys, IdP secrets,
     provider credentials, TOTP seeds) under the new key in one transaction and
     prints what it changed. It is safe to run again: a second run changes nothing.
  3. Deploy with `OAUTHZ_MASTER_KEYS=<new>` alone, and destroy the old key once your
     database backups taken before step 2 have expired (they still need it).
  OTP and recovery-code hashes do not depend on the master key: they use a
  derivation secret stored (sealed) in the database, which `rekey` re-seals too.

## Social and enterprise sign-in presets

*Console → Identity providers → Add provider* lists presets for well-known
providers. Register oauthz as an application with the provider, using the
redirect URI shown on that page (`https://<issuer>/login/callback`), then enter
the client ID and secret it gives you; endpoints, scopes and claim names come
from the preset.

| Kind | Protocol | Also needed |
|---|---|---|
| `google`, `linkedin`, `slack`, `twitch`, `yahoo`, `line`, `kakao`, `dropbox`, `huggingface` | OpenID Connect | — |
| `gitlab`, `salesforce` | OpenID Connect | optional `issuer`: a self-managed GitLab, a Salesforce My Domain or sandbox |
| `microsoft` | OpenID Connect | optional `microsoft_tenant` (default `common`) and `issuer` (national clouds) |
| `apple` | OpenID Connect | `apple_team_id`, `apple_key_id`, the `.p8` key as the secret |
| `okta`, `auth0`, `onelogin`, `zitadel` | OpenID Connect | `domain`, e.g. `example.okta.com` (or an `issuer`, e.g. an Okta custom authorization server) |
| `keycloak`, `cognito` | OpenID Connect | `issuer`: the realm URL, or `https://cognito-idp.<region>.amazonaws.com/<pool>` |
| `github`, `facebook`, `x`, `discord`, `amazon`, `spotify`, `bitbucket`, `reddit`, `zoom`, `paypal`, `atlassian`, `naver` | OAuth 2.0 | — (endpoints can point at GitHub Enterprise Server or a sandbox) |

Any other provider works as `oidc` (with its issuer) or `oauth2` (with its
endpoints and a claim mapping, whose names may be paths such as `data.id`).

* `scopes` replaces the preset's scopes; X needs the app's OAuth 2.0 client
  (confidential) with `users.read tweet.read`, and Twitch, Zoom and Atlassian need
  the scopes listed by the preset enabled on the app.
* X and Reddit do not share an address, so JIT users from them get a
  `<kind>_<id>` username. Facebook and Amazon share addresses without saying they
  are verified: tick *The provider only releases verified email addresses*
  (`trust_email`) only if you accept that, since verified addresses drive account
  linking and email-domain rules.

## Email delivery

Email (one-time codes, verification, invitations, resets) goes through the
tenant's provider (*Console → Email, SMS & CAPTCHA*) or the deployment default,
`OAUTHZ_EMAIL_PROVIDER`, a JSON object chosen by `provider`:

| `provider` | Fields |
|---|---|
| `sendgrid` | `api_key`, `from` |
| `mailgun` | `api_key`, `domain`, `from`, `region` (`us` or `eu`) |
| `postmark` | `server_token`, `from`, `message_stream` (default `outbound`) |
| `ses` | `region`, `access_key_id`, `secret_access_key`, `from`, `configuration_set` |
| `resend` | `api_key`, `from` |
| `brevo` (or `sendinblue`) | `api_key`, `from` |
| `sparkpost` | `api_key`, `from`, `region` (`us` or `eu`) |
| `mailjet` | `api_key`, `secret_key`, `from` |
| `mandrill` (or `mailchimp`) | `api_key`, `from` |
| `smtp` | `host`, `port`, `security` (`starttls`, `tls`, `none`), `username`, `password`, `from` |
| `http` | `endpoint`, `signing_key`: a signed JSON POST for anything else |

`from` is an address or `Name <address>` and must be a sender the service has
verified. Each API provider also takes `api_base` to reach another host of the
service (a regional or private endpoint). Examples:

```bash
OAUTHZ_EMAIL_PROVIDER={"provider":"postmark","server_token":"...","from":"Example <login@example.com>"}
OAUTHZ_EMAIL_PROVIDER={"provider":"ses","region":"eu-west-1","access_key_id":"AKIA...","secret_access_key":"...","from":"login@example.com"}
```

The SES key needs only `ses:SendEmail`. A refusal by the service (an unverified
sender, a bad key) fails the request with `delivery_failed` and the service's
message; *Send test* on the console shows it.

## SAML identity providers

* Create the provider (*Console → Identity providers → Add provider → SAML 2.0*) by
  pasting the IdP's metadata, or its entity ID, HTTP-Redirect SSO URL and signing
  certificate. Then give the IdP the SP metadata URL shown under *Edit*
  (`https://<issuer>/login/saml/<idp>/metadata`), or its entity ID and the ACS URL
  `https://<issuer>/login/saml/acs` (HTTP-POST).
* The IdP must sign the assertion or the response with RSA-SHA256/512 or
  ECDSA-SHA256, send a persistent or email NameID (or map `sub` to a stable
  attribute), and not encrypt assertions. Sign-in must start at oauthz (the login
  page or home-realm discovery); IdP-initiated sign-in is refused.
* Set *The IdP only asserts verified email addresses* only for IdPs that do, since
  it makes asserted addresses usable for email-domain rules and account linking.
* Refused responses come back to the login page with the reason (for example
  `digest mismatch`, `not an audience`, `does not answer this sign-in request`);
  compare the SP entity ID, ACS URL and clocks with the IdP's settings.

## DPoP nonces

Set `OAUTHZ_DPOP_NONCE=true` to require server-provided nonces in DPoP proofs
(RFC 9449 §8, §9). Clients then receive `use_dpop_nonce` with a `DPoP-Nonce` header on
their first request and retry with that nonce; standard DPoP client libraries do this
automatically. Nonces rotate every 5 minutes and need no shared state between replicas.

## Upgrades

Images are tagged by version. Read the release notes, back up, then roll out:
migrations are forward-only and run on start. Downgrading after a migration is not
supported; restore the backup instead.

## Monitoring

`/metrics` (Prometheus text format):

| Metric | Meaning |
|---|---|
| `oauthz_http_requests_total{group,status}` | requests by route group (`oauth`, `login`, `api`, `scim`, `ui`, …) and status class |
| `oauthz_http_request_duration_seconds_*{group}` | latency histogram |
| `oauthz_rate_limited_total` | requests refused by the rate limiter |
| `oauthz_db_pool_connections{state="open"\|"idle"}` | pool usage |
| `oauthz_uptime_seconds`, `oauthz_build_info{version}` | process info |

Alert on: 5xx rate, p99 latency of the `oauth` group, a pool near
`OAUTHZ_DB_MAX_CONNECTIONS`, spikes in `user.locked` or `session.login_failed`
audit events (send them to your SIEM with an Actions webhook on `event:*`), and
failed Actions deliveries (Console → Actions → Deliveries), and every
`impersonation.started` (or any event with `impersonator_id`) outside your support
process.

Logs: `OAUTHZ_LOG_FORMAT=json`, one event per line with `request_id`. Secrets and
tokens are never logged; one-time codes appear only with the `log` provider, which
is for development.

Traces (OpenTelemetry): set `OTEL_EXPORTER_OTLP_ENDPOINT` (for example
`http://otel-collector:4318`) or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` to export a
span per request over OTLP/HTTP (protobuf). The other standard variables apply:
`OTEL_SERVICE_NAME` (default `oauthz`), `OTEL_EXPORTER_OTLP_HEADERS`,
`OTEL_TRACES_SAMPLER` / `OTEL_TRACES_SAMPLER_ARG`. An incoming W3C `traceparent`
continues the caller's trace, and Actions webhooks and function calls send
`traceparent` on to the receiver. Spans carry the method and path only, never
query strings (which can hold codes). Spans still pending are flushed on shutdown.

API reference: every tenant host serves the management API's OpenAPI 3.1
document at `/api/v1/openapi.json`.

## Caching

Each instance caches host → tenant routing for `OAUTHZ_CACHE_TTL_SECS` (default
10 s), each tenant's verification keys for 60 s and identity provider metadata for an
hour. Changes made on the same instance take effect at once. Other instances see
them within the TTL: a newly verified domain, a renamed tenant or a suspended
tenant can take up to 10 s to show everywhere. Unknown signing keys trigger an
immediate reload, so key rotation never fails verification. Password hashing runs
at most one Argon2 computation per CPU core at a time; excess sign-ins wait.

## Audit log integrity and personal data

* The `audit_events` table is append-only (a trigger refuses updates and deletes
  outside retention). Each event is also hash-chained to the previous event of its
  tenant: `GET /api/v1/audit/verify` recomputes the chain and lists events whose
  content or link no longer matches, so edits made with database superuser access
  are detected.
* `GET /api/v1/audit/export?after_seq=N` streams every event as NDJSON with its
  `prev_hash` and `hash`. Ship it regularly (or every event, with an Actions
  webhook on `event:*`) to WORM storage or your SIEM: an attacker who controls the
  database can rebuild the whole chain, but not the copy you already hold. Keep the
  last exported `hash` to anchor the next export.
* For a continuous copy, stream every event to your log pipeline as it is
  committed (see [Audit streaming](#audit-streaming)).
* Retention (`audit_retention_days`) deletes the oldest events; the chain then
  starts at the oldest remaining event. Events written before chaining existed
  have no hash and are reported as `unchained`.
* Audit events hold personal data: IP addresses, user agents and the changed
  fields (emails, names). They are kept to meet security and accountability
  obligations. Set a retention period that matches your policy. Deleting a user
  does not rewrite past events (that would break the chain); answer erasure
  requests by expiring them through retention, or by deleting the tenant.

## Audit streaming

Besides being stored (and hash-chained) with the change that caused them,
audit events can be streamed as JSON Lines to log endpoints: a SIEM's HTTP
collector, Vector / Fluent Bit / Logstash over TCP, a file a log shipper
tails, or standard output for the cluster's log collector. Configure sinks
with `OAUTHZ_AUDIT_SINKS` (a JSON array; use `OAUTHZ_AUDIT_SINKS_FILE` when it
holds credentials):

```json
[
  {"name": "siem", "type": "http", "url": "https://siem.example.com/ingest",
   "headers": {"Authorization": "Bearer …"}, "gzip": true},
  {"name": "vector", "type": "tcp", "address": "vector.logging:9000", "tls": true,
   "event_types": ["session.*", "user.*", "impersonation.*"]},
  {"name": "disk", "type": "file", "path": "/var/lib/oauthz/audit.jsonl",
   "omit_fields": ["ip", "user_agent"]},
  {"name": "stdout", "type": "stdout", "exclude_event_types": ["token.issued"]}
]
```

| Field | Sinks | |
|---|---|---|
| `name` | all | unique, `a-z 0-9 - _`; names the sink's queue |
| `type` | all | `http`, `tcp`, `file` or `stdout` |
| `event_types` | all | only these types: `session.login_failed`, a group `session.*`, or `*` (default: all) |
| `exclude_event_types` | all | never these (same patterns) |
| `tenants` | all | only events of these tenant ids (default: all) |
| `omit_fields` | all | top-level fields left out, e.g. `ip`, `user_agent`, `data` |
| `batch_size` | all | events per batch, 1–5000 (default 500) |
| `poll_interval_ms` | all | idle polling interval (default 1000) |
| `url`, `headers`, `gzip`, `timeout_secs`, `ca_file` | http | a batch is one `POST` of `application/x-ndjson`; any 2xx accepts it |
| `address`, `tls`, `server_name`, `ca_file` | tcp | `host:port`; one connection, kept open, lines written as they come |
| `path` | file | appended (mode 0600) and synced after each batch |

Each line is one event, the same object as `GET /api/v1/audit/export`, plus
`"kind": "oauthz.audit"` to tell it from other logs:

```json
{"kind":"oauthz.audit","seq":1042,"id":"zid:eu1:event:…","tenant_id":"zid:eu1:tenant:…","org_id":null,
 "event_type":"session.login_failed","actor_type":"anonymous","actor_id":null,"actor_cred_id":null,
 "resource_type":"user","resource_id":"zid:eu1:user:…","request_id":"…","ip":"203.0.113.7",
 "user_agent":"…","data":{"reason":"bad_password"},"impersonator_id":null,
 "created_at":"2026-12-06T10:15:02.123Z","prev_hash":"…","hash":"…"}
```

* **Delivery is at least once.** A trigger queues each committed event for every
  registered sink in the same transaction, so nothing committed is missed and
  nothing rolled back is sent. A batch leaves a sink's queue only when the sink
  took it (2xx, a completed TCP write, a synced file); failures are retried with
  backoff (up to a minute) and survive restarts. De-duplicate on `id`. Within a
  sink, batches are in `seq` order per instance; with several replicas
  delivering, batches can interleave, so order by `seq` (per tenant) if needed.
* A sink that is down keeps its backlog and does not hold up other sinks or
  requests. Alert on `oauthz_audit_sink_backlog` and
  `oauthz_audit_sink_failures_total`; `oauthz_audit_sink_events_total` counts
  delivered and filtered events.
* Events are queued for a sink from when it is first configured (first-start
  events included on a new deployment); export history with
  `GET /api/v1/audit/export`. A sink removed from every instance's configuration
  is dropped, with its backlog, after 7 days. Retention deletes events still
  queued for a sink that has been down longer than the retention period.
* Workers run on instances with `OAUTHZ_RUN_WORKERS` (the default); any
  instance queues. Sink endpoints are configured by the operator, so private
  addresses are allowed (unlike webhooks). HTTPS and TLS verify the server
  certificate against the public roots plus `ca_file`.
* The container's root filesystem is read-only: write file sinks under
  `/var/lib/oauthz` or a mounted volume.

## Incident playbook

| Situation | Action |
|---|---|
| A user's device is lost | Console → user → Security → *Reset MFA*, then *End all sessions*. |
| A PAT or client secret leaked | Revoke the token / rotate the secret; check the audit log for `actor_cred_id`. |
| A signing key may be compromised | Rotate the key, then revoke sessions; tokens signed by the old key stay valid until the grace period ends, so shorten it by deleting the retired key if needed. |
| Unexpected impersonation | Console → Impersonations → *End* (or `DELETE /api/v1/impersonations/{id}`); remove the `impersonator` grant or role; filter the audit log by `impersonator_id` to see what was done. |
| Credential stuffing | Lower the rate limit, enable CAPTCHA, watch `session.login_failed`. Lockout is per user with exponential backoff. |
