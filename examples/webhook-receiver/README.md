# Actions receiver example

A dependency-free Node service that

* verifies the `Oauthz-Signature` header (HMAC-SHA256 over `"<t>.<raw body>"`, 5 minute tolerance),
* logs audit events delivered by a **webhook** target (deliveries are retried, so it de-duplicates by event id), and
* answers the **call** target for `function:pre_access_token` by adding custom claims.

```bash
OAUTHZ_SIGNING_KEY=... node server.mjs
```

oauthz refuses to send to private addresses unless `OAUTHZ_ALLOW_PRIVATE_OUTBOUND=true`
(use that only for local testing).
