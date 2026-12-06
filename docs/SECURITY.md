# Security

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/antsecco/oauthz/security/advisories/new)
for this repository, not in a public issue. Include the version (or commit),
how to reproduce it and the impact you see. You will get an answer within a
few working days, and credit in the advisory once it is fixed, if you want it.

## Supported versions

oauthz is in alpha: fixes land on `main` (published as the `dev` image) and in
the next release. There are no maintenance branches yet.

## Known vulnerabilities in releases

Every release, and the rolling `dev` pre-release, is scanned after it is built
(both container images for each platform, the Rust and UI dependencies, and the
Helm chart's configuration). The results are attached to the GitHub release:
a summary by severity in its notes and the full reports as files, with SBOMs,
provenance and signed build attestations. Findings also appear in the
repository's code scanning alerts. See
[RELEASING.md](RELEASING.md#what-a-release-contains).

When a refreshed base image fixes vulnerabilities in the newest release, a
nightly patch release ships it automatically
([RELEASING.md](RELEASING.md#nightly-patch-releases)).

## Hardening

[OPERATIONS.md](OPERATIONS.md) covers running oauthz securely: the production
checklist, TLS, secrets in files, master key rotation, network policies,
metrics protection, audit integrity and streaming, and the incident playbook.
The design-level controls (audited transactions, tenant isolation, ReBAC,
SSRF guard, rate limits, CSRF and security headers) are described in
[ARCHITECTURE.md](ARCHITECTURE.md).
