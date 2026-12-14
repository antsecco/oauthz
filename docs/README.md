# Documentation

| | |
|---|---|
| **Using oauthz** | |
| [QUICKSTART.md](QUICKSTART.md) | from nothing to signing in, on your machine |
| [CONFIGURATION.md](CONFIGURATION.md) | every setting and where it comes from; defaults in [`oauthz.yaml`](../oauthz.yaml) |
| [FEATURES.md](FEATURES.md) | what oauthz does, area by area |
| [UI_CUSTOMIZATION.md](UI_CUSTOMIZATION.md) | branding, themes, custom CSS, texts and translations, your own UI build |
| [SELF_HOSTING.md](SELF_HOSTING.md) | install with Helm, Docker Compose, Kustomize or a binary; your first admin |
| [OPERATIONS.md](OPERATIONS.md) | operations: TLS, routes, backups, key rotation, upgrades, monitoring, audit streaming |
| [API.md](API.md) | endpoints, management API, authentication, errors, pagination |
| [CLI.md](CLI.md) | the management API from the command line (`oauthz users list`, …) |
| [React SDK](../sdk/react/README.md) | OIDC components for a React application (`sdk/react`) |
| [SDK.md](SDK.md) | the TypeScript SDK for the management API (`sdk/typescript`) |
| [TERRAFORM.md](TERRAFORM.md) | the Terraform provider for organizations, projects and apps (`terraform/`) |
| [SECURITY.md](SECURITY.md) | reporting vulnerabilities, supported versions, scan reports |
| [CHANGELOG.md](CHANGELOG.md) | changes by release |
| **Working on oauthz** | |
| [BUILDING.md](BUILDING.md) | build, run and test from source |
| [CONTRIBUTING.md](CONTRIBUTING.md) | workflow, CI, what a change needs |
| [RELEASING.md](RELEASING.md) | dev builds, releases, image tags, vulnerability scans |
| [ARCHITECTURE.md](ARCHITECTURE.md) | design |
| [SPECIFICATION.md](SPECIFICATION.md) | requirements (EARS), each traced to tests and Kani proofs |
| [TODO.md](TODO.md) | features still to build, and decisions waiting on them |
| [../AGENTS.md](../AGENTS.md) | conventions for coding agents and humans |

Examples: [`examples/`](../examples/) (env files, Compose, Kustomize, reverse
proxies, webhook receiver) and the [Helm chart](../charts/oauthz/README.md).
