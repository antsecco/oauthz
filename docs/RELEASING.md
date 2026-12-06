# Releasing

oauthz publishes two kinds of builds: a **dev** build of every commit that
lands on `main`, and **releases**, cut whenever you decide to. A release never
rebuilds: it adds tags to the image that was already built, tested and scanned
for its commit.

- [What every merge to main publishes](#what-every-merge-to-main-publishes)
- [Cutting a release](#cutting-a-release)
- [Vulnerability scans](#vulnerability-scans)
- [Versions](#versions)

## What every merge to main publishes

The `CI` workflow (`.github/workflows/ci.yml`) runs on every push and pull
request. On `main`, once the tests, the UI build and the browser tests pass, it:

1. builds the image for linux/amd64 and linux/arm64 (with an SBOM and
   provenance attestation) and pushes it to `ghcr.io/antsecco/oauthz` as
   - `sha-<commit>`: that commit's build,
   - `<core>-dev.<n>`, for example `0.1.0-dev.42` (`n` is the CI run number;
     `core` is the workspace version without its pre-release part),
   - `dev`: moves to the newest build;
2. moves the git tag `dev` to the commit;
3. runs the shared publish workflow (`.github/workflows/publish.yml`), which
   - pushes the Helm chart as version `<core>-dev.<n>` to
     `oci://ghcr.io/antsecco/charts/oauthz`, with its `appVersion` set to the
     same image tag,
   - extracts the binaries (with the hosted UI) from the image for each
     platform,
   - scans everything (below),
   - updates the rolling **`dev` pre-release** on GitHub: the build's
     version, commit and image digest, a vulnerability summary, and the chart,
     binaries, reports and SBOMs as assets.

Builds of `main` run one at a time, in order, so a newer dev publish never
overtakes an older one.

## Cutting a release

1. Pick the version: `0.1.0-alpha.1`, `0.1.0-beta.1`, `0.1.0-rc.1`, `0.1.0`, …
2. On a branch, set it everywhere and move the changelog entries:

   ```bash
   scripts/set-version.sh 0.1.0-alpha.2
   ```

   This updates the workspace `Cargo.toml` (and `Cargo.lock`), the chart's
   `version` and `appVersion`, and the image tag in the examples. Move the
   `Unreleased` entries in [CHANGELOG.md](CHANGELOG.md) under a heading with the
   version. Open a pull request and merge it.
3. Start the release: in GitHub, **Actions → Release → Run workflow**
   (or `gh workflow run release.yml`). It releases the newest commit on
   `main` unless you name another commit of `main`, takes the version from
   that commit's `Cargo.toml` and creates the tag `v<version>` itself. Pushing
   the tag by hand does the same:

   ```bash
   git fetch origin main
   git tag -a v0.1.0-alpha.2 origin/main -m "oauthz 0.1.0-alpha.2"
   git push origin v0.1.0-alpha.2
   ```

The `Release` workflow (`.github/workflows/release.yml`) then:

1. checks that the tag matches the workspace and chart versions (on a manual
   run: that the commit is on `main` and its version is not a dev version);
2. waits for `ghcr.io/antsecco/oauthz:sha-<commit>` (if CI is still running);
3. on a manual run, creates the tag `v0.1.0-alpha.2` (a tag that already
   points elsewhere stops the run);
4. adds the tag `0.1.0-alpha.2` to that image, and `latest` when the version
   is not a pre-release: the digest stays the same;
5. runs the publish workflow for the version: the chart
   `oci://ghcr.io/antsecco/charts/oauthz` version `0.1.0-alpha.2`, the
   binaries, the scans, and a GitHub release named after the tag (marked as a
   pre-release for `-alpha`, `-beta` and `-rc` versions) whose notes hold the
   image digest, the vulnerability summary and the changelog section.

Re-running a failed `Release` run is safe: tagging and pushing are idempotent
and the GitHub release is updated in place.

## Vulnerability scans

Each publish (dev and release) scans, with [Trivy](https://trivy.dev):

| Target | Report |
|---|---|
| the image, per platform (OS packages and the Rust binary) | `vulns-image-linux-<arch>.{txt,json,sarif}` |
| the Rust and UI dependency lockfiles (`Cargo.lock`, `ui/package-lock.json`) | `vulns-dependencies.{txt,json,sarif}` |
| the Helm chart (misconfigurations) | `misconfig-chart.{txt,json,sarif}` |

plus a CycloneDX SBOM per image platform (`sbom-linux-<arch>.cdx.json`).

The results are attached to the GitHub release (the versioned one, or the
rolling `dev` pre-release): a table of findings by severity and target in the
release notes, and every report as an asset. The SARIF reports are also
uploaded to the repository's code scanning alerts, one category per target.

Scans report but do not block a publish: a release that ships with known
vulnerabilities says so on its page. Pull requests are still gated by
`cargo audit` and `npm audit` in CI.

Trivy is downloaded as a pinned, checksum-verified binary from its GitHub
release and runs in a job that can only read the repository: the
`trivy-action` and `setup-trivy` actions are not used, because their tags were
replaced with malicious code in March 2026
([GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)).
To update Trivy, change `TRIVY_VERSION` and `TRIVY_SHA256` in `publish.yml`
after checking the new release's checksums and advisories.

## Versions

- The workspace version in `Cargo.toml` is the next (or current) release.
  `oauthz --version` prints it.
- Dev builds are `<core>-dev.<n>`. They are SemVer pre-releases, so
  `helm install` without `--version` and the `latest` image tag never pick
  one; ask for a dev build by its exact version (or the `dev` image tag).
- Chart and app share the version. A chart-only fix is a new release.
