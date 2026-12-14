# Releasing

oauthz publishes three kinds of builds: a **dev** build of every commit that
lands on `main`, **releases**, cut whenever you decide to, and **nightly
releases** that publish new `main` commits or put the newest release on a
refreshed base image when that fixes vulnerabilities. A regular release never
rebuilds: it adds tags to the images that were already built, tested and
scanned for its commit.

- [What every merge to main publishes](#what-every-merge-to-main-publishes)
- [Cutting a release](#cutting-a-release)
- [Nightly patch releases](#nightly-patch-releases)
- [What a release contains](#what-a-release-contains)
- [Vulnerability scans](#vulnerability-scans)
- [Versions](#versions)

## What every merge to main publishes

The `CI` workflow (`.github/workflows/ci.yml`) runs on every push and pull
request. On `main`, once the tests, the UI build and the browser tests pass, it:

1. runs the CI checks on native amd64 and arm64 runners, then builds and
   smoke-tests each architecture's image on its matching runner (with
   BuildKit's SBOM and SLSA provenance). It assembles and signs the
   multi-architecture image index with a GitHub build attestation and pushes
   it to `ghcr.io/antsecco/oauthz` as
   - `sha-<commit>`: that commit's build,
   - `<core>-dev.<n>`, for example `0.1.0-dev.42` (`n` is the CI run number;
     `core` is the workspace version without its pre-release part),
   - `dev`: moves to the newest build;
2. moves the git tag `dev` to the commit;
3. runs the shared publish workflow (`.github/workflows/publish.yml`), which
   - pushes the Helm chart as version `<core>-dev.<n>` to
     `oci://ghcr.io/antsecco/charts/oauthz`, with its `appVersion` set to the
     same image tag,
   - extracts the binaries (with the hosted UI) from the multi-architecture
     image for each platform,
   - scans everything and collects SBOMs and provenance (below),
   - updates the rolling **`dev` pre-release** on GitHub.

Kani's formal proofs run once on x86_64 because its published installer does
not support Linux arm64 hosts.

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

## Nightly patch releases

`.github/workflows/nightly-patch.yml` runs every night (and from the Actions
tab, where **force** releases even when neither condition below applies). It
takes the newest release and checks whether `main` has commits after the commit
that release points to. It publishes a new release when either `main` has
advanced or a refreshed runtime base fixes vulnerabilities:

1. when `main` has advanced, selects its CI-built, tested image; otherwise it
   puts the latest release's binary and UI on the
   current runtime base. That second path does not compile anything, so
   `oauthz version` still prints the older version;
2. runs the candidate image against Postgres and scans it against the latest
   release for fixable vulnerabilities;
3. when publishing, increments the latest release's last numeric component
   (`0.1.0` → `0.1.1`, or `0.1.0-alpha.1` → `0.1.0-alpha.2`) and publishes the
   image, chart, and release notes. New main commits trigger a release even if
   the scan finds no fixes; a security-only refresh triggers one when it fixes
   vulnerabilities.

The generated version comes from the latest release tag, independently of the
workspace version in `Cargo.toml`. Vulnerabilities in oauthz's own dependencies
are addressed by releases containing newer commits from `main`.

## What a release contains

The release notes link the container images and the chart on GitHub
Packages, with their digests and `docker pull` / `helm install` commands, the
changelog section, the scan summary, and how to verify the files. Every file is
named `oauthz-<version>-…`:

| File | |
|---|---|
| `-linux-<arch>.tar.gz` | server binary and UI, from the container image |
| `-helm-chart.tgz` | the Helm chart (also at `oci://ghcr.io/antsecco/charts/oauthz`) |
| `-sbom-image-linux-<arch>.cdx.json` | CycloneDX SBOM of the container image (Trivy) |
| `-image-sbom.spdx.json` | SPDX SBOM of the container image (BuildKit) |
| `-sbom-source.cdx.json` | the Rust crates and npm packages in the source |
| `-scan-<target>.txt`, `.json` | vulnerability reports (targets: `image-linux-<arch>`, `dependencies`) and chart misconfigurations (`chart`) |
| `-scan-sarif.tar.gz` | the same reports as SARIF |
| `-security-summary.md` | the summary in the release notes |
| `-image-provenance.slsa.json` | SLSA provenance of the container image (BuildKit) |
| `-image.sigstore.jsonl` | signed GitHub build attestation of the image |
| `-files.sigstore.json` | signed build attestation of the binaries and the chart |
| `-SHA256SUMS` | checksums of all of the above |

To check a download or an image:

```bash
sha256sum -c oauthz-0.1.0-SHA256SUMS --ignore-missing
gh attestation verify oauthz-0.1.0-linux-amd64.tar.gz --repo antsecco/oauthz
gh attestation verify oci://ghcr.io/antsecco/oauthz:0.1.0 --repo antsecco/oauthz
```

## Vulnerability scans

Each publish (dev, release and patch release) scans, with
[Trivy](https://trivy.dev), both images per platform (OS packages and the Rust
binary), the Rust and UI dependency lockfiles (`Cargo.lock`,
`ui/package-lock.json`) and the Helm chart (misconfigurations). The release
notes carry a table of findings by severity and target, with the number that
have a fix, and the critical and high findings by name; every report is a
release file (above). The SARIF reports are also uploaded to the repository's
code scanning alerts, one category per target.

The container image is distroless `static` with a static musl binary (TLS is
rustls): there is no libc, libgcc or OpenSSL in the image to patch, only CA
certificates and time zone data. Releases made before the static build were
dynamically linked; their nightly patch releases keep the glibc base
(`base-nossl` plus libgcc), chosen from the `oauthz.runtime` label that newer
images carry.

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
- A nightly patch release has a new version but the same binary as the release
  it refreshes, so `oauthz version` prints the older one.

## React SDK

Every GitHub release includes an npm-installable
`oauthz-<version>-react-sdk.tgz` for `@oauthz/react`. Versioned and nightly releases also publish that tarball to npm using the
release version.
Prereleases use the `next` npm dist-tag. Stable releases use `latest`.

To enable registry publishing, set the `NPM_TOKEN` repository secret to a
granular publish token authorized for `@oauthz/react`. Without that secret,
the workflow attaches the package to GitHub and reports that registry
publication was skipped.
