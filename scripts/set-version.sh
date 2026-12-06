#!/usr/bin/env bash
# Sets the release version everywhere it is written down: the workspace
# (and Cargo.lock), the chart, the UI package and the image tags used by the
# examples and the install instructions. See docs/RELEASING.md.
set -euo pipefail

v=${1:?usage: scripts/set-version.sh <version, e.g. 0.1.0-alpha.2>}
semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$'
[[ $v =~ $semver ]] || { echo "not a SemVer version: $v" >&2; exit 1; }
[[ $v == *-dev* ]] && { echo "dev versions are set by CI, not here" >&2; exit 1; }

cd "$(dirname "$0")/.."

# Only the [workspace.package] version (the first `version =` line).
sed -i -E "0,/^version = \".*\"/s//version = \"$v\"/" Cargo.toml
cargo update --workspace --offline --quiet

sed -i -E "s/^version: .*/version: $v/; s/^appVersion: .*/appVersion: \"$v\"/" charts/oauthz/Chart.yaml
npm --prefix ui version "$v" --no-git-tag-version --allow-same-version > /dev/null

img='ghcr\.io/antsecco/oauthz:[0-9][0-9A-Za-z.-]*'
sed -i -E "s#$img#ghcr.io/antsecco/oauthz:$v#g" \
  examples/docker-compose/compose.yaml examples/docker-compose/compose.quickstart.yaml \
  examples/kubernetes/deployment.yaml README.md docs/SELF_HOSTING.md
sed -i -E "s/^( *newTag:) .*/\1 $v/" examples/kubernetes/kustomization.yaml
sed -i -E "s#(charts/oauthz --version) [0-9][0-9A-Za-z.-]*#\1 $v#g" README.md docs/SELF_HOSTING.md charts/oauthz/README.md

grep -q "^## $v\$" docs/CHANGELOG.md || echo "note: add a '## $v' section to docs/CHANGELOG.md" >&2
git --no-pager diff --stat
