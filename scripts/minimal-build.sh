#!/usr/bin/env bash
# Builds oauthz with Minimal (https://minimal.dev): the OCI image and the
# server binary, for this machine's architecture (Minimal builds natively;
# build each architecture on a machine of that architecture).
#
#   scripts/minimal-build.sh                 # -> dist/minimal/
#   OUT=elsewhere scripts/minimal-build.sh
#
# Needs `mip` (Linux; install Minimal from https://minimal.dev) and git. The
# build uses the files git tracks or would track (committed or not, ignored
# files left out), like the Docker build context.
set -euo pipefail

cd "$(dirname "$0")/.."
command -v mip > /dev/null || { echo "mip not found: install Minimal (https://minimal.dev)" >&2; exit 1; }

case $(uname -m) in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac
out=${OUT:-dist/minimal}
version=$(grep -m1 '^version = ' Cargo.toml | cut -d'"' -f2)
mkdir -p "$out"

# A reproducible snapshot: same files, same bytes, so an unchanged tree hits
# Minimal's cache instead of rebuilding.
snapshot=packages/oauthz/source.tar.gz
mtime=$(git log -1 --format=%ct 2> /dev/null || echo 0)
git ls-files -z --cached --others --exclude-standard \
  | while IFS= read -r -d '' f; do [ -e "$f" ] && [ "$f" != "$snapshot" ] && printf '%s\0' "$f"; done \
  | tar --null -T - --sort=name --mtime="@$mtime" --owner=0 --group=0 --numeric-owner \
      --transform 's,^,src/,' -cf - \
  | gzip -n > "$snapshot"

mip materialize image --arch "$arch" -o "$out/oauthz-$version-image-linux-$arch.tar"
mip materialize binary --arch "$arch" -o "$out/oauthz-$version-linux-$arch"
chmod +x "$out/oauthz-$version-linux-$arch"
(cd "$out" && sha256sum -- *"-linux-$arch"* > "SHA256SUMS-$arch")
cat "$out/SHA256SUMS-$arch"
