#!/bin/sh
# Runs in Minimal's build box with the extracted source in the working
# directory; installs into $OUTPUT_DIR.
set -ex

# Keep the dependency caches inside the build and out of the binary's paths.
export CARGO_HOME="$(pwd)/.cargo-home"
export npm_config_cache="$(pwd)/.npm-cache"
export CC=gcc
export RUSTFLAGS="-C linker=gcc --remap-path-prefix=$(pwd)=/builddir --remap-path-prefix=$CARGO_HOME=/cargo"

(cd ui && npm ci --no-audit --no-fund && npm run build)
cargo build --release --locked -p oauthz-server

mkdir -p "$OUTPUT_DIR/usr/bin" "$OUTPUT_DIR/usr/share/oauthz"
cp target/release/oauthz "$OUTPUT_DIR/usr/bin/oauthz"
cp -R ui/dist "$OUTPUT_DIR/usr/share/oauthz/ui"
