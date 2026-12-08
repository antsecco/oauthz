# syntax=docker/dockerfile:1.7
#
# oauthz server image: the Rust binary plus the hosted UI.
#
#   docker build -t oauthz:latest .
#   docker run --rm -p 8080:8080 --env-file examples/env/production.env oauthz:latest
#
# The runtime image is distroless static (no shell, no package manager, no
# libc: the server is a static musl binary), runs as an unprivileged user
# (65532) and only needs a writable directory for the bootstrap token file
# (/var/lib/oauthz).

ARG RUST_VERSION=1.97
# The runtime base: static for this Dockerfile's musl binary; glibc for the
# dynamically linked binaries of releases made before the switch, which the
# nightly patch release puts on a refreshed base (nightly-patch.yml picks it
# from the released image's oauthz.runtime label).
ARG RUNTIME=static
ARG NODE_VERSION=22
# Registry for the node and rust build images, e.g. mirror.gcr.io/library
# when Docker Hub rate-limits anonymous pulls.
ARG BASE_REGISTRY=docker.io/library

# --- UI -----------------------------------------------------------------------
FROM ${BASE_REGISTRY}/node:${NODE_VERSION}-bookworm-slim AS ui
WORKDIR /ui
COPY ui/package.json ui/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY ui/ ./
RUN npm run build

# --- Server -------------------------------------------------------------------
# A static musl binary: the runtime image then needs no libc or libgcc, the
# packages behind nearly every scanner finding in a distroless image.
FROM ${BASE_REGISTRY}/rust:${RUST_VERSION}-bookworm AS server
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends musl-tools && rm -rf /var/lib/apt/lists/* \
 && rustup target add "$(uname -m)-unknown-linux-musl"
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY migrations ./migrations
# One cache per architecture: amd64 and arm64 build at the same time, and a
# shared registry cache lets both unpack the same crate at once ("File
# exists" on .cargo-ok).
RUN --mount=type=cache,id=cargo-registry-${TARGETARCH},target=/usr/local/cargo/registry \
    --mount=type=cache,id=cargo-git-${TARGETARCH},target=/usr/local/cargo/git \
    --mount=type=cache,id=cargo-target-${TARGETARCH},target=/src/target \
    t="$(uname -m)-unknown-linux-musl" \
 # C dependencies (aws-lc, mimalloc) compile with musl-gcc: cc looks for an
 # aarch64-linux-musl-gcc that Debian does not ship and would fall back to glibc's gcc.
 && export "CC_$(echo "$t" | tr - _)=musl-gcc" \
 && cargo build --release --locked -p oauthz-server --target "$t" \
 && install -D -m 0755 "target/$t/release/oauthz" /out/oauthz
RUN install -d -o 65532 -g 65532 /out/var/lib/oauthz

# --- Application files ----------------------------------------------------------
# Everything oauthz adds to the base image, laid out as in the final image.
# The nightly patch release replaces this stage with a released image
# (--build-context app=docker-image://ghcr.io/...:<version>) to put the same,
# already tested files on a refreshed base without compiling anything.
FROM scratch AS app
COPY --from=server /out/oauthz /usr/local/bin/oauthz
COPY --from=server --chown=65532:65532 /out/var/lib/oauthz /var/lib/oauthz
COPY --from=ui /ui/dist /usr/share/oauthz/ui

# --- Runtime bases ---------------------------------------------------------------
# static: distroless static (CA certificates, time zones, /etc/passwd; no libc).
FROM gcr.io/distroless/static-debian13:nonroot AS runtime-static

# glibc: only for binaries of releases before the static build. They link
# libc, libm and libgcc_s (TLS is rustls), so distroless base-nossl, which has
# no OpenSSL to patch, plus libgcc_s taken from distroless cc with its package
# record, so scanners still see it.
FROM gcr.io/distroless/cc-debian12:nonroot AS cc
FROM scratch AS libgcc-amd64
COPY --from=cc /lib/x86_64-linux-gnu/libgcc_s.so.1 /lib/x86_64-linux-gnu/
FROM scratch AS libgcc-arm64
COPY --from=cc /lib/aarch64-linux-gnu/libgcc_s.so.1 /lib/aarch64-linux-gnu/
FROM libgcc-${TARGETARCH} AS libgcc
COPY --from=cc /var/lib/dpkg/status.d/libgcc-s1 /var/lib/dpkg/status.d/libgcc-s1.md5sums \
     /var/lib/dpkg/status.d/gcc-12-base /var/lib/dpkg/status.d/gcc-12-base.md5sums /var/lib/dpkg/status.d/
FROM gcr.io/distroless/base-nossl-debian12:nonroot AS runtime-glibc
COPY --from=libgcc / /

# --- Runtime ------------------------------------------------------------------
FROM runtime-${RUNTIME}
ARG RUNTIME
LABEL oauthz.runtime="${RUNTIME}" \
      org.opencontainers.image.title="oauthz" \
      org.opencontainers.image.description="OIDC provider, ReBAC authorization and identity management" \
      org.opencontainers.image.source="https://github.com/antsecco/oauthz" \
      org.opencontainers.image.licenses="Elastic-2.0"
COPY --from=app /usr/local/bin/oauthz /usr/local/bin/oauthz
COPY --from=app --chown=65532:65532 /var/lib/oauthz /var/lib/oauthz
COPY --from=app /usr/share/oauthz/ui /usr/share/oauthz/ui
ENV OAUTHZ_LISTEN=0.0.0.0:8080 \
    OAUTHZ_UI_DIR=/usr/share/oauthz/ui \
    OAUTHZ_BOOTSTRAP_PAT_FILE=/var/lib/oauthz/bootstrap-admin.pat \
    OAUTHZ_LOG_FORMAT=json \
    RUST_LOG=info,sqlx=warn,tower_http=info
USER 65532:65532
WORKDIR /var/lib/oauthz
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=6s --start-period=20s --retries=3 CMD ["/usr/local/bin/oauthz", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/oauthz"]
CMD ["serve"]
