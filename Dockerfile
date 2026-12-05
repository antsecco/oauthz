# syntax=docker/dockerfile:1.7
#
# oauthz server image: the Rust binary plus the hosted UI.
#
#   docker build -t oauthz:latest .
#   docker run --rm -p 8080:8080 --env-file examples/env/production.env oauthz:latest
#
# The runtime image is distroless (no shell, no package manager), runs as an
# unprivileged user (65532) and only needs a writable directory for the
# bootstrap token file (/var/lib/oauthz).

ARG RUST_VERSION=1.97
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
FROM ${BASE_REGISTRY}/rust:${RUST_VERSION}-bookworm AS server
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY migrations ./migrations
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p oauthz-server \
 && install -D -m 0755 target/release/oauthz /out/oauthz
RUN install -d -o 65532 -g 65532 /out/var/lib/oauthz

# --- Runtime ------------------------------------------------------------------
FROM gcr.io/distroless/cc-debian12:nonroot
LABEL org.opencontainers.image.title="oauthz" \
      org.opencontainers.image.description="OIDC provider, ReBAC authorization and identity management" \
      org.opencontainers.image.source="https://github.com/antsecco/oauthz" \
      org.opencontainers.image.licenses="Elastic-2.0"
COPY --from=server /out/oauthz /usr/local/bin/oauthz
COPY --from=server --chown=65532:65532 /out/var/lib/oauthz /var/lib/oauthz
COPY --from=ui /ui/dist /usr/share/oauthz/ui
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
