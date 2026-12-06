#!/usr/bin/env bash
# Browser tests: starts the server on a fresh database with the built UI,
# then runs the Playwright suite in ui/e2e against it.
#
#   OAUTHZ_TEST_DATABASE_URL=postgres://postgres@localhost:5432/postgres scripts/e2e.sh
#
# Needs: a built UI (ui/dist), Playwright's Chromium, a Postgres admin URL.
set -euo pipefail
cd "$(dirname "$0")/.."

admin_url="${OAUTHZ_TEST_DATABASE_URL:?set OAUTHZ_TEST_DATABASE_URL to a Postgres admin URL}"
port="${E2E_PORT:-8091}"
db="oauthz_e2e_$RANDOM$RANDOM"
work="target/e2e"
rm -rf "$work" && mkdir -p "$work"

psql "$admin_url" -qc "CREATE DATABASE $db"
db_url="${admin_url%/*}/$db"
cleanup() {
  [[ -n "${server:-}" ]] && kill "$server" 2>/dev/null && wait "$server" 2>/dev/null || true
  psql "$admin_url" -qc "DROP DATABASE IF EXISTS $db WITH (FORCE)" || true
}
trap cleanup EXIT

cargo build --locked -p oauthz-server --bin oauthz
env -i PATH="$PATH" HOME="$HOME" \
  OAUTHZ_REGION=e2e1 \
  DATABASE_URL="$db_url" \
  OAUTHZ_MASTER_KEY="$(head -c 32 /dev/urandom | base64)" \
  OAUTHZ_PUBLIC_URL="http://localhost:$port" \
  OAUTHZ_MTLS=disabled \
  OAUTHZ_LISTEN="127.0.0.1:$port" \
  OAUTHZ_UI_DIR=ui/dist \
  OAUTHZ_BOOTSTRAP_PAT_FILE="$work/bootstrap.pat" \
  OAUTHZ_EMAIL_PROVIDER='{"provider":"log"}' \
  OAUTHZ_SMS_PROVIDER='{"provider":"log"}' \
  OAUTHZ_RATE_LIMIT_PER_MINUTE=10000 \
  OAUTHZ_ALLOW_PRIVATE_OUTBOUND=true \
  RUST_LOG=info OAUTHZ_LOG_FORMAT=json \
  target/debug/oauthz serve >"$work/server.log" 2>&1 &
server=$!

for _ in $(seq 1 60); do
  curl -fsS "http://localhost:$port/readyz" >/dev/null 2>&1 && break
  kill -0 "$server" 2>/dev/null || { cat "$work/server.log"; exit 1; }
  sleep 1
done
curl -fsS "http://localhost:$port/readyz" >/dev/null

cd ui
E2E_BASE_URL="http://localhost:$port" E2E_PAT_FILE="../$work/bootstrap.pat" E2E_LOG="../$work/server.log" \
  npx playwright test "$@"
