#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

if ! docker info >/dev/null 2>&1; then
  echo "ERROR: Docker daemon is required for verify-integration.sh"
  exit 1
fi

CONTAINER_NAME="rsky-mod-int-pg-$$"
PG_PORT="$((15432 + ($$ % 10000)))"
cleanup() {
  docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "=== [verify-integration] starting ephemeral postgres:16 on port ${PG_PORT} ==="
docker run -d --name "$CONTAINER_NAME" \
  -e POSTGRES_USER=postgres \
  -e POSTGRES_PASSWORD=postgres \
  -e POSTGRES_DB=ozone_test \
  -p "127.0.0.1:${PG_PORT}:5432" \
  postgres:16 >/dev/null

for _ in $(seq 1 30); do
  if docker exec "$CONTAINER_NAME" pg_isready -U postgres -d ozone_test >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

export RSKY_MOD_TEST_DATABASE_URL="postgres://postgres:postgres@127.0.0.1:${PG_PORT}/ozone_test"

if [ -f "rsky-moderation/schema/ozone-0.10.9.sql" ]; then
  echo "=== [verify-integration] loading schema/ozone-0.10.9.sql ==="
  docker exec -i "$CONTAINER_NAME" psql -U postgres -d ozone_test -v ON_ERROR_STOP=1 -c "DROP SCHEMA IF EXISTS public CASCADE;" >/dev/null
  docker exec -i "$CONTAINER_NAME" psql -U postgres -d ozone_test -v ON_ERROR_STOP=1 < rsky-moderation/schema/ozone-0.10.9.sql >/dev/null
fi

echo "=== [verify-integration] loading schema/rsky_mod/0001_init.sql and 0002_space_status_parity.sql ==="
docker exec -i "$CONTAINER_NAME" psql -U postgres -d ozone_test -v ON_ERROR_STOP=1 < rsky-moderation/schema/rsky_mod/0001_init.sql >/dev/null
docker exec -i "$CONTAINER_NAME" psql -U postgres -d ozone_test -v ON_ERROR_STOP=1 < rsky-moderation/schema/rsky_mod/0002_space_status_parity.sql >/dev/null

echo "=== [verify-integration] building rsky-space-host and rsky-pds for real space wire E2E ==="
rustup run 1.86 cargo build -p rsky-space-host -p rsky-pds

echo "=== [verify-integration] running Postgres integration & PREPARE tests ==="
rustup run 1.86 cargo test -p rsky-moderation --features cli --lib pg_tests -- --ignored --nocapture
rustup run 1.86 cargo test -p rsky-moderation --features cli --test spaces_isolation -- --ignored --nocapture
rustup run 1.86 cargo test -p rsky-moderation --features cli --test space_wire_e2e -- --ignored --nocapture
rustup run 1.86 cargo test -p rsky-moderation --features cli --test space_filter_matrix -- --ignored --nocapture

echo "=== [verify-integration] PASS ==="
