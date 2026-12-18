#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

PINNED_OZONE_IMAGE="ghcr.io/bluesky-social/ozone@sha256:4d88c2f12c0e48125411d1647c30a19a4211f89ee0e44f102cabb990829b3fc4"

if ! docker info >/dev/null 2>&1; then
  echo "ERROR: Docker daemon is required for verify-prod-parity.sh" >&2
  exit 1
fi

for IMG in "$PINNED_OZONE_IMAGE" "postgres:16" "caddy:2"; do
  if ! docker image inspect "$IMG" >/dev/null 2>&1; then
    echo "ERROR: Required Docker image missing locally: $IMG" >&2
    echo "Run: docker pull $IMG" >&2
    exit 1
  fi
done

echo "=== [verify-prod-parity] building release rsky-ozone & ozone-parity (Rust 1.86) ===" >&2
rustup run 1.86 cargo build --release -p rsky-moderation --features parity-harness --bin rsky-ozone --bin ozone-parity

exec "$ROOT/target/release/ozone-parity" \
  --rsky-ozone-bin "$ROOT/target/release/rsky-ozone" \
  "$@"
