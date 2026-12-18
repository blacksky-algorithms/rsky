#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

PINNED_OZONE_IMAGE="ghcr.io/bluesky-social/ozone@sha256:4d88c2f12c0e48125411d1647c30a19a4211f89ee0e44f102cabb990829b3fc4"

if ! docker info >/dev/null 2>&1; then
  echo "ERROR: Docker daemon is required for phase3-verify.sh" >&2
  exit 1
fi

for IMG in "$PINNED_OZONE_IMAGE" "postgres:16" "caddy:2"; do
  if ! docker image inspect "$IMG" >/dev/null 2>&1; then
    echo "ERROR: Required Docker image missing locally: $IMG" >&2
    echo "Run: docker pull $IMG" >&2
    exit 1
  fi
done

echo "=== [phase3-verify] building release rsky-ozone & phase3-parity (Rust 1.86) ===" >&2
rustup run 1.86 cargo build --release -p rsky-moderation --features phase3 --bin rsky-ozone --bin phase3-parity

exec "$ROOT/target/release/phase3-parity" \
  --rsky-ozone-bin "$ROOT/target/release/rsky-ozone" \
  "$@"
