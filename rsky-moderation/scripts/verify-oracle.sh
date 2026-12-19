#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

PINNED_OZONE_IMAGE="ghcr.io/bluesky-social/ozone@sha256:4d88c2f12c0e48125411d1647c30a19a4211f89ee0e44f102cabb990829b3fc4"

if ! docker info >/dev/null 2>&1; then
  echo "ERROR: Docker daemon is required for verify-oracle.sh"
  exit 1
fi

if ! docker image inspect "$PINNED_OZONE_IMAGE" >/dev/null 2>&1; then
  echo "ERROR: Pinned oracle image missing locally: $PINNED_OZONE_IMAGE"
  echo "Run: docker pull $PINNED_OZONE_IMAGE"
  exit 1
fi

export RSKY_MOD_REQUIRE_ORACLE=1
export RSKY_MOD_ORACLE_IMAGE="$PINNED_OZONE_IMAGE"

RED_COUNT="$({ grep -rn '#\[ignore = "red:' rsky-moderation/tests/ || true; } | wc -l | tr -d ' ')"
echo "=== [verify-oracle] pinned image verified; red-first ignored tests: ${RED_COUNT} ==="

rustup run 1.86 cargo test -p rsky-moderation --features cli --test ozone_ts_compat --test ozone_ts_roundtrip -- --ignored --skip red_ --nocapture

echo "=== [verify-oracle] PASS ==="
