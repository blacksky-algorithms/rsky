#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

echo "=== [verify-fast] rustfmt check ==="
rustup run 1.86 cargo fmt --check -p rsky-moderation-core -p rsky-moderation

echo "=== [verify-fast] clippy feature matrix (Rust 1.86) ==="
rustup run 1.86 cargo clippy --no-deps -p rsky-moderation-core --all-targets -- -D warnings
rustup run 1.86 cargo clippy --no-deps -p rsky-moderation --no-default-features -- -D warnings
rustup run 1.86 cargo clippy --no-deps -p rsky-moderation --features postgres -- -D warnings
rustup run 1.86 cargo clippy --no-deps -p rsky-moderation --features http -- -D warnings
rustup run 1.86 cargo clippy --no-deps -p rsky-moderation --features cli -- -D warnings

echo "=== [verify-fast] cargo-deny (rsky-moderation* graph) ==="
cargo deny --manifest-path rsky-moderation/Cargo.toml --config rsky-moderation/deny.toml check bans --hide-inclusion-graph
cargo deny --manifest-path rsky-moderation-core/Cargo.toml --config rsky-moderation/deny.toml check bans --hide-inclusion-graph

echo "=== [verify-fast] L2 crate isolation check (cargo tree) ==="
TREE="$(rustup run 1.86 cargo tree -p rsky-moderation-core --prefix none)"
for FORBIDDEN in tokio tokio-postgres rusqlite axum reqwest rsky-repo rsky-crypto rsky-oauth rsky-space rsky-identity; do
  if echo "$TREE" | grep -qE "^${FORBIDDEN} v"; then
    echo "ERROR: forbidden dependency '${FORBIDDEN}' found in rsky-moderation-core!"
    exit 1
  fi
done

echo "=== [verify-fast] anti-cheat & open-source cleanliness static checks ==="
if grep -rnE "#!?\[allow\(" rsky-moderation-core/src rsky-moderation/src; then
  echo "ERROR: #[allow(...)] / #![allow(...)] is forbidden in rsky-moderation* src/"
  exit 1
fi
if grep -rn "cfg!(test)" rsky-moderation-core/src rsky-moderation/src; then
  echo "ERROR: cfg!(test) runtime branching is forbidden in rsky-moderation* src/"
  exit 1
fi
if grep -rniE '(acorn|blacksky|openfga|\bbff\b)' rsky-moderation-core rsky-moderation/src rsky-moderation/tests rsky-moderation/schema; then
  echo "ERROR: internal/downstream identifier found in open-source rsky-moderation* crate!"
  exit 1
fi
if grep -rniE --exclude='verify-fast.sh' '(phase[-_ ]?[0-9]|rsky-p3|\bp3[-_])' rsky-moderation-core rsky-moderation; then
  echo "ERROR: internal plan phase identifier found in open-source rsky-moderation* crate!"
  exit 1
fi
PROTO_HITS="$(
  while IFS= read -r -d '' f; do
    awk '
      /^#\[cfg\(test\)\]/ { in_test = 1 }
      !in_test { printf "%s:%d:%s\n", FILENAME, FNR, $0 }
    ' "$f"
  done < <(find rsky-moderation-core/src rsky-moderation/src -name '*.rs' -print0) \
  | grep -E '(\.well-known/did\.json|verificationMethod|publicKeyMultibase|strip_prefix\("did:(plc|web):|starts_with\("at://|starts_with\("at:space/|strip_prefix\("at://)' || true
)"
if [ -n "$PROTO_HITS" ]; then
  echo "ERROR: raw ATProto protocol-parsing fingerprint found in non-test src/ (use rsky-identity / rsky-syntax / rsky-moderation-core::types):"
  echo "$PROTO_HITS"
  exit 1
fi
if grep -rn "ModError::NotImplemented" rsky-moderation-core/src rsky-moderation/src; then
  echo "ERROR: ModError::NotImplemented is forbidden in rsky-moderation* src/"
  exit 1
fi
if grep -rn "Extension<" rsky-moderation/src/http/; then
  echo "ERROR: untyped axum Extension<...> is forbidden in rsky-moderation/src/http/ (use AppState / Caller)"
  exit 1
fi
if grep -rnE "(public\.member|FROM member)" rsky-moderation/src/host/; then
  echo "ERROR: direct public.member queries are forbidden in rsky-moderation/src/host/ (route via ModerationAuthorizer)"
  exit 1
fi
python3 - rsky-moderation/src/store/space_pg.rs <<'PY'
import re
import sys

path = sys.argv[1]
src = re.sub(r"//[^\n]*", "", open(path, encoding="utf-8").read())
reads = re.findall(
    r"\bpub(?:\s*\([^)]*\))?\s+async\s+fn\s+((?:find|get|load|query|list)_\w+)([^{;]*)", src
)
if not reads:
    sys.exit(f"ERROR: no space read functions matched in {path}; the ReadScope ratchet is stale")
bad = [
    name
    for name, sig in reads
    if not re.search(r"\bReadScope\b", sig) and not name.endswith("_for_update")
]
if bad:
    sys.exit(f"ERROR: space reads without a ReadScope parameter in {path}: {', '.join(bad)}")
PY
python3 - <<'PY'
import glob
import re
import sys
from collections import defaultdict

top_level = re.compile(
    r"^(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?(?:fn|struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)"
)

space_defs = defaultdict(list)
for path in sorted(glob.glob("rsky-moderation/tests/space_*.rs")):
    with open(path, encoding="utf-8") as f:
        for line in f:
            m = top_level.match(line)
            if m:
                space_defs[m.group(1)].append(path)

dups = {name: sorted(set(paths)) for name, paths in space_defs.items() if len(set(paths)) > 1}
if dups:
    lines = [f"  {name}: {', '.join(paths)}" for name, paths in sorted(dups.items())]
    sys.exit(
        "ERROR: duplicate top-level fn/struct/enum across rsky-moderation/tests/space_*.rs:\n"
        + "\n".join(lines)
    )

harness_names = {
    "FakePlcState",
    "spawn_pds",
    "create_pds_account",
    "start_fake_plc",
    "ChildGuard",
    "TempDirGuard",
    "mint_service_jwt",
}
leaked = []
for path in sorted(glob.glob("rsky-moderation/tests/*.rs")):
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            m = top_level.match(line)
            if m and m.group(1) in harness_names:
                leaked.append(f"  {path}:{lineno}: {m.group(1)}")
if leaked:
    sys.exit(
        "ERROR: shared PDS harness helper defined outside rsky-moderation/tests/common/:\n"
        + "\n".join(leaked)
    )
PY

echo "=== [verify-fast] unit tests + authz, route allowlist & label CBOR parity ==="
rustup run 1.86 cargo test -p rsky-moderation-core
rustup run 1.86 cargo test -p rsky-moderation
rustup run 1.86 cargo test -p rsky-moderation --features cli --lib
rustup run 1.86 cargo test -p rsky-moderation --features cli --test authz_matrix --test route_allowlist --test label_cbor_parity

echo "=== [verify-fast] PASS ==="
