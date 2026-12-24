#!/usr/bin/env bash
# Coverage gate: every line a change adds or rewrites must be covered by the
# tests. The crate-wide floor is enforced separately by CI's cargo llvm-cov
# --fail-under-lines step.
#
#   scripts/coverage-gate.sh [<base-ref>]
#
# The crates gated default to the PDS stack -- rsky-pds, rsky-oauth,
# rsky-oauth-client, rsky-space, rsky-space-host, rsky-daemon and rsky-lexicon
# -- which is the set CI's coverage-pds job reports. COVERAGE_GATE_CRATES
# overrides it with a space-separated list, so a crate whose coverage runs as
# its own parallel CI job gates itself and nothing else. Keeping these apart is
# what stops a new crate lengthening the workflow's longest job.
#
# <base-ref> defaults to origin/main; the working tree (uncommitted edits
# included) is compared with its merge base, so the line numbers match the
# sources the tests were run against. Test files (tests/ and *_tests.rs) are
# not gated, and neither are inline `#[cfg(test)]` modules, which are tests
# living in a source file. Lines that carry no code of their own are not
# gated either:
# blank lines, comments, attributes, closing brackets, `unreachable!`, and
# struct or enum
# headers, which is where llvm attributes the parts of derive-generated code
# no test can reach (Rocket's FromForm error paths, askama's Display error
# mapping). Function coverage is reported but not gated, since it counts
# those generated functions and every per-binary instantiation of a closure.
# Needs cargo-llvm-cov and python3. With COVERAGE_GATE_REUSE_PROFILE set, the
# profile an earlier `cargo llvm-cov --no-report` left behind is reported
# instead of running the tests again.
set -euo pipefail
BASE=$(git merge-base "${1:-origin/main}" HEAD)
# `read -r -a` rather than readarray, which bash 3 does not have.
read -r -a CRATES <<< "${COVERAGE_GATE_CRATES:-rsky-pds rsky-oauth rsky-oauth-client rsky-space rsky-space-host rsky-daemon rsky-lexicon}"
OUT=$(mktemp -t rsky-cov.XXXXXX.txt)
trap 'rm -f "$OUT"' EXIT

args=()
for c in "${CRATES[@]}"; do args+=(-p "$c"); done
# Profiles left by an earlier run would be merged into this report, so the
# gate starts from a clean slate. Test failures are the test job's concern;
# the gate only needs the profile.
if [ -z "${COVERAGE_GATE_REUSE_PROFILE:-}" ]; then
  cargo llvm-cov clean --workspace >/dev/null 2>&1
  cargo llvm-cov --no-report --no-fail-fast "${args[@]}" >/dev/null 2>&1 \
    || echo "warning: some tests failed while profiling; coverage is reported anyway"
fi
cargo llvm-cov report --show-missing-lines "${args[@]}" > "$OUT" 2>/dev/null

# A binary's entry point is exercised by running the binary, not by unit
# tests, so `main.rs` is not gated. Logic worth testing is kept out of it
# -- see rsky-space-host's `Config::policy`.
pathspecs=()
for c in "${CRATES[@]}"; do pathspecs+=("$c/src/**/*.rs" "$c/src/*.rs"); done
CHANGED=$(git diff --name-only "$BASE" -- "${pathspecs[@]}" 2>/dev/null \
  | grep -vE '(^|/)tests?/|_tests?\.rs$|(^|/)main\.rs$' || true)

python3 - "$OUT" "$BASE" $CHANGED <<'PY'
import re, subprocess, sys
report, base, changed = sys.argv[1], sys.argv[2], sys.argv[3:]

# "Uncovered Lines:" lists `path: 1, 2, 3` per file; the table above it
# carries the per-file percentages.
uncovered, summary = {}, {}
in_missing = False
for line in open(report):
    if line.startswith("Uncovered Lines:"):
        in_missing = True
        continue
    if in_missing:
        m = re.match(r"^(\S+): (.*)$", line.strip())
        if m:
            uncovered[m.group(1)] = set()
            # newer cargo-llvm-cov prints runs of lines as ranges
            for item in m.group(2).split(", "):
                if not item:
                    continue
                first, _, last = item.partition("-")
                uncovered[m.group(1)].update(range(int(first), int(last or first) + 1))
        continue
    cols = line.split()
    if len(cols) >= 10 and cols[0].endswith(".rs"):
        summary[cols[0]] = (cols[9], cols[6])  # lines %, functions %

def touched_lines(path):
    diff = subprocess.run(
        ["git", "diff", "-U0", base, "--", path],
        capture_output=True, text=True, check=True).stdout
    lines = set()
    for m in re.finditer(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", diff, re.M):
        start, count = int(m.group(1)), int(m.group(2) or 1)
        lines.update(range(start, start + count))
    return lines

# `unreachable!` asserts that no execution arrives here, so a test that
# covered it would be a test that the assertion is wrong. `todo!` and
# `unimplemented!` are not the same: they mark code that is missing, and a
# change that adds one is gated like any other line.
NOT_CODE = re.compile(
    r"^\s*($|//|#!?\[|(pub(\(.*?\))?\s+)?(struct|enum)\s|[})\]]+[,;]?\s*$"
    r"|unreachable!)"
)

# A public field declaration -- `pub name: Type,` -- carries no code of its
# own, but a derive puts generated code on it (clap's `#[arg]` parsing,
# serde's). Requiring `pub` keeps this away from a struct literal's
# `field: expression,`, which is executable and must stay gated.
FIELD_DECL = re.compile(r"^\s*pub(\(.*?\))?\s+\w+\s*:\s*[^=]+,\s*$")

def is_code(source, n):
    if n > len(source):
        return False
    line = source[n - 1]
    return not NOT_CODE.match(line) and not FIELD_DECL.match(line)

CFG_TEST = re.compile(r"^\s*#\[cfg\(test\)\]")

def test_module_lines(source):
    """Line numbers inside an inline `#[cfg(test)] mod ... { }`.

    These are tests, and are no more gated than the ones under tests/ --
    but they live in a source file, so the path-based exclusion above
    cannot see them. Without this every assert message on its own line
    counts as uncovered production code, because an assert message is
    only evaluated when the assert fails.

    The module's extent is found by brace depth from its `{`, which is
    reliable here because rustfmt has already normalised the source and
    a brace inside a string or char literal would have to appear in a
    module header line to fool it.
    """
    inside = set()
    for i, line in enumerate(source):
        if not CFG_TEST.match(line):
            continue
        # The `mod ... {` follows the attribute, usually on the next line.
        start = next((j for j in range(i, min(i + 4, len(source)))
                      if "{" in source[j]), None)
        if start is None:
            continue
        depth = 0
        for j in range(start, len(source)):
            depth += source[j].count("{") - source[j].count("}")
            inside.add(j + 1)
            if depth <= 0:
                break
    return inside

def summary_key(rel):
    """The report's row for a repo-relative source path, or None.

    llvm-cov strips the longest common prefix from the filenames in its
    summary table. Over several crates that prefix is the workspace root, so a
    row is `rsky-pds/src/foo.rs` and matching by suffix is enough. Over a
    single crate it is that crate's `src/`, so the row is a bare `foo.rs` and
    the suffix test runs the wrong way round. Try both, and refuse to guess
    when a bare filename could belong to more than one changed file -- a gate
    that matched the wrong row would report somebody else's coverage.

    The "Uncovered Lines:" section below the table is unaffected: it prints
    absolute paths whatever the table does.
    """
    hits = {k for k in summary if k == rel or k.endswith("/" + rel) or rel.endswith("/" + k)}
    if len(hits) > 1:
        print(f"FAIL {rel}: ambiguous in the coverage report ({sorted(hits)})")
        return False
    return next(iter(hits), None)

ok = True
for rel in changed:
    key = summary_key(rel)
    if key is False:
        ok = False
        continue
    if key is None:
        print(f"WARN: {rel} not in the coverage report (no instrumented code?)")
        continue
    source = open(rel).read().split("\n")
    missing = next((v for k, v in uncovered.items() if k.endswith(rel)), set())
    in_tests = test_module_lines(source)
    gated = sorted(
        n for n in touched_lines(rel) & missing
        if is_code(source, n) and n not in in_tests
    )
    lines_pct, fns_pct = summary[key]
    status = "ok  " if not gated else "FAIL"
    if gated:
        ok = False
    print(f"{status} {rel}: file lines {lines_pct} functions {fns_pct}")
    if gated:
        print(f"     changed lines without coverage: {gated}")
if not changed:
    print("no changed source files to gate")
sys.exit(0 if ok else 1)
PY
