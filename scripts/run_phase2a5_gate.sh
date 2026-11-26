#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"
export JEV_REQUIRE_EXTERNAL_FIXTURES="${JEV_REQUIRE_EXTERNAL_FIXTURES:-1}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== JEV Suite v2.0 Phase 2A.5 Verification Gate ==="
echo "timestamp_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "git_head_sha: $(git rev-parse HEAD)"
echo "git_tree_sha: $(git rev-parse HEAD^{tree})"
echo "JEV_REQUIRE_EXTERNAL_FIXTURES: $JEV_REQUIRE_EXTERNAL_FIXTURES"
echo "rustc: $(rustc --version)"
echo "cargo: $(cargo --version)"
echo "clippy: $(cargo clippy --version)"
echo ""

echo "--- [1/12] Verify Phase 2A.1, 2A.2, 2A.3 & 2A.4 acceptance tags ---"
for pair in \
    "v2.0-phase2a1-accepted:9c06a2ff3e6e8c3a7bd21243793dabc32bb1471f" \
    "v2.0-phase2a2-accepted:611048678f966fdbcd0aeffba066e88b0a6091db" \
    "v2.0-phase2a3-accepted:92c0855731a88977079642dd24bea952c62c09a5" \
    "v2.0-phase2a4-accepted:84d40823c0f371eb79ea1dd521e2165904ff86c0"; do
    tag="${pair%%:*}"
    expected="${pair##*:}"
    actual="$(git rev-parse "${tag}^{commit}")"
    if [ "$actual" != "$expected" ]; then
        echo "ERROR: $tag points to $actual (expected $expected)"
        exit 1
    fi
done
echo "TAGS_VERIFIED: 2A1..2A4 intact"

echo ""
echo "--- [2/12] Workspace tests, tier1a-langs tests, and --no-default-features ---"
cargo test --workspace --tests
cargo test -p jev-graph --features tier1a-langs --tests
cargo test -p jev-graph --lib --no-default-features
cargo test -p jev-graph --lib --no-default-features --features lang-python
cargo test -p jev-graph --lib --no-default-features --features lang-typescript
cargo test -p jev-graph --lib --no-default-features --features lang-javascript
cargo test -p jev-graph --lib --no-default-features --features lang-rust

echo ""
echo "--- [3/12] Strict Clippy & single-language feature isolation checks ---"
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p jev-graph --all-targets --features tier1a-langs -- -D warnings
cargo clippy -p jev-graph --no-default-features -- -D warnings
cargo check -p jev-graph --no-default-features --features lang-python
cargo check -p jev-graph --no-default-features --features lang-typescript
cargo check -p jev-graph --no-default-features --features lang-javascript
cargo check -p jev-graph --no-default-features --features lang-rust

echo ""
echo "--- [4/12] ADR-004 & memmap2 & single tree-sitter dependency boundary check ---"
for crate in jev-symbol jev-memory jev-anchor jev-hooks; do
    if cargo tree -p "$crate" | grep -E 'tree-sitter|rkyv'; then
        echo "ERROR: $crate must not depend on tree-sitter or rkyv!"
        exit 1
    fi
done
python3 - <<'PY'
import json, subprocess, sys
meta = json.loads(subprocess.check_output(["cargo", "metadata", "--format-version", "1"], text=True))
resolve_nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
pkg_by_id = {p["id"]: p for p in meta["packages"]}
memmap2_ids = {p["id"] for p in meta["packages"] if p["name"] == "memmap2"}
allowed_memmap2_dependents = {"jev-graph", "gix-ref"}
actual_dependents = set()
for nid, node in resolve_nodes.items():
    for dep in node.get("deps", []):
        if dep["pkg"] in memmap2_ids:
            actual_dependents.add(pkg_by_id[nid]["name"])
unexpected = actual_dependents - allowed_memmap2_dependents
if unexpected:
    print(f"ERROR: Unexpected direct dependents of memmap2: {sorted(unexpected)}", file=sys.stderr)
    sys.exit(1)
ts_versions = sorted({p["version"] for p in meta["packages"] if p["name"] == "tree-sitter"})
if len(ts_versions) != 1:
    print(f"ERROR: Expected single tree-sitter version, found {ts_versions}", file=sys.stderr)
    sys.exit(1)
print(f"MEMMAP2_DEPENDENTS_VERIFIED: {sorted(actual_dependents)} | TREE_SITTER={ts_versions}")
PY
echo "ADR004_BOUNDARIES_CLEAN"

echo ""
echo "--- [5/12] Online & Offline release builds ---"
cargo build --release -p jev-cli
cargo build --release -p jev-cli --no-default-features --features tier1a-langs,tier1b-langs

echo ""
echo "--- [6/12] Zero-network dependency audit (jev-offline) ---"
OFFLINE_TREE="$(cargo tree -p jev-cli --no-default-features --features tier1a-langs,tier1b-langs)"
if echo "$OFFLINE_TREE" | grep -E 'jev-client|reqwest|hyper|rustls|tokio|curl|gix-transport|gix-protocol'; then
    echo "ERROR: Forbidden network dependency detected in jev-offline!"
    exit 1
fi
for g in tree-sitter-python tree-sitter-typescript tree-sitter-javascript tree-sitter-rust; do
    if ! echo "$OFFLINE_TREE" | grep -q "$g"; then
        echo "ERROR: Missing expected Tier 1A grammar $g in jev-offline!"
        exit 1
    fi
done
echo "OFFLINE_TREE_CLEAN"

echo ""
echo "--- [7/12] cargo deny check licenses bans sources & external wildcard guard ---"
cargo deny check licenses bans sources
python3 - <<'PY'
import json, pathlib, subprocess, sys
meta = json.loads(subprocess.check_output(["cargo", "metadata", "--format-version", "1"], text=True))
ws_root = pathlib.Path(meta["workspace_root"]).resolve()
ws_members = set(meta["workspace_members"])
bad = []
for pkg in meta["packages"]:
    src_pkg = pkg.get("source")
    if src_pkg and src_pkg.startswith("git+"):
        bad.append((pkg["name"], "<resolved>", "", src_pkg))
    if pkg["id"] not in ws_members:
        continue
    for dep in pkg.get("dependencies", []):
        req = dep.get("req", "")
        src = dep.get("source")
        path = dep.get("path")
        if dep["name"].startswith("jev-"):
            if src is not None or path is None or not pathlib.Path(path).resolve().is_relative_to(ws_root):
                bad.append((pkg["name"], dep["name"], req, str(path or src)))
        if src is not None and (req == "*" or req == ""):
            bad.append((pkg["name"], dep["name"], req, src))
        if path is not None:
            p = pathlib.Path(path).resolve()
            if not p.is_relative_to(ws_root):
                bad.append((pkg["name"], dep["name"], req, str(p)))
        if src and src.startswith("git+"):
            bad.append((pkg["name"], dep["name"], req, src))
if bad:
    print(f"ERROR: Disallowed external wildcard/git/out-of-tree dependencies: {bad}", file=sys.stderr)
    sys.exit(1)
print("EXTERNAL_DEP_WILDCARD_GUARD_CLEAN")
PY

echo ""
echo "--- [8/12] Docs snapshot, frozen v1.3.3 baseline checksums & protected-file scope audit ---"
(cd "$ROOT_DIR/docs" && shasum -a 256 -c docs_snapshot_manifest.sha256)
if [ -d "$ROOT_DIR/../jev-suite-installer" ]; then
    (cd "$ROOT_DIR/../jev-suite-installer" && shasum -a 256 -c "$ROOT_DIR/tests/baseline_v1_3_3_manifest.sha256")
else
    echo "ERROR: missing ../jev-suite-installer with JEV_REQUIRE_EXTERNAL_FIXTURES=1"
    exit 1
fi
python3 - <<'PY'
import subprocess, sys
base = "02e479258809435dcf5836e3c01ff9229f4d0cdf"
changed = subprocess.check_output(["git", "diff", "--name-only", f"{base}..HEAD"], text=True).splitlines()
protected_prefixes = (
    "docs/",
    "tests/golden_fixtures/sample_repos/",
    "tests/golden_fixtures/graphify_0_9_112/",
    "tests/golden_fixtures/mutations/",
    "crates/jev-symbol/",
    "crates/jev-storage/",
    "crates/jev-core/",
    "crates/jev-judgment/",
    "crates/jev-client/",
    "crates/jev-locate/",
    "crates/jev-memory/",
    "crates/jev-anchor/",
    "crates/jev-hooks/",
    "crates/jev-cli/",
)
protected_exact = {
    "deny.toml",
    "benchmarks/differential/normalize_and_compare.py",
    "crates/jev-graph/src/python.rs",
    "crates/jev-graph/src/python_ir.rs",
}
violations = [
    f for f in changed
    if f.startswith(protected_prefixes) or f in protected_exact
]
if violations:
    print(f"ERROR: Protected files modified since {base}: {violations}", file=sys.stderr)
    sys.exit(1)
print(f"PROTECTED_FILE_SCOPE_CLEAN ({len(changed)} changed files audited)")
PY

echo ""
echo "--- [9/12] Phase 2A.1-2A.4 regression suite ---"
cargo test -p jev-graph --features tier1a-langs --test python_ast_v2 --test graph_ir_cross_file --test csr_generation_publication

echo ""
echo "--- [10/12] Phase 2A.5 P2A5-T01..T32 suite ---"
cargo test -p jev-graph --features tier1a-langs --test phase2a5_multilang -- --nocapture

echo ""
echo "--- [11/12] Dual-track parity verification (captured in T30/T31) ---"
echo "PARITY_VERIFIED_IN_T30_T31"

echo ""
echo "--- [12/12] Phase 2A.5 multi-language benchmark ---"
cargo run --release -p jev-graph --features tier1a-langs --example bench_phase2a5_multilang -- \
    --out "$ROOT_DIR/benchmarks/phase2a5_multilang_results.json"

echo ""
echo "=== ALL PHASE 2A.5 VERIFICATION GATES PASSED ==="
