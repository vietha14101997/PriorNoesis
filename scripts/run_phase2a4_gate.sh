#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"
export JEV_REQUIRE_EXTERNAL_FIXTURES="${JEV_REQUIRE_EXTERNAL_FIXTURES:-1}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== JEV Suite v2.0 Phase 2A.4 Verification Gate ==="
echo "timestamp_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "git_head_sha: $(git rev-parse HEAD)"
echo "git_tree_sha: $(git rev-parse HEAD^{tree})"
echo "JEV_REQUIRE_EXTERNAL_FIXTURES: $JEV_REQUIRE_EXTERNAL_FIXTURES"
echo "rustc: $(rustc --version)"
echo "cargo: $(cargo --version)"
echo "clippy: $(cargo clippy --version)"
echo ""

echo "--- [1/10] Verify Phase 2A.1, 2A.2 & 2A.3 acceptance tags ---"
TAG_2A1="$(git rev-parse v2.0-phase2a1-accepted^{commit})"
if [ "$TAG_2A1" != "9c06a2ff3e6e8c3a7bd21243793dabc32bb1471f" ]; then
    echo "ERROR: v2.0-phase2a1-accepted points to $TAG_2A1"
    exit 1
fi
TAG_2A2="$(git rev-parse v2.0-phase2a2-accepted^{commit})"
if [ "$TAG_2A2" != "611048678f966fdbcd0aeffba066e88b0a6091db" ]; then
    echo "ERROR: v2.0-phase2a2-accepted points to $TAG_2A2"
    exit 1
fi
TAG_2A3="$(git rev-parse v2.0-phase2a3-accepted^{commit})"
if [ "$TAG_2A3" != "92c0855731a88977079642dd24bea952c62c09a5" ]; then
    echo "ERROR: v2.0-phase2a3-accepted points to $TAG_2A3"
    exit 1
fi
echo "TAGS_VERIFIED: 2A1->$TAG_2A1 | 2A2->$TAG_2A2 | 2A3->$TAG_2A3"

echo ""
echo "--- [2/10] cargo test --workspace --tests & jev-graph --lib --no-default-features ---"
cargo test --workspace --tests
cargo test -p jev-graph --lib --no-default-features

echo ""
echo "--- [3/10] cargo clippy --workspace --all-targets -- -D warnings & --no-default-features check ---"
cargo clippy --workspace --all-targets -- -D warnings
cargo check -p jev-graph --no-default-features

echo ""
echo "--- [4/10] ADR-004 & memmap2 dependency boundary check ---"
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
print(f"MEMMAP2_DEPENDENTS_VERIFIED: {sorted(actual_dependents)}")
PY
echo "ADR004_BOUNDARIES_CLEAN"

echo ""
echo "--- [5/10] Online & Offline release builds ---"
cargo build --release -p jev-cli
cargo build --release -p jev-cli --no-default-features --features tier1a-langs,tier1b-langs

echo ""
echo "--- [6/10] Zero-network dependency audit (jev-offline) ---"
if cargo tree -p jev-cli --no-default-features --features tier1a-langs,tier1b-langs | grep -E 'jev-client|reqwest|hyper|rustls|tokio|curl|gix-transport|gix-protocol'; then
    echo "ERROR: Forbidden network dependency detected in jev-offline!"
    exit 1
fi
echo "OFFLINE_TREE_CLEAN"

echo ""
echo "--- [7/10] cargo deny check licenses bans sources & external wildcard guard ---"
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
echo "--- [8/10] Docs snapshot, frozen v1.3.3 baseline checksums & protected-file scope audit ---"
(cd "$ROOT_DIR/docs" && shasum -a 256 -c docs_snapshot_manifest.sha256)
if [ -d "$ROOT_DIR/../jev-suite-installer" ]; then
    (cd "$ROOT_DIR/../jev-suite-installer" && shasum -a 256 -c "$ROOT_DIR/tests/baseline_v1_3_3_manifest.sha256")
else
    echo "ERROR: missing ../jev-suite-installer with JEV_REQUIRE_EXTERNAL_FIXTURES=1"
    exit 1
fi
python3 - <<'PY'
import subprocess, sys
base = "a6bdf9b890196661a005edcc528d9bbaa3505077"
changed = subprocess.check_output(["git", "diff", "--name-only", f"{base}..HEAD"], text=True).splitlines()
protected_prefixes = (
    "docs/",
    "crates/jev-symbol/",
    "crates/jev-cli/",
    "crates/jev-locate/",
    "crates/jev-memory/",
    "crates/jev-anchor/",
    "crates/jev-hooks/",
)
protected_exact = {
    "crates/jev-graph/src/ast_v2.rs",
    "crates/jev-graph/src/python.rs",
    "crates/jev-graph/src/unified.rs",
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
echo "--- [9/10] Phase 2A.3 cross-file regression pass ---"
cargo test -p jev-graph --test graph_ir_cross_file

echo ""
echo "--- [10/10] Phase 2A.4 CSR & publication benchmark ---"
cargo run --release -p jev-graph --example bench_phase2a4_csr -- \
    --out "$ROOT_DIR/benchmarks/phase2a4_csr_results.json"

echo ""
echo "=== ALL PHASE 2A.4 VERIFICATION GATES PASSED ==="
