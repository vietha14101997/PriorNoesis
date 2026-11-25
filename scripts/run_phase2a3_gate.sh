#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"
export JEV_REQUIRE_EXTERNAL_FIXTURES="${JEV_REQUIRE_EXTERNAL_FIXTURES:-1}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== JEV Suite v2.0 Phase 2A.3 Verification Gate ==="
echo "timestamp_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "git_head_sha: $(git rev-parse HEAD)"
echo "git_tree_sha: $(git rev-parse HEAD^{tree})"
echo "JEV_REQUIRE_EXTERNAL_FIXTURES: $JEV_REQUIRE_EXTERNAL_FIXTURES"
echo "rustc: $(rustc --version)"
echo "cargo: $(cargo --version)"
echo "clippy: $(cargo clippy --version)"
echo ""

echo "--- [1/9] Verify Phase 2A.1 & 2A.2 acceptance tags ---"
TAG_2A1="$(git rev-parse v2.0-phase2a1-accepted^{commit})"
if [ "$TAG_2A1" != "9c06a2ff3e6e8c3a7bd21243793dabc32bb1471f" ]; then
    echo "ERROR: v2.0-phase2a1-accepted points to $TAG_2A1, expected 9c06a2ff3e6e8c3a7bd21243793dabc32bb1471f"
    exit 1
fi
TAG_2A2="$(git rev-parse v2.0-phase2a2-accepted^{commit})"
if [ "$TAG_2A2" != "611048678f966fdbcd0aeffba066e88b0a6091db" ]; then
    echo "ERROR: v2.0-phase2a2-accepted points to $TAG_2A2, expected 611048678f966fdbcd0aeffba066e88b0a6091db"
    exit 1
fi
echo "TAGS_VERIFIED: v2.0-phase2a1-accepted -> $TAG_2A1 | v2.0-phase2a2-accepted -> $TAG_2A2"

echo ""
echo "--- [2/9] cargo test --workspace --tests ---"
cargo test --workspace --tests

echo ""
echo "--- [3/9] cargo clippy --workspace --all-targets -- -D warnings & --no-default-features check ---"
cargo clippy --workspace --all-targets -- -D warnings
cargo check -p jev-graph --no-default-features

echo ""
echo "--- [4/9] ADR-004 check: jev-symbol/jev-memory/jev-anchor/jev-hooks MUST NOT depend on tree-sitter ---"
for crate in jev-symbol jev-memory jev-anchor jev-hooks; do
    if cargo tree -p "$crate" | grep -E 'tree-sitter'; then
        echo "ERROR: $crate must not depend on tree-sitter!"
        exit 1
    fi
done
echo "ADR004_BOUNDARIES_CLEAN"

echo ""
echo "--- [5/9] Online & Offline release builds ---"
cargo build --release -p jev-cli
cargo build --release -p jev-cli --no-default-features --features tier1a-langs,tier1b-langs

echo ""
echo "--- [6/9] Zero-network dependency audit (jev-offline) ---"
if cargo tree -p jev-cli --no-default-features --features tier1a-langs,tier1b-langs | grep -E 'jev-client|reqwest|hyper|rustls|tokio|curl|gix-transport|gix-protocol'; then
    echo "ERROR: Forbidden network dependency detected in jev-offline!"
    exit 1
fi
echo "OFFLINE_TREE_CLEAN"

echo ""
echo "--- [7/9] cargo deny check licenses ---"
cargo deny check licenses

echo ""
echo "--- [8/9] Docs snapshot & frozen v1.3.3 baseline checksums ---"
(cd "$ROOT_DIR/docs" && shasum -a 256 -c docs_snapshot_manifest.sha256)
if [ -d "$ROOT_DIR/../jev-suite-installer" ]; then
    (cd "$ROOT_DIR/../jev-suite-installer" && shasum -a 256 -c "$ROOT_DIR/tests/baseline_v1_3_3_manifest.sha256")
else
    echo "ERROR: missing ../jev-suite-installer with JEV_REQUIRE_EXTERNAL_FIXTURES=1"
    exit 1
fi

echo ""
echo "--- [9/9] Phase 2A.3 Graph IR benchmark & differential report ---"
cargo run --release -p jev-graph --example bench_graph_ir -- \
    --out "$ROOT_DIR/benchmarks/phase2a3_graph_ir_results.json" \
    --diff-out "$ROOT_DIR/tests/verification/phase2a3_differential_report.md"

echo ""
echo "=== ALL PHASE 2A.3 VERIFICATION GATES PASSED ==="
