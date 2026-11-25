#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"
export JEV_REQUIRE_EXTERNAL_FIXTURES="${JEV_REQUIRE_EXTERNAL_FIXTURES:-1}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== JEV Suite v2.0 Phase 2A.1 Verification Gate ==="
echo "timestamp_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "git_head_sha: $(git rev-parse HEAD)"
echo "git_tree_sha: $(git rev-parse HEAD^{tree})"
echo "JEV_REQUIRE_EXTERNAL_FIXTURES: $JEV_REQUIRE_EXTERNAL_FIXTURES"
echo "rustc: $(rustc --version)"
echo "cargo: $(cargo --version)"
echo "clippy: $(cargo clippy --version)"
echo ""

echo "--- [1/8] cargo test --workspace --tests ---"
cargo test --workspace --tests

echo ""
echo "--- [2/8] cargo clippy --workspace --all-targets -- -D warnings ---"
cargo clippy --workspace --all-targets -- -D warnings

echo ""
echo "--- [3/8] ADR-004 check: jev-symbol MUST NOT depend on tree-sitter ---"
if cargo tree -p jev-symbol | grep -E 'tree-sitter'; then
    echo "ERROR: jev-symbol must not depend on tree-sitter!"
    exit 1
fi
echo "JEV_SYMBOL_TREE_SITTER_FREE"

echo ""
echo "--- [4/8] Online & Offline release builds ---"
cargo build --release -p jev-cli
cargo build --release -p jev-cli --no-default-features --features tier1a-langs,tier1b-langs

echo ""
echo "--- [5/8] Zero-network dependency audit (jev-offline) ---"
if cargo tree -p jev-cli --no-default-features --features tier1a-langs,tier1b-langs | grep -E 'jev-client|reqwest|hyper|rustls|tokio|curl|gix-transport|gix-protocol'; then
    echo "ERROR: Forbidden network dependency detected in jev-offline!"
    exit 1
fi
echo "OFFLINE_TREE_CLEAN"

echo ""
echo "--- [6/8] cargo deny check licenses ---"
cargo deny check licenses

echo ""
echo "--- [7/8] Docs snapshot & frozen v1.3.3 baseline checksums ---"
(cd "$ROOT_DIR/docs" && shasum -a 256 -c docs_snapshot_manifest.sha256)
if [ -d "$ROOT_DIR/../jev-suite-installer" ]; then
    (cd "$ROOT_DIR/../jev-suite-installer" && shasum -a 256 -c "$ROOT_DIR/tests/baseline_v1_3_3_manifest.sha256")
else
    echo "ERROR: missing ../jev-suite-installer with JEV_REQUIRE_EXTERNAL_FIXTURES=1"
    exit 1
fi

echo ""
echo "--- [8/8] Native Python AST extraction benchmark & differential report ---"
cargo run --release -p jev-graph --example bench_python_ast -- \
    --out "$ROOT_DIR/benchmarks/phase2a1_python_ast_results.json" \
    --diff-out "$ROOT_DIR/tests/verification/phase2a1_differential_report.md"

echo ""
echo "=== ALL PHASE 2A.1 VERIFICATION GATES PASSED ==="
