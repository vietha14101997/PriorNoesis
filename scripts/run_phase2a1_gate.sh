#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== JEV Suite v2.0 Phase 2A.1 Verification Gate ==="
echo "timestamp_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "git_head_sha: $(git rev-parse HEAD)"
echo "git_tree_sha: $(git rev-parse HEAD^{tree})"
echo "rustc: $(rustc --version)"
echo "cargo: $(cargo --version)"
echo "clippy: $(cargo clippy --version)"
echo ""

echo "--- [1/7] cargo test --workspace --tests ---"
cargo test --workspace --tests

echo ""
echo "--- [2/7] cargo clippy --workspace --all-targets -- -D warnings ---"
cargo clippy --workspace --all-targets -- -D warnings

echo ""
echo "--- [3/7] ADR-004 check: jev-symbol MUST NOT depend on tree-sitter ---"
if cargo tree -p jev-symbol | grep -E 'tree-sitter'; then
    echo "ERROR: jev-symbol must not depend on tree-sitter!"
    exit 1
fi
echo "JEV_SYMBOL_TREE_SITTER_FREE"

echo ""
echo "--- [4/7] Online & Offline release builds ---"
cargo build --release -p jev-cli
cargo build --release -p jev-cli --no-default-features --features tier1a-langs,tier1b-langs

echo ""
echo "--- [5/7] Zero-network dependency audit (jev-offline) ---"
if cargo tree -p jev-cli --no-default-features --features tier1a-langs,tier1b-langs | grep -E 'jev-client|reqwest|hyper|rustls|tokio|curl|gix-transport|gix-protocol'; then
    echo "ERROR: Forbidden network dependency detected in jev-offline!"
    exit 1
fi
echo "OFFLINE_TREE_CLEAN"

echo ""
echo "--- [6/7] cargo deny check licenses ---"
cargo deny check licenses

echo ""
echo "--- [7/7] Docs snapshot & frozen v1.3.3 baseline checksums ---"
(cd "$ROOT_DIR/docs" && shasum -a 256 -c docs_snapshot_manifest.sha256)
if [ -d "$ROOT_DIR/../jev-suite-installer" ]; then
    (cd "$ROOT_DIR/../jev-suite-installer" && shasum -a 256 -c "$ROOT_DIR/tests/baseline_v1_3_3_manifest.sha256")
else
    echo "SKIPPED_EXTERNAL_INSTALLER_DIR_NOT_PRESENT"
fi

echo ""
echo "=== ALL PHASE 2A.1 VERIFICATION GATES PASSED ==="
