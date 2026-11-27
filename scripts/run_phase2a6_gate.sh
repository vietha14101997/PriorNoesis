#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"
export JEV_REQUIRE_EXTERNAL_FIXTURES="${JEV_REQUIRE_EXTERNAL_FIXTURES:-1}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

FULL_LOG="$ROOT_DIR/tests/verification/phase2a6_gate_log.txt"
PARITY_OUT_DIR=""
CMD_MANIFEST=""
WS5_ZIP="${JEV_WS5_EVIDENCE_ZIP:-}"
MEM01_ZIP="${JEV_MEM01_EVIDENCE_ZIP:-}"

emit_cli_error() {
    local msg="$1"
    python3 - "$msg" <<'PY'
from __future__ import annotations
import json, sys

msg = sys.argv[1][:300]
payload = {
    "schema_version": 1,
    "phase": "2A.6",
    "gate": "checkpoint_f",
    "verdict": "FAIL",
    "failed_section": "0/13",
    "failed_cmd_id": "CLI_PARSE",
    "error": msg,
    "host_measured_tokens": None,
    "output_bytes": 0,
    "estimated_tokens_heuristic": 0,
    "truncated": False,
}
for _ in range(3):
    b = len(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    payload["output_bytes"] = b
    payload["estimated_tokens_heuristic"] = b // 4
sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
PY
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --full-log)
            [ $# -ge 2 ] || emit_cli_error "missing value for --full-log"
            FULL_LOG="$2"
            shift 2
            ;;
        --parity-out-dir)
            [ $# -ge 2 ] || emit_cli_error "missing value for --parity-out-dir"
            PARITY_OUT_DIR="$2"
            shift 2
            ;;
        --cmd-manifest)
            [ $# -ge 2 ] || emit_cli_error "missing value for --cmd-manifest"
            CMD_MANIFEST="$2"
            shift 2
            ;;
        --ws5-zip)
            [ $# -ge 2 ] || emit_cli_error "missing value for --ws5-zip"
            WS5_ZIP="$2"
            shift 2
            ;;
        --mem01-zip)
            [ $# -ge 2 ] || emit_cli_error "missing value for --mem01-zip"
            MEM01_ZIP="$2"
            shift 2
            ;;
        *)
            emit_cli_error "unknown argument: $1"
            ;;
    esac
done

if [ -n "$CMD_MANIFEST" ]; then
    if ! mkdir -p "$(dirname "$CMD_MANIFEST" 2>/dev/null)" 2>/dev/null || ! : > "$CMD_MANIFEST" 2>/dev/null; then
        emit_cli_error "cannot open cmd manifest path: $CMD_MANIFEST"
    fi
fi

CLEANUP_PARITY_DIR=0
if [ -z "$PARITY_OUT_DIR" ]; then
    if ! PARITY_OUT_DIR="$(mktemp -d 2>/dev/null)"; then
        emit_cli_error "cannot create temporary parity output directory"
    fi
    CLEANUP_PARITY_DIR=1
else
    if ! mkdir -p "$PARITY_OUT_DIR" 2>/dev/null; then
        emit_cli_error "cannot create parity output directory: $PARITY_OUT_DIR"
    fi
fi

if ! mkdir -p "$(dirname "$FULL_LOG" 2>/dev/null)" 2>/dev/null || ! : > "$FULL_LOG" 2>/dev/null; then
    emit_cli_error "cannot open full log path: $FULL_LOG"
fi

if ! STATE_DIR="$(mktemp -d 2>/dev/null)"; then
    emit_cli_error "cannot create temporary state directory"
fi
SECTIONS_FILE="$STATE_DIR/sections.jsonl"
if ! : > "$SECTIONS_FILE" 2>/dev/null; then
    emit_cli_error "cannot initialize state file: $SECTIONS_FILE"
fi

CURRENT_SECTION="0/13"
CURRENT_CMD_ID="INIT"
CURRENT_CMD_STR="init"
GATE_PASSED=0
FINALIZED=0

# Open FD 3 for bounded W7 terminal JSON summary; redirect all verbose output to FULL_LOG.
exec 3>&1
exec >"$FULL_LOG" 2>&1

finalize_and_emit() {
    local rc=$?
    if [ "$FINALIZED" -eq 1 ]; then
        return
    fi
    FINALIZED=1
    set +e

    local verdict="PASS"
    if [ "$rc" -ne 0 ] || [ "$GATE_PASSED" -ne 1 ]; then
        verdict="FAIL"
        if [ "$rc" -eq 0 ]; then
            rc=1
        fi
    fi

    python3 - "$verdict" "$rc" "$CURRENT_SECTION" "$CURRENT_CMD_ID" "$CURRENT_CMD_STR" "$FULL_LOG" "$SECTIONS_FILE" "$ROOT_DIR" >&3 <<'PY'
from __future__ import annotations
import json, pathlib, subprocess, sys

verdict = sys.argv[1]
rc = int(sys.argv[2])
cur_sec = sys.argv[3]
cur_id = sys.argv[4]
cur_cmd = sys.argv[5]
full_log = pathlib.Path(sys.argv[6])
sections_file = pathlib.Path(sys.argv[7])
repo = pathlib.Path(sys.argv[8])

HARD_CAP = 4096
sections = []
if sections_file.exists():
    for line in sections_file.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip():
            sections.append(json.loads(line))

def git_rev(arg: str) -> str:
    try:
        return subprocess.check_output(["git", "-C", str(repo), "rev-parse", arg], text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return "unknown"

payload = {
    "schema_version": 1,
    "phase": "2A.6",
    "gate": "checkpoint_f",
    "verdict": verdict,
    "exit_code": rc,
    "git_head_sha": git_rev("HEAD"),
    "git_tree_sha": git_rev("HEAD^{tree}"),
    "sections_passed": sum(1 for s in sections if s.get("status") == "PASS"),
    "sections_total": 13,
    "full_log_path": str(full_log),
    "host_measured_tokens": None,
    "output_bytes": 0,
    "estimated_tokens_heuristic": 0,
    "truncated": False,
}

if verdict != "PASS":
    tail_text = ""
    if full_log.exists():
        raw = full_log.read_bytes()[-400:]
        tail_text = raw.decode("utf-8", errors="replace").strip().replace("\n", " | ")
    payload["failed_section"] = cur_sec
    payload["failed_cmd_id"] = cur_id
    payload["failed_cmd"] = cur_cmd[:180]
    payload["log_tail_excerpt"] = tail_text[-350:]

def encode_with_metrics(obj: dict) -> bytes:
    d = dict(obj)
    for _ in range(4):
        raw = json.dumps(d, separators=(",", ":")).encode("utf-8")
        d["output_bytes"] = len(raw)
        d["estimated_tokens_heuristic"] = len(raw) // 4
    return json.dumps(d, separators=(",", ":")).encode("utf-8")

encoded = encode_with_metrics(payload)
if len(encoded) > HARD_CAP - 1:
    payload["truncated"] = True
    for k in ("log_tail_excerpt", "failed_cmd"):
        if k in payload:
            payload[k] = payload[k][:120]
    encoded = encode_with_metrics(payload)
    if len(encoded) > HARD_CAP - 1:
        minimal = {
            "schema_version": 1,
            "phase": "2A.6",
            "gate": "checkpoint_f",
            "verdict": verdict,
            "exit_code": rc,
            "failed_section": cur_sec,
            "failed_cmd_id": cur_id,
            "truncated": True,
            "host_measured_tokens": None,
            "output_bytes": 0,
            "estimated_tokens_heuristic": 0,
        }
        encoded = encode_with_metrics(minimal)[: HARD_CAP - 1]

sys.stdout.buffer.write(encoded + b"\n")
sys.stdout.buffer.flush()
PY

    rm -rf "$STATE_DIR"
    if [ "$CLEANUP_PARITY_DIR" -eq 1 ]; then
        rm -rf "$PARITY_OUT_DIR"
    fi
    exit "$rc"
}
trap finalize_and_emit EXIT

run_step() {
    local sec="$1"
    local cmd_id="$2"
    local cmd_str="$3"
    CURRENT_SECTION="$sec"
    CURRENT_CMD_ID="$cmd_id"
    CURRENT_CMD_STR="$cmd_str"
    echo "[CMD $sec $cmd_id] $cmd_str"
    local t0 t1 elapsed_ms status_code
    t0="$(python3 -c 'import time; print(int(time.time()*1000))')"
    set +e
    eval "$cmd_str"
    status_code=$?
    set -e
    t1="$(python3 -c 'import time; print(int(time.time()*1000))')"
    elapsed_ms=$((t1 - t0))
    if [ -n "$CMD_MANIFEST" ]; then
        python3 - "$CMD_MANIFEST" "$sec" "$cmd_id" "$cmd_str" "$status_code" "$elapsed_ms" <<'PY'
from __future__ import annotations
import json, sys
p, sec, cid, cstr, sc, em = sys.argv[1:]
with open(p, "a", encoding="utf-8") as f:
    f.write(json.dumps({
        "section": sec,
        "cmd_id": cid,
        "command": cstr,
        "exit_code": int(sc),
        "elapsed_ms": int(em),
    }) + "\n")
PY
    fi
    if [ "$status_code" -ne 0 ]; then
        echo "ERROR: Command failed [$sec $cmd_id] exit=$status_code"
        return "$status_code"
    fi
}

record_section_pass() {
    local sec="$1"
    local label="$2"
    python3 - "$SECTIONS_FILE" "$sec" "$label" <<'PY'
from __future__ import annotations
import json, sys
with open(sys.argv[1], "a", encoding="utf-8") as f:
    f.write(json.dumps({"section": sys.argv[2], "label": sys.argv[3], "status": "PASS"}) + "\n")
PY
}

echo "=== JEV Suite v2.0 Phase 2A.6 Checkpoint F Verification Gate ==="
echo "timestamp_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "git_head_sha: $(git rev-parse HEAD)"
echo "git_tree_sha: $(git rev-parse HEAD^{tree})"
echo "JEV_REQUIRE_EXTERNAL_FIXTURES: $JEV_REQUIRE_EXTERNAL_FIXTURES"
echo "rustc: $(rustc --version)"
echo "cargo: $(cargo --version)"
echo "clippy: $(cargo clippy --version)"
echo "cargo_deny: $(cargo deny --version)"
echo ""

# Early fail-closed external archive checks if explicitly bound via CLI/env
if [ -n "$WS5_ZIP" ]; then
    run_step "0/13" "PREBIND_WS5_ZIP" "python3 -c '
import hashlib, pathlib, sys
p = pathlib.Path(sys.argv[1])
if not p.is_file():
    print(f\"ERROR: missing --ws5-zip: {p}\", file=sys.stderr); sys.exit(1)
got = hashlib.sha256(p.read_bytes()).hexdigest()
exp = \"e2f878f1fe6653950943ba0f9912ef14b3b980eebb324ea14898ced2dbfa6f8a\"
if got != exp:
    print(f\"ERROR: WS5 zip sha256 mismatch: {got} != {exp}\", file=sys.stderr); sys.exit(1)
print(f\"WS5_ZIP_SHA256_OK: {got}\")
' \"$WS5_ZIP\""
fi
if [ -n "$MEM01_ZIP" ]; then
    run_step "0/13" "PREBIND_MEM01_ZIP" "python3 -c '
import hashlib, pathlib, sys
p = pathlib.Path(sys.argv[1])
if not p.is_file():
    print(f\"ERROR: missing --mem01-zip: {p}\", file=sys.stderr); sys.exit(1)
got = hashlib.sha256(p.read_bytes()).hexdigest()
exp = \"381dc92fdbf64cbd30705c35f11ad337546b930f6e2d9ba8ac48371e85c398d6\"
if got != exp:
    print(f\"ERROR: MEM01 zip sha256 mismatch: {got} != {exp}\", file=sys.stderr); sys.exit(1)
print(f\"MEM01_ZIP_SHA256_OK: {got}\")
' \"$MEM01_ZIP\""
fi

echo "--- [1/13] Annotated Historical Git Tag & Source Lineage Verification (Read-Only) ---"
run_step "1/13" "S01_TAGS_AND_LINEAGE" "python3 - <<'PY'
from __future__ import annotations
import subprocess, sys

expected_tags = [
    ('v2.0-phase2a1-accepted', '401474af8b8bfb7840fa60da52ecc0f6dab62517', '9c06a2ff3e6e8c3a7bd21243793dabc32bb1471f', '63940c15474b02f06a39d06de0e6ad28d260da34'),
    ('v2.0-phase2a2-accepted', 'a67dd64192e0c761edf09ac321a9a62364956380', '611048678f966fdbcd0aeffba066e88b0a6091db', '919fae9b1fad2e395eec29b2e11e62ac68e2acfb'),
    ('v2.0-phase2a3-accepted', 'b38eee8eab5f32e6f7662eab56f014d36401a3b1', '92c0855731a88977079642dd24bea952c62c09a5', '5454f0da933513a4a074a323eded50ce951283fc'),
    ('v2.0-phase2a4-accepted', '020f2bf4f51459b732acfc45d5f028671b3d73e9', '84d40823c0f371eb79ea1dd521e2165904ff86c0', '02e479258809435dcf5836e3c01ff9229f4d0cdf'),
    ('v2.0-phase2a5-accepted', 'b10ee4a1b6e45cb15f197aea5f7de944fc818dd9', '009bca3c5253bde86a0b62bda35f98b828e3a55c', 'd0a7b21894c859fa21e8644f51e4a9e4475e1ec8'),
]

for tag, exp_obj, exp_commit, exp_evidence in expected_tags:
    obj_type = subprocess.check_output(['git', 'cat-file', '-t', f'refs/tags/{tag}'], text=True).strip()
    if obj_type != 'tag':
        print(f'ERROR: {tag} is {obj_type}, expected annotated tag', file=sys.stderr)
        sys.exit(1)
    obj_sha = subprocess.check_output(['git', 'rev-parse', f'refs/tags/{tag}'], text=True).strip()
    peeled = subprocess.check_output(['git', 'rev-parse', f'{tag}^{{commit}}'], text=True).strip()
    body = subprocess.check_output(['git', 'cat-file', '-p', obj_sha], text=True)
    if obj_sha != exp_obj or peeled != exp_commit or exp_evidence not in body:
        print(f'ERROR: {tag} mismatch: obj={obj_sha} peeled={peeled}', file=sys.stderr)
        sys.exit(1)
    print(f'TAG_OK: {tag} obj={obj_sha} peeled={peeled} evidence={exp_evidence}')

cand_sha = 'f4d41bce23c755d03cedcf1a99bb2b803594c19d'
cand_tree = '64a0180a11f9b2741fa3860dccf73386dd4bb3aa'
subprocess.check_call(['git', 'merge-base', '--is-ancestor', cand_sha, 'HEAD'])
actual_cand_tree = subprocess.check_output(['git', 'rev-parse', f'{cand_sha}^{{tree}}'], text=True).strip()
if actual_cand_tree != cand_tree:
    print(f'ERROR: candidate tree mismatch {actual_cand_tree} != {cand_tree}', file=sys.stderr)
    sys.exit(1)
tag2a6 = subprocess.run(['git', 'rev-parse', '--verify', 'refs/tags/v2.0-phase2a6-accepted'], capture_output=True, text=True)
print(f'SOURCE_CANDIDATE_OK: {cand_sha} tree={actual_cand_tree} | v2.0-phase2a6-accepted_present={tag2a6.returncode == 0}')
PY"
record_section_pass "1/13" "Annotated tags and source lineage"

echo ""
echo "--- [2/13] Workspace, Tier 1A & 5 Isolated-Feature Test Matrix (P2A6-T40, P2A6-T42, D2 C01/C02/C03/C07..C11) ---"
run_step "2/13" "C01_WORKSPACE_TESTS" "cargo test --offline --workspace --tests"
run_step "2/13" "C02_JEV_GRAPH_TIER1A_TESTS" "cargo test --offline -p jev-graph --features tier1a-langs --tests"
run_step "2/13" "C03_JEV_STORAGE_TESTS" "cargo test --offline -p jev-storage"
run_step "2/13" "C07_NO_DEFAULT_FEATURES_LIB" "cargo test --offline -p jev-graph --lib --no-default-features"
run_step "2/13" "C08_LANG_PYTHON_LIB" "cargo test --offline -p jev-graph --lib --no-default-features --features lang-python"
run_step "2/13" "C09_LANG_TYPESCRIPT_LIB" "cargo test --offline -p jev-graph --lib --no-default-features --features lang-typescript"
run_step "2/13" "C10_LANG_JAVASCRIPT_LIB" "cargo test --offline -p jev-graph --lib --no-default-features --features lang-javascript"
run_step "2/13" "C11_LANG_RUST_LIB" "cargo test --offline -p jev-graph --lib --no-default-features --features lang-rust"
record_section_pass "2/13" "Workspace and isolated feature tests"

echo ""
echo "--- [3/13] Strict Clippy, Accepted D2 Isolated Library Checks & Single-Feature Compilation ---"
run_step "3/13" "C04_CLIPPY_WORKSPACE" "cargo clippy --offline --workspace --all-targets -- -D warnings"
run_step "3/13" "C05_CLIPPY_TIER1A" "cargo clippy --offline -p jev-graph --all-targets --features tier1a-langs -- -D warnings"
run_step "3/13" "C12_CLIPPY_NO_DEFAULT_LIB" "cargo clippy --offline -p jev-graph --lib --no-default-features -- -D warnings"
run_step "3/13" "C13_CLIPPY_PYTHON_LIB" "cargo clippy --offline -p jev-graph --lib --no-default-features --features lang-python -- -D warnings"
run_step "3/13" "C14_CLIPPY_TS_LIB" "cargo clippy --offline -p jev-graph --lib --no-default-features --features lang-typescript -- -D warnings"
run_step "3/13" "C15_CLIPPY_JS_LIB" "cargo clippy --offline -p jev-graph --lib --no-default-features --features lang-javascript -- -D warnings"
run_step "3/13" "C16_CLIPPY_RUST_LIB" "cargo clippy --offline -p jev-graph --lib --no-default-features --features lang-rust -- -D warnings"
run_step "3/13" "C18_CLIPPY_PYTHON_LIB_TESTS" "cargo clippy --offline -p jev-graph --lib --tests --no-default-features --features lang-python -- -D warnings"
run_step "3/13" "C24_CHECK_PYTHON" "cargo check --offline -p jev-graph --no-default-features --features lang-python"
run_step "3/13" "C25_CHECK_TS" "cargo check --offline -p jev-graph --no-default-features --features lang-typescript"
run_step "3/13" "C26_CHECK_JS" "cargo check --offline -p jev-graph --no-default-features --features lang-javascript"
run_step "3/13" "C27_CHECK_RUST" "cargo check --offline -p jev-graph --no-default-features --features lang-rust"
echo "D2_DIAGNOSTIC_NOTE: Accepted unsupported-target diagnostics C17, C19..C23 are non-mandatory boundary diagnostics documented in WS4-D2."
record_section_pass "3/13" "Strict Clippy and single-feature checks"

echo ""
echo "--- [4/13] ADR-004 & Dependency Boundary Audit (P2A6-T41, D2 C06d) ---"
run_step "4/13" "C06D_ADR004_BOUNDARIES" "python3 - <<'PY'
from __future__ import annotations
import json, re, subprocess, sys

for crate in ('jev-symbol', 'jev-memory', 'jev-anchor', 'jev-hooks'):
    tree = subprocess.check_output(['cargo', 'tree', '--offline', '-p', crate], text=True)
    if re.search(r'tree-sitter|rkyv', tree):
        print(f'ERROR: {crate} must not depend on tree-sitter or rkyv', file=sys.stderr)
        sys.exit(1)

meta = json.loads(subprocess.check_output(['cargo', 'metadata', '--offline', '--format-version', '1'], text=True))
resolve_nodes = {n['id']: n for n in meta['resolve']['nodes']}
pkg_by_id = {p['id']: p for p in meta['packages']}
memmap2_ids = {p['id'] for p in meta['packages'] if p['name'] == 'memmap2'}
rusqlite_ids = {p['id'] for p in meta['packages'] if p['name'] == 'rusqlite'}

actual_memmap2 = set()
jev_graph_direct_rusqlite = False
for nid, node in resolve_nodes.items():
    pname = pkg_by_id[nid]['name']
    for dep in node.get('deps', []):
        if dep['pkg'] in memmap2_ids:
            actual_memmap2.add(pname)
        if pname == 'jev-graph' and dep['pkg'] in rusqlite_ids:
            jev_graph_direct_rusqlite = True

if jev_graph_direct_rusqlite:
    print('ERROR: jev-graph must not depend directly on rusqlite', file=sys.stderr)
    sys.exit(1)
unexpected = actual_memmap2 - {'jev-graph', 'gix-ref'}
if unexpected:
    print(f'ERROR: Unexpected direct dependents of memmap2: {sorted(unexpected)}', file=sys.stderr)
    sys.exit(1)
ts_versions = sorted({p['version'] for p in meta['packages'] if p['name'] == 'tree-sitter'})
if len(ts_versions) != 1:
    print(f'ERROR: Expected single tree-sitter version, found {ts_versions}', file=sys.stderr)
    sys.exit(1)
print(f'ADR004_BOUNDARIES_CLEAN: memmap2={sorted(actual_memmap2)} | tree-sitter={ts_versions} | jev-graph_rusqlite=False')
PY"
record_section_pass "4/13" "ADR-004 dependency boundaries"

echo ""
echo "--- [5/13] Online & Offline jev-cli Release Builds (P2A6-T41, D2 C06a/C06b) ---"
run_step "5/13" "C06A_RELEASE_BUILD_DEFAULT" "cargo build --offline --release -p jev-cli"
run_step "5/13" "C06B_RELEASE_BUILD_OFFLINE_FEATURES" "cargo build --offline --release -p jev-cli --no-default-features --features tier1a-langs,tier1b-langs"
record_section_pass "5/13" "Online and offline jev-cli release builds"

echo ""
echo "--- [6/13] Zero-Network jev-offline Tree Audit (P2A6-T41, D2 C06c) ---"
run_step "6/13" "C06C_ZERO_NETWORK_TREE" "python3 - <<'PY'
from __future__ import annotations
import re, subprocess, sys

tree = subprocess.check_output(
    ['cargo', 'tree', '--offline', '-p', 'jev-cli', '--no-default-features', '--features', 'tier1a-langs,tier1b-langs'],
    text=True,
)
forbidden = re.findall(r'jev-client|reqwest|hyper|rustls|tokio|curl|gix-transport|gix-protocol', tree)
if forbidden:
    print(f'ERROR: Forbidden network crates in jev-offline: {sorted(set(forbidden))}', file=sys.stderr)
    sys.exit(1)
for g in ('tree-sitter-python', 'tree-sitter-typescript', 'tree-sitter-javascript', 'tree-sitter-rust'):
    if g not in tree:
        print(f'ERROR: Missing Tier 1A grammar {g} in jev-offline', file=sys.stderr)
        sys.exit(1)
print('OFFLINE_TREE_CLEAN: zero network crates, all 4 Tier 1A grammars present')
PY"
record_section_pass "6/13" "Zero-network jev-offline tree audit"

echo ""
echo "--- [7/13] License, Ban, Source & External Wildcard/Git Dependency Guard (P2A6-T41) ---"
run_step "7/13" "S07_CARGO_DENY_OFFLINE" "cargo deny --offline check licenses bans sources"
run_step "7/13" "S07_WILDCARD_GIT_GUARD" "python3 - <<'PY'
from __future__ import annotations
import json, pathlib, subprocess, sys

meta = json.loads(subprocess.check_output(['cargo', 'metadata', '--offline', '--format-version', '1'], text=True))
ws_root = pathlib.Path(meta['workspace_root']).resolve()
ws_members = set(meta['workspace_members'])
bad = []
for pkg in meta['packages']:
    src_pkg = pkg.get('source')
    if src_pkg and src_pkg.startswith('git+'):
        bad.append((pkg['name'], '<resolved>', '', src_pkg))
    if pkg['id'] not in ws_members:
        continue
    for dep in pkg.get('dependencies', []):
        req = dep.get('req', '')
        src = dep.get('source')
        path = dep.get('path')
        if dep['name'].startswith('jev-'):
            if src is not None or path is None or not pathlib.Path(path).resolve().is_relative_to(ws_root):
                bad.append((pkg['name'], dep['name'], req, str(path or src)))
        if src is not None and (req == '*' or req == ''):
            bad.append((pkg['name'], dep['name'], req, src))
        if path is not None:
            p = pathlib.Path(path).resolve()
            if not p.is_relative_to(ws_root):
                bad.append((pkg['name'], dep['name'], req, str(p)))
        if src and src.startswith('git+'):
            bad.append((pkg['name'], dep['name'], req, src))
if bad:
    print(f'ERROR: Disallowed external wildcard/git/out-of-tree dependencies: {bad}', file=sys.stderr)
    sys.exit(1)
print('EXTERNAL_DEP_WILDCARD_GUARD_CLEAN')
PY"
record_section_pass "7/13" "cargo-deny and dependency guards"

echo ""
echo "--- [8/13] Docs Snapshot, Owner Doc, v1.3.3 6-Script Manifest & Protected-Scope Audit (P2A6-T42) ---"
run_step "8/13" "S08_DOCS_SNAPSHOT" "(cd \"$ROOT_DIR/docs\" && shasum -a 256 -c docs_snapshot_manifest.sha256)"
run_step "8/13" "S08_OWNER_DOC_AND_V133_AND_SCOPE" "python3 - <<'PY'
from __future__ import annotations
import hashlib, pathlib, subprocess, sys

root = pathlib.Path('.').resolve()
owner_doc = root / 'docs/JEV_Cognitive_Harness_Architecture_Consensus_2026-11-27.md'
owner_sha = hashlib.sha256(owner_doc.read_bytes()).hexdigest()
exp_owner = '69fcf0488125ea303e87b7fea60992df3d7f4a9b11b618dd632f55eb1b307535'
if owner_sha != exp_owner:
    print(f'ERROR: Owner doc sha256 mismatch: {owner_sha} != {exp_owner}', file=sys.stderr)
    sys.exit(1)
print(f'OWNER_DOC_SHA256_OK: {owner_sha}')

ext_scripts_dir = root.parent / 'jev-suite-installer/scripts'
if not ext_scripts_dir.is_dir():
    print(f'ERROR: missing external scripts dir: {ext_scripts_dir}', file=sys.stderr)
    sys.exit(1)

expected_scripts = {}
for line in (root / 'tests/baseline_v1_3_3_manifest.sha256').read_text(encoding='utf-8').splitlines():
    parts = line.strip().split()
    if len(parts) == 2 and parts[1].startswith('scripts/'):
        expected_scripts[parts[1].split('/', 1)[1]] = parts[0]

actual_files = sorted(p.name for p in ext_scripts_dir.iterdir() if p.is_file())
if actual_files != sorted(expected_scripts):
    print(f'ERROR: v1.3.3 scripts membership mismatch: actual={actual_files} expected={sorted(expected_scripts)}', file=sys.stderr)
    sys.exit(1)
for name, exp_h in sorted(expected_scripts.items()):
    got_h = hashlib.sha256((ext_scripts_dir / name).read_bytes()).hexdigest()
    if got_h != exp_h:
        print(f'ERROR: v1.3.3 script {name} sha256 mismatch: {got_h} != {exp_h}', file=sys.stderr)
        sys.exit(1)
print(f'V133_6_SCRIPTS_VERIFIED: {actual_files}')

base_2a5_ev = 'd0a7b21894c859fa21e8644f51e4a9e4475e1ec8'
changed = subprocess.check_output(['git', 'diff', '--name-only', f'{base_2a5_ev}..HEAD'], text=True).splitlines()
protected_prefixes = (
    'crates/jev-core/', 'crates/jev-symbol/', 'crates/jev-judgment/',
    'crates/jev-client/', 'crates/jev-locate/', 'crates/jev-memory/',
    'crates/jev-anchor/', 'crates/jev-hooks/', 'crates/jev-cli/',
    'tests/golden_fixtures/sample_repos/',
    'tests/golden_fixtures/graphify_0_9_112/',
    'tests/golden_fixtures/mutations/',
    'tests/golden_fixtures/phase2a5/',
)
protected_exact = {
    'deny.toml',
    'tests/baseline_v1_3_3_manifest.sha256',
    'benchmarks/differential/normalize_and_compare.py',
    'benchmarks/phase2a5_multilang_results.json',
    'crates/jev-graph/src/scanner.rs',
    'crates/jev-graph/src/unified.rs',
    'crates/jev-graph/tests/python_ast_v2.rs',
    'crates/jev-graph/tests/graph_ir_cross_file.rs',
    'crates/jev-graph/tests/csr_generation_publication.rs',
    'crates/jev-storage/src/state_db.rs',
    'scripts/run_phase1_verification_gate.sh',
    'scripts/run_phase2a1_gate.sh',
    'scripts/run_phase2a2_gate.sh',
    'scripts/run_phase2a3_gate.sh',
    'scripts/run_phase2a4_gate.sh',
    'scripts/run_phase2a5_gate.sh',
}
for line in (root / 'docs/docs_snapshot_manifest.sha256').read_text(encoding='utf-8').splitlines():
    parts = line.strip().split()
    if len(parts) == 2:
        protected_exact.add(f'docs/{parts[1]}')
for p in (root / 'tests/verification').glob('phase[12]a*'):
    protected_exact.add(f'tests/verification/{p.name}')
protected_exact.update({'tests/verification/phase1_gate_log.txt', 'tests/verification/phase1_verification_report.md'})

violations = [f for f in changed if f.startswith(protected_prefixes) or f in protected_exact]
if violations:
    print(f'ERROR: Protected files modified since {base_2a5_ev}: {violations}', file=sys.stderr)
    sys.exit(1)

cand_sha = 'f4d41bce23c755d03cedcf1a99bb2b803594c19d'
allowed_ckpt_f = {
    'benchmarks/differential/evaluate_tier1a_parity.py', # Option A W7 closure (presentation/pagination/bounded errors only)
    'scripts/run_phase2a6_gate.sh',
    'tests/verification/phase2a6_gate_log.txt',
    'tests/verification/phase2a6_verification_report.md',
    'tests/verification/phase2a6_parity_report.md',
    'benchmarks/phase2a6_results.json',
}
cand_changed = subprocess.check_output(['git', 'diff', '--name-only', f'{cand_sha}..HEAD'], text=True).splitlines()
bad_cand = [f for f in cand_changed if f not in allowed_ckpt_f]
if bad_cand:
    print(f'ERROR: Unauthorized changes since candidate {cand_sha}: {bad_cand}', file=sys.stderr)
    sys.exit(1)

allowed_dirty = {
    'tests/verification/phase2a6_gate_log.txt',
    'tests/verification/phase2a6_verification_report.md',
    'tests/verification/phase2a6_parity_report.md',
    'benchmarks/phase2a6_results.json',
}
porcelain = subprocess.check_output(['git', 'status', '--porcelain'], text=True).splitlines()
bad_dirty = []
for row in porcelain:
    path = row[3:].strip()
    if path not in allowed_dirty:
        bad_dirty.append(row)
if bad_dirty:
    print(f'ERROR: Unexpected dirty/untracked files: {bad_dirty}', file=sys.stderr)
    sys.exit(1)

print(f'PROTECTED_SCOPE_CLEAN: {len(changed)} files audited vs {base_2a5_ev}; {len(cand_changed)} Checkpoint F files vs {cand_sha}')
PY"
record_section_pass "8/13" "Docs, v1.3.3 scripts, and protected scope"

echo ""
echo "--- [9/13] Prior Phase 2A.1-2A.5 Regression Suites (P2A6-T42) ---"
run_step "9/13" "S09_PHASE2A1_TO_2A5_REGRESSIONS" "cargo test --offline -p jev-graph --features tier1a-langs --test python_ast_v2 --test graph_ir_cross_file --test csr_generation_publication --test phase2a5_multilang"
record_section_pass "9/13" "Prior Phase 2A.1-2A.5 regressions"

echo ""
echo "--- [10/13] Phase 2A.6 Security, Incremental Cache & Leiden Suites ---"
run_step "10/13" "S10_IR_CACHE_SECURITY" "cargo test --offline -p jev-storage --test phase2a6_ir_cache_security"
run_step "10/13" "S10_INCREMENTAL_CACHE_LEIDEN" "cargo test --offline -p jev-graph --features tier1a-langs --test phase2a6_incremental_cache_leiden"
record_section_pass "10/13" "Phase 2A.6 security, cache, and Leiden suites"

echo ""
echo "--- [11/13] Dual-Track Parity & Comparator Integrity (INV-2A6-W6-01, P2A6-T30..T35) ---"
run_step "11/13" "S11_COMPARATOR_SELF_TEST" "python3 benchmarks/differential/evaluate_tier1a_parity.py --self-test"
run_step "11/13" "S11_PHASE2A6_PARITY_SUITE" "JEV_PARITY_OUT_DIR=\"$PARITY_OUT_DIR\" cargo test --offline -p jev-graph --features tier1a-langs --test phase2a6_parity"
run_step "11/13" "S11_VERIFY_PARITY_OUTPUTS" "python3 - <<'PY'
from __future__ import annotations
import pathlib, sys

out_dir = pathlib.Path('$PARITY_OUT_DIR')
expected = [
    'track2_py_service.json',
    'track2_ts_workspace.json',
    'track2_js_workspace.json',
    'track2_rust_workspace.json',
    'track2_polyglot_workspace.json',
    'track1_python_auth.json',
    'track1_ts_service.json',
    'track1_rust_mini.json',
    'track1_phase2a6_py_service.json',
    'track1_phase2a6_ts_workspace.json',
    'track1_phase2a6_js_workspace.json',
    'track1_phase2a6_rust_workspace.json',
    'track1_phase2a6_polyglot_workspace.json',
    'track1_jev_suite_v133_scripts.json',
]
missing = [name for name in expected if not (out_dir / name).is_file()]
if missing:
    print(f'ERROR: Missing parity JSON outputs: {missing}', file=sys.stderr)
    sys.exit(1)
print(f'PARITY_OUTPUTS_VERIFIED: {len(expected)} reports in {out_dir}')
PY"
record_section_pass "11/13" "Dual-track parity and comparator"

echo ""
echo "--- [12/13] W7 Hard Output-Byte, Pagination, Full-Record & Error-Handling Contract (P2A6-T43..T45) ---"
run_step "12/13" "S12_W7_CONTRACT_CHECKS" "python3 - <<'PY'
from __future__ import annotations
import json, pathlib, subprocess, sys, tempfile

script = pathlib.Path('benchmarks/differential/evaluate_tier1a_parity.py')
ledger_path = pathlib.Path('$PARITY_OUT_DIR/track1_jev_suite_v133_scripts.json')

def check_page(res: subprocess.CompletedProcess[bytes], label: str) -> dict:
    assert res.returncode == 0, f'{label}: exit={res.returncode}'
    assert len(res.stderr) == 0, f'{label}: unexpected stderr={len(res.stderr)}B'
    total = len(res.stdout) + len(res.stderr)
    assert total <= 4096, f'{label}: stdout+stderr={total} > 4096'
    page = json.loads(res.stdout.decode('utf-8'))
    for idx, it in enumerate(page.get('items', [])):
        rec_b = len(json.dumps(it, separators=(',', ':')).encode('utf-8'))
        assert rec_b <= 1024, f'{label}[{idx}]: full serialized record={rec_b} > 1024'
    return page

# 1. Self-test bounded output + null host_measured_tokens
res_st = subprocess.run(['python3', str(script), '--self-test'], capture_output=True, check=True)
assert len(res_st.stdout) + len(res_st.stderr) <= 4096, 'self-test exceeded 4096 bytes'
st_json = json.loads(res_st.stdout.decode('utf-8'))
assert st_json['verdict'] == 'PASS'
assert st_json['checks_passed'] == 15
assert st_json['ws1_checks_passed'] == 10
assert st_json['host_measured_tokens'] is None
assert st_json['output_bytes'] == len(res_st.stdout.strip())

# 2. Live ledger default, max clamp (999 -> 50), and complete forward-progress traversal
p1 = check_page(
    subprocess.run(['python3', str(script), '--expand-deviations', '--ledger', str(ledger_path), '--offset', '0', '--limit', '20'], capture_output=True),
    'live_default_20',
)
assert p1['offset'] == 0 and p1['limit'] == 20
assert p1['next_offset'] == len(p1['items'])
assert p1['remaining_items'] == p1['omitted_count']

pmax = check_page(
    subprocess.run(['python3', str(script), '--expand-deviations', '--ledger', str(ledger_path), '--offset', '0', '--limit', '999'], capture_output=True),
    'live_clamp_999',
)
assert pmax['limit'] == 50

live_total = len(json.loads(ledger_path.read_text(encoding='utf-8')).get('deviation_ledger', []))
off, seen = 0, 0
while off < live_total:
    pg = check_page(
        subprocess.run(['python3', str(script), '--expand-deviations', '--ledger', str(ledger_path), '--offset', str(off), '--limit', '20'], capture_output=True),
        f'live_walk_{off}',
    )
    assert pg['next_offset'] == off + len(pg['items']) and len(pg['items']) > 0
    seen += len(pg['items'])
    off = pg['next_offset']
assert seen == live_total

# 3. Synthetic full-record & first-record probes (item, evidence, multi-field, escaping, empty/terminal)
with tempfile.TemporaryDirectory() as td:
    td_p = pathlib.Path(td)
    cases = [
        ('gate_2500_item', [{'item': 'Z' * 2500, 'corpus': 'w7_probe', 'status': 'EXTRA'} for _ in range(5)], 5),
        ('realistic_2500_item', [{'corpus': 'phase2a6_polyglot_workspace', 'track': 'track1b', 'kind': 'edge', 'relation': 'imports_from', 'item': 'Z' * 2500, 'status': 'EXTRA_IN_JEV', 'adjudication': 'UNREVIEWED_CANDIDATE_EXTRA', 'rule_id': 'R2_METHOD_AND_MODULE_RECONSTRUCTION', 'evidence': 'ts/client.ts:L42'}], 1),
        ('oversized_5000_evidence', [{'corpus': 'c', 'item': 'short', 'evidence': 'E' * 5000, 'status': 'EXTRA'}], 1),
        ('multi_field_unicode_escape', [{'corpus': 'c', 'status': 'EXTRA', 'item': '\"\\\\\\n🚀' * 300, 'evidence': '\"\\\\' * 1500, 'extra': 'Q' * 2000} for _ in range(3)], 3),
    ]
    for cname, items, exp_n in cases:
        lp = td_p / f'{cname}.json'
        lp.write_text(json.dumps({'deviation_ledger': items}), encoding='utf-8')
        o, s = 0, 0
        while o < exp_n:
            pg = check_page(
                subprocess.run(['python3', str(script), '--expand-deviations', '--ledger', str(lp), '--offset', str(o), '--limit', '20'], capture_output=True),
                f'{cname}_{o}',
            )
            assert len(pg['items']) > 0 and pg['items'][0]['record_truncated'] is True
            s += len(pg['items'])
            o = pg['next_offset']
        assert s == exp_n

    empty_lp = td_p / 'empty.json'
    empty_lp.write_text(json.dumps({'deviation_ledger': []}), encoding='utf-8')
    pe = check_page(subprocess.run(['python3', str(script), '--expand-deviations', '--ledger', str(empty_lp)], capture_output=True), 'empty')
    assert pe['items'] == [] and pe['next_offset'] == 0 and pe['remaining_items'] == 0
    pt = check_page(subprocess.run(['python3', str(script), '--expand-deviations', '--ledger', str(ledger_path), '--offset', '999', '--limit', '20'], capture_output=True), 'terminal_past_end')
    assert pt['items'] == [] and pt['next_offset'] == 999 and pt['remaining_items'] == 0

    bad_lp = td_p / 'malformed.json'
    bad_lp.write_text('{not valid json', encoding='utf-8')
    for err_label, cmd in [
        ('missing_ledger', ['python3', str(script), '--expand-deviations', '--ledger', str(td_p / 'missing.json')]),
        ('malformed_json', ['python3', str(script), '--expand-deviations', '--ledger', str(bad_lp)]),
        ('invalid_cli_flag', ['python3', str(script), '--nonexistent-w7-flag']),
        ('oversized_2100d_offset', ['python3', str(script), '--expand-deviations', '--ledger', str(empty_lp), '--offset', '1' + '0' * 2099]),
        ('negative_offset', ['python3', str(script), '--expand-deviations', '--ledger', str(empty_lp), '--offset', '-1']),
    ]:
        er = subprocess.run(cmd, capture_output=True)
        assert er.returncode != 0, f'{err_label} unexpectedly exited 0'
        assert len(er.stderr) == 0, f'{err_label} emitted stderr'
        assert len(er.stdout) + len(er.stderr) <= 4096, f'{err_label} exceeded 4096B'
        ej = json.loads(er.stdout.decode('utf-8'))
        assert ej['verdict'] == 'ERROR' and ej['host_measured_tokens'] is None

print('W7_OUTPUT_AND_PAGINATION_VERIFIED')
PY"
record_section_pass "12/13" "W7 byte bounds and pagination"

echo ""
echo "--- [13/13] Immutable WS5 Evidence, benchmarks/phase2a6_results.json & Owner Dispositions Audit ---"
run_step "13/13" "S13_WS5_AND_DISPOSITIONS_AUDIT" "python3 - <<'PY'
from __future__ import annotations
import hashlib, json, math, pathlib, sys, zipfile

p = pathlib.Path('benchmarks/phase2a6_results.json')
if not p.is_file():
    print('ERROR: missing benchmarks/phase2a6_results.json', file=sys.stderr)
    sys.exit(1)

doc = json.loads(p.read_text(encoding='utf-8'))
assert doc['code_sha'] == 'f4d41bce23c755d03cedcf1a99bb2b803594c19d'
assert doc['code_tree_sha'] == '64a0180a11f9b2741fa3860dccf73386dd4bb3aa'
assert doc['baseline_code_sha'] == '009bca3c5253bde86a0b62bda35f98b828e3a55c'
assert doc['baseline_code_tree_sha'] == '84b217cabfc73ae8a7a5cd12c599b6c4cbe236c7'

prov = doc['immutable_ws5_provenance']
assert prov['ws5_evidence_zip_sha256'] == 'e2f878f1fe6653950943ba0f9912ef14b3b980eebb324ea14898ced2dbfa6f8a'
assert prov['ws5_rerun_performed'] is False
assert doc['protocol']['host_measured_tokens'] is None

raw_res = doc['raw_experimental_results']
assert raw_res['verdict'] == 'VALID_EVIDENCE_GATE_FAIL'
assert raw_res['top_level_gates_passed'] == 8 and raw_res['top_level_gates_total'] == 11
assert raw_res['subgates_passed'] == 27 and raw_res['subgates_total'] == 31
ng = raw_res['numeric_gates']
assert ng['M02']['passed'] is False
assert ng['M04']['M04a_ts']['passed'] is False
assert ng['M11']['per_corpus']['python_auth']['passed'] is False
assert ng['M11']['per_corpus']['synthetic_150_polyglot']['passed'] is False

def verify_samples(obj: object, ctx: str = 'root') -> int:
    count = 0
    if isinstance(obj, dict):
        if 'stats_ns' in obj and ('raw_per_iter_samples_ns' in obj or 'raw_samples_ns' in obj):
            arr = obj.get('raw_per_iter_samples_ns') or obj.get('raw_samples_ns')
            assert isinstance(arr, list) and len(arr) == 20, f'{ctx}: expected 20 samples, got {len(arr)}'
            s = sorted(arr)
            n = len(s)
            st = obj['stats_ns']
            med = (s[n // 2 - 1] + s[n // 2]) / 2.0
            p95 = float(s[min(n - 1, max(0, math.ceil(0.95 * n) - 1))])
            assert st['runs'] == n == 20, f'{ctx} runs mismatch'
            assert st['min_ns'] == float(s[0]), f'{ctx} min_ns mismatch'
            assert st['max_ns'] == float(s[-1]), f'{ctx} max_ns mismatch'
            assert st['median_ns'] == med, f'{ctx} median_ns mismatch'
            assert st['p95_ns'] == p95, f'{ctx} p95_ns mismatch'
            count += 1
        for k, v in obj.items():
            count += verify_samples(v, f'{ctx}.{k}')
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            count += verify_samples(v, f'{ctx}[{i}]')
    return count

n_dists = (
    verify_samples(doc['corpora'], 'corpora')
    + verify_samples(doc['w1_incremental'], 'w1_incremental')
    + verify_samples(doc['w2_persistent_cache'], 'w2_persistent_cache')
    + verify_samples(doc['matched_baseline']['corpora'], 'matched_baseline.corpora')
)
assert n_dists == 157, f'Expected 157 raw distributions (cand+base+w1+w2), got {n_dists}'

od = doc['owner_dispositions']
assert od['performance']['disposition'] == 'PERFORMANCE_ACCEPTED_WITH_EXPLICIT_EXCEPTIONS'
assert len(od['performance']['approved_exceptions']) == 4
assert od['mem01']['disposition'] == 'MEM01_RISK_ACCEPTED_DEFERRED_REMEDIATION'
assert od['mem01']['mem01_evidence_zip_sha256'] == '381dc92fdbf64cbd30705c35f11ad337546b930f6e2d9ba8ac48371e85c398d6'
assert od['mem01']['arm_b_corrected_iqr']['max_cas_retries_iqr'] == 3.0
assert od['mem01']['arm_b_corrected_iqr']['total_cas_retries_iqr'] == 22.0

ws5_zip = '$WS5_ZIP'
if ws5_zip:
    zp = pathlib.Path(ws5_zip)
    assert hashlib.sha256(zp.read_bytes()).hexdigest() == 'e2f878f1fe6653950943ba0f9912ef14b3b980eebb324ea14898ced2dbfa6f8a'
    with zipfile.ZipFile(zp) as z:
        assert hashlib.sha256(z.read('evidence_ws5_final_acceptance/raw/ws5_results_candidate.json')).hexdigest() == prov['ws5_results_candidate_sha256']
        assert hashlib.sha256(z.read('evidence_ws5_final_acceptance/raw/ws5_results_baseline.json')).hexdigest() == prov['ws5_results_baseline_sha256']

mem01_zip = '$MEM01_ZIP'
if mem01_zip:
    mp = pathlib.Path(mem01_zip)
    assert hashlib.sha256(mp.read_bytes()).hexdigest() == '381dc92fdbf64cbd30705c35f11ad337546b930f6e2d9ba8ac48371e85c398d6'

print(f'WS5_RESULTS_AND_DISPOSITIONS_VERIFIED: {n_dists} raw distributions reconciled')
PY"
record_section_pass "13/13" "Immutable WS5 results and Owner dispositions"

echo ""
echo "=== ALL 13 PHASE 2A.6 CHECKPOINT F VERIFICATION GATES PASSED ==="
GATE_PASSED=1
