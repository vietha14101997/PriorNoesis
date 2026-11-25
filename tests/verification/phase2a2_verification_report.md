# Phase 2A.2 — Unified Symbol Resolver Verification Report

- **Verified Code Commit (`HEAD`):** `611048678f966fdbcd0aeffba066e88b0a6091db`
- **Verified Tree SHA (`HEAD^{tree}`):** `7baab49531a0b42cb8cff6912f38d9bd84114319`
- **Phase 2A.1 Acceptance Tag:** `v2.0-phase2a1-accepted` → `9c06a2ff3e6e8c3a7bd21243793dabc32bb1471f`
- **Toolchain:** `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0`, `clippy 0.1.100`, `tree-sitter 0.25.10`, `tree-sitter-python 0.25.0`
- **Full Gate Log:** [`phase2a2_gate_log.txt`](phase2a2_gate_log.txt) (produced by `bash scripts/run_phase2a2_gate.sh` with `JEV_REQUIRE_EXTERNAL_FIXTURES=1`)
- **Hot-Path Benchmark JSON:** [`../../benchmarks/phase2a2_hotpath_results.json`](../../benchmarks/phase2a2_hotpath_results.json)

---

## 1. AST-v2 Durable Version Baseline

- **Canonical Fingerprint Format:** `ast-v2:<lang>:<normalizer_ver>:<grammar_epoch>:<32hex>`
- **Python Durable Baseline (Phase 2A.1 / 2A.2):** `ast-v2:python:1:1:<32hex>`
  - `lang = "python"`
  - `AST_V2_NORMALIZER_VER = 1` (`crates/jev-graph/src/ast_v2.rs:L6`)
  - `PYTHON_GRAMMAR_EPOCH = 1` (`crates/jev-graph/src/ast_v2.rs:L7`, `tree-sitter 0.25.10`, `tree-sitter-python 0.25.0`)
- **Fail-Closed Compatibility Enforcement:** `AnchorResolver::is_ast_v2_compatible` (`ast_v2_metadata_compatible`) is enforced before durable writes/imports (`write_gate.rs`, `store.rs`, `maintenance.rs::import_shards_with_resolver`, `maintenance.rs::upgrade_legacy_anchors`, `migrate.rs`) and on reads/relocations (`unified.rs::verify_anchor_bytes`, `unified.rs::matches_relocation_candidate`).

---

## 2. Phase 2A.2 Hardening Closure Matrix (4/4 Findings)

| Finding | Root Fix & Invariant | File:Line | Acceptance Test |
|---|---|---|---|
| **`P0-MIG-2A2-01`** | Rebind journal records `anchor_id`, `last_state`, `canonical_key`, `signature_hash`, and `fp_v2_ast` (explicit JSON `null` vs string). Rollback distinguishes absent keys (legacy Phase 1 journal, left untouched) from explicit JSON `null` (restores SQL `NULL`) and string values, failing closed on invalid types. | `crates/jev-cli/src/migrate.rs:L260-L280, L375-L470, L1066-L1125` | `p2a2_h1_rebind_rollback_restores_null_nonnull_and_legacy_journal` |
| **`P0-ID-2A2-01`** | Tightened `SymbolKey::from_canonical_string` (rejects empty/whitespace/malformed `#`/`.` segments). Split `match_python_by_canonical_key` (strict `rel_path`, exact `container` including `None == None`, `kind`, non-contradictory `signature_hash`, zero fallback to `symbol_name`) from `match_python_by_hint` across `resolve`, `fingerprint`, `build_anchor_from_bytes`, `verify_anchor_bytes`, and `matches_relocation_candidate`. | `crates/jev-symbol/src/lib.rs:L39-L72`, `crates/jev-graph/src/unified.rs:L85-L590` | `p2a2_h2_strict_canonical_identity_transitions_mismatch_malformed_and_contradictory_sig` |
| **`P0-CAS-2A2-01`** | `upgrade_legacy_anchors` captures full verified anchor snapshot (`shard_id`, `file_path`, `symbol_name`, `fp_v1_legacy`, `canonical_key`, `signature_hash`, `fp_v2_ast`) and executes SQLite NULL-safe `IS` compare-and-update with `ms.store_key` + `ms.status = 'active'` check. Reports `skipped_stale_cas` and bumps `memory_store_revisions` only when `updated > 0`. | `crates/jev-memory/src/maintenance.rs:L45-L70, L460-L565` | `p2a2_h3_upgrade_legacy_anchors_row_level_cas_prevents_stale_overwrite` |
| **`VG-2A2-01`** | True CPython v1.3.3 `_python_symbol_fingerprint` (`jev-suite-installer/scripts/memory.py`) E2E test covering `sha1:` legacy migration (`--no-python-bridge` and default bridge ON), `upgrade-anchors` bridge disabled vs `--allow-python-bridge`, drift (`skipped_modified`), syntax error (`skipped_unavailable`), ordinal ambiguity (`skipped_ambiguous`), `AnchorId` + `fp_v1_legacy` preservation, post-upgrade AST-v2 invariance, and idempotency. | `crates/jev-cli/tests/phase2a2_unified_resolver.rs:L1525-L1912` | `p2a2_h4_cpython_v133_legacy_migration_and_upgrade_e2e` |

---

## 3. Architecture & ADR-004 Compliance

- **`jev-symbol` (`crates/jev-symbol/src/lib.rs`, `legacy_v1.rs`):**
  - `AnchorResolver` trait (`build_anchor_from_bytes`, `verify_anchor_bytes`, `is_ast_v2_compatible`, `matches_relocation_candidate`), `AnchorVerifyInput`, `ResolvedAnchorSpec`, `AnchorUpgrade`, `AnchorVerification`, `AstV2Meta`, strict `SymbolKey::from_canonical_string`, `SymbolKey::is_ordinal_sig_hash` / `has_ordinal_discriminator`.
  - `jev-symbol`, `jev-memory`, `jev-anchor`, and `jev-hooks` remain **100% free of `tree-sitter`** (`ADR004_BOUNDARIES_CLEAN`).
- **`jev-graph` (`crates/jev-graph/src/unified.rs`, `python.rs`, `lib.rs`):**
  - `UnifiedSymbolResolver` combining `PythonAstResolver` (`ast-v2` under `lang-python`) and `LegacyV1Resolver`, with a bounded 64-entry `(rel_path, blake3(source_bytes))` extraction cache.
  - Preserved `ResolutionMetadataCompleteness::ConservativeApproximate` unchanged for Phase 2A.3.
- **Consumers (`jev-memory`, `jev-anchor`, `jev-hooks`, `jev-cli`):**
  - Wired `&dyn AnchorResolver` across `write_gate`, `store`, `recall`, `distill`, `maintenance`, `jev-anchor::capsule`, `jev-hooks::prepare_hook_response_with_resolver`, and `jev-cli` (`memory`, `anchor`, `hook`, `migrate`, `memory upgrade-anchors`).

---

## 4. Verification Gate Results (`scripts/run_phase2a2_gate.sh`)

| Gate | Command / Check | Result |
|---|---|---|
| `[1/9]` Phase 2A.1 Tag | `git rev-parse v2.0-phase2a1-accepted^{commit}` | **TAG_VERIFIED** (`9c06a2f`) |
| `[2/9]` Workspace Tests | `JEV_REQUIRE_EXTERNAL_FIXTURES=1 cargo test --workspace --tests` | **PASS** (69/69 tests passed, 0 failed, 0 skipped; 11/11 in `phase2a2_unified_resolver`) |
| `[3/9]` Strict Clippy | `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** (0 errors) |
| `[4/9]` ADR-004 Boundary | `cargo tree` on `jev-symbol`, `jev-memory`, `jev-anchor`, `jev-hooks` | **ADR004_BOUNDARIES_CLEAN** |
| `[5/9]` Online & Offline Builds | `cargo build --release -p jev-cli` (+ `--no-default-features --features tier1a-langs,tier1b-langs`) | **PASS** |
| `[6/9]` Zero-Network Audit | `cargo tree` forbidden-crate grep on `jev-offline` | **OFFLINE_TREE_CLEAN** |
| `[7/9]` License Audit | `cargo deny check licenses` | **PASS** (`licenses ok`) |
| `[8/9]` Checksums | `shasum -a 256 -c` on `docs/` and `../jev-suite-installer/` | **PASS** (27/27 docs + 32/32 baseline OK) |
| `[9/9]` Hot-Path Benchmark | `python3 benchmarks/bench_phase2a2_hotpath.py` | **PASS** (see §5) |

---

## 5. Hot-Path Benchmark & Verified Corpus (`release`, Apple M1 Pro)

| Workload | Runs | Median | p95 | Min | Max | Verified SQLite Corpus |
|---|---:|---:|---:|---:|---:|---|
| `silent_hook_claude_python` (`jev hook` on `.py`) | 200 | `10.70 ms` | **`12.28 ms`** | `9.25 ms` | `467.80 ms` | `active_shards = 0` |
| `memory_recall_1000_ts` (`jev --offline memory recall`) | 20 | `31.47 ms` | **`31.92 ms`** | `30.06 ms` | `32.10 ms` | `active_shards = 1,000`, `active_anchors = 1,000`, `ast_v2_anchors = 0`, `target_file_shards = 50`, `recalled_top_k = 5` |
| `memory_recall_1000_python_ast_v2` (`jev --offline memory recall`) | 20 | `17.05 ms` | **`17.53 ms`** | `16.64 ms` | `17.53 ms` | `active_shards = 1,000`, `active_anchors = 1,000`, `ast_v2_anchors = 1,000`, `target_file_shards = 50`, `recalled_top_k = 5` |
