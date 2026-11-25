# Phase 2A.2 — Unified Symbol Resolver Verification Report

- **Verified Code Commit (`HEAD`):** `2deeba9f77685485ebc47955a505b1d9b6f6ca56`
- **Verified Tree SHA (`HEAD^{tree}`):** `aa4954be2e58d52b124e49aa197d9b8bd54a8659`
- **Phase 2A.1 Acceptance Tag:** `v2.0-phase2a1-accepted` → `9c06a2ff3e6e8c3a7bd21243793dabc32bb1471f`
- **Toolchain:** `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0`, `clippy 0.1.100`, `tree-sitter 0.25.10`, `tree-sitter-python 0.25.0`
- **Full Gate Log:** [`phase2a2_gate_log.txt`](phase2a2_gate_log.txt) (produced by `bash scripts/run_phase2a2_gate.sh` with `JEV_REQUIRE_EXTERNAL_FIXTURES=1`)
- **Hot-Path Benchmark JSON:** [`../../benchmarks/phase2a2_hotpath_results.json`](../../benchmarks/phase2a2_hotpath_results.json)

---

## 1. Architecture & ADR-004 Compliance

- **`jev-symbol` (`crates/jev-symbol/src/lib.rs`, `legacy_v1.rs`):**
  - Added `AnchorResolver` trait (`build_anchor_from_bytes`, `verify_anchor_bytes`, `is_ast_v2_compatible`, `matches_relocation_candidate`), `AnchorVerifyInput`, `ResolvedAnchorSpec`, `AnchorUpgrade`, `AnchorVerification`, `AstV2Meta`, `Fingerprint::parse_ast_v2`, `Fingerprint::ast_v2_compatible`, and `SymbolKey::is_ordinal_sig_hash` / `has_ordinal_discriminator`.
  - `jev-symbol`, `jev-memory`, `jev-anchor`, and `jev-hooks` remain **100% free of `tree-sitter`** (`ADR004_BOUNDARIES_CLEAN`).
- **`jev-graph` (`crates/jev-graph/src/unified.rs`, `python.rs`, `lib.rs`):**
  - Implemented `UnifiedSymbolResolver` combining `PythonAstResolver` (`ast-v2` under `lang-python`) and `LegacyV1Resolver`, with a bounded 64-entry `(rel_path, blake3(source_bytes))` extraction cache.
  - Added `IdentityStability` (`DurableCanonical` | `SnapshotOrdinalOnly`) on `PythonSymbol`, marking **all** members of any colliding `(qualified_name, kind, base_sig)` group as `SnapshotOrdinalOnly`.
  - Preserved `ResolutionMetadataCompleteness::ConservativeApproximate` unchanged for Phase 2A.3.
- **Consumers (`jev-memory`, `jev-anchor`, `jev-hooks`, `jev-cli`):**
  - Wired `&dyn AnchorResolver` across `write_gate`, `store`, `recall` (with per-call file byte cache), `distill`, `maintenance` (`upgrade_legacy_anchors`, `doctor_relocations_with_resolver`, `import_shards_with_resolver`, `relocate_anchor_file`), `jev-anchor::capsule::verify_pins_with_resolver`, `jev-hooks::prepare_hook_response_with_resolver`, and `jev-cli` (`memory`, `anchor`, `hook`, `migrate`, `memory upgrade-anchors`).

---

## 2. Phase 2A.2 Six-Priority Closure Matrix

| Priority | Requirement | Implementation | Verification Test |
|---|---|---|---|
| **1** | Integrate native resolver without violating ADR-004 | `AnchorResolver` trait in `jev-symbol`; `UnifiedSymbolResolver` in `jev-graph` injected into `jev-memory`/`jev-anchor`/`jev-hooks` via `jev-cli` | `ADR004_BOUNDARIES_CLEAN` + `p2a2_python_ast_v2_remember_recall_invariance_mutation_and_parse_error` |
| **2** | Legacy fingerprint upgrade on same verified source buffer | `verify_anchor_bytes` verifies `fp_v1_legacy` on `source_bytes`, and ONLY when `AnchorUnchanged` computes `AnchorUpgrade` on the exact same `source_bytes` | `p2a2_single_buffer_legacy_upgrade_preserves_anchor_id_and_fails_closed_on_drift_or_error` |
| **3** | Preserve `AnchorId` and fail-closed on unidentifiable identity | `upgrade_legacy_anchors`, `relocate_anchor_file`, and `migrate.rs` update `canonical_key`/`fp_v2_ast`/`file_path` in-place preserving `anchor_id` & `fp_v1_legacy`; ambiguous/parse-error inputs fail closed | `p2a2_single_buffer_legacy_upgrade_*`, `p2a2_doctor_relocation_uses_ast_v2_and_preserves_anchor_id_and_updates_canonical_key` |
| **4** | Never use ordinal discriminator as durable identity | `SnapshotOrdinalOnly` + `SymbolKey::is_ordinal_sig_hash` rejected in `build_anchor_from_bytes`, `verify_anchor_bytes`, `build_validated_anchors_with_resolver`, `import_shards_with_resolver`, and `upgrade_legacy_anchors` | `p2a2_ordinal_discriminator_refused_as_durable_identity_on_write_verify_and_upgrade` |
| **5** | Verify AST-v2 version compatibility before durable write & on read | `is_ast_v2_compatible` enforced in `build_validated_anchors_with_resolver`, `upsert_memory_shard_with_resolver`, `import_shards_with_resolver`, `upgrade_legacy_anchors`, `migrate.rs`, and `verify_anchor_bytes` | `p2a2_ast_v2_version_compatibility_enforced_before_durable_write_and_on_read` |
| **6** | E2E Memory integration & preserve hot-path performance | 7 E2E tests in `crates/jev-cli/tests/phase2a2_unified_resolver.rs` + per-call file cache & AST extraction cache | `benchmarks/phase2a2_hotpath_results.json` (Hook p95 `15.04 ms`, Python 1k Recall p95 `18.81 ms`) |

---

## 3. Verification Gate Results (`scripts/run_phase2a2_gate.sh`)

| Gate | Command / Check | Result |
|---|---|---|
| `[1/9]` Phase 2A.1 Tag | `git rev-parse v2.0-phase2a1-accepted^{commit}` | **TAG_VERIFIED** (`9c06a2f`) |
| `[2/9]` Workspace Tests | `JEV_REQUIRE_EXTERNAL_FIXTURES=1 cargo test --workspace --tests` | **PASS** (65/65 tests passed, 0 failed, 0 skipped) |
| `[3/9]` Strict Clippy | `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** (0 errors) |
| `[4/9]` ADR-004 Boundary | `cargo tree` on `jev-symbol`, `jev-memory`, `jev-anchor`, `jev-hooks` | **ADR004_BOUNDARIES_CLEAN** |
| `[5/9]` Online & Offline Builds | `cargo build --release -p jev-cli` (+ `--no-default-features --features tier1a-langs,tier1b-langs`) | **PASS** |
| `[6/9]` Zero-Network Audit | `cargo tree` forbidden-crate grep on `jev-offline` | **OFFLINE_TREE_CLEAN** |
| `[7/9]` License Audit | `cargo deny check licenses` | **PASS** (`licenses ok`) |
| `[8/9]` Checksums | `shasum -a 256 -c` on `docs/` and `../jev-suite-installer/` | **PASS** (27/27 docs + 32/32 baseline OK) |
| `[9/9]` Hot-Path Benchmark | `python3 benchmarks/bench_phase2a2_hotpath.py` | **PASS** (see §4) |

---

## 4. Hot-Path Benchmark (`release`, Apple M1 Pro)

| Workload | Runs | Median | p95 | Min | Max |
|---|---:|---:|---:|---:|---:|
| `silent_hook_claude_python` (`jev hook` on `.py`) | 200 | `11.55 ms` | **`15.04 ms`** | `9.68 ms` | `498.25 ms` |
| `memory_recall_1000_ts` (`jev --offline memory recall`) | 20 | `31.59 ms` | **`33.84 ms`** | `30.94 ms` | `35.15 ms` |
| `memory_recall_1000_python_ast_v2` (`jev --offline memory recall`) | 20 | `17.47 ms` | **`18.81 ms`** | `16.70 ms` | `21.62 ms` |
