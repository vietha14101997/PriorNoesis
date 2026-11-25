# Phase 2A.3 Hardening Verification Report — Cross-File Python Graph IR

**Status:** HARDENING VERIFIED (awaiting Phase 2A.3 Final Acceptance)
**Code Commit (`HEAD`):** `feaecb29d38950790ad4b5367266c8e8bed8c41f`
**Code Tree SHA:** `00a05ab8578b03433bf76f773dd3cbceda5da4bc`
**Prior Acceptance Baseline:** `v2.0-phase2a1-accepted` (`9c06a2ff3e6e8c3a7bd21243793dabc32bb1471f`), `v2.0-phase2a2-accepted` (`611048678f966fdbcd0aeffba066e88b0a6091db`)

---

## 1. Hardening Closure Matrix (6/6 Consensus Findings)

| Finding | Summary | Implementation Location(s) | Regression / Verification Evidence | Status |
|---|---|---|---|---|
| **P0-INC-2A3-01** | Module resolution precedence invalidation (`.py` vs `.pyi`, root vs `src/`, submodule add/remove, re-export chains, waiter expansion) | `crates/jev-graph/src/ir.rs:293` (`InvalidationReason::ModuleResolutionPrecedenceChanged`), `crates/jev-graph/src/python_ir.rs:4611-4756` (`apply_changes` old/new `ModuleIndex` diff + transitive `waiters`) | `p2a3_h1_module_precedence_invalidation_bidirectional_and_reexports` (`crates/jev-graph/tests/graph_ir_cross_file.rs:651`) | FIXED & VERIFIED |
| **P0-RES-2A3-01** | Scoped import binding identity `(defined_byte, bound_name)` + fail-closed `Ambiguous`/`Unresolved` + module-scope export isolation | `crates/jev-graph/src/python_ir.rs:385` (`RawScopedImport`), `:1904` (`ScopedImportEnv`), `:1462` (`resolve_module_export`), `:1847` (`collect_public_exports`) | `p2a3_h2_scoped_import_binding_identity_lexical_rules_and_export_isolation` (`crates/jev-graph/tests/graph_ir_cross_file.rs:819`) | FIXED & VERIFIED |
| **P1-MRO-2A3-01** | Python C3 linearization, anti-shadowing transparent base check, `super()` dispatch, and hierarchy `dependency_files` propagation | `crates/jev-graph/src/python_ir.rs:2698` (`is_safe_transparent_base`), `:2833` (`c3_merge`), `:2861` (`compute_c3_mro`), `:3078` (`lookup_class_method`) | `p2a3_h3_c3_mro_antishadowing_super_and_hierarchy_invalidation` (`crates/jev-graph/tests/graph_ir_cross_file.rs:922`) | FIXED & VERIFIED |
| **P1-IR-01 (Option B)** | `compute_module_body_fp` reuses `ast_v2` `AstTokenClass` / `classify_python_ast_node` / `is_allowlisted_python_pragma`; `ast_v2.rs` has **visibility-only** (`pub(crate)`) changes (`L193-L202`), zero hash/epoch/API change | `crates/jev-graph/src/ast_v2.rs:193-202`, `crates/jev-graph/src/python_ir.rs:220` (`compute_module_body_fp`), `:1238` | `p2a3_h4_module_body_fp_p0_ast_01_r1_normalization_and_conservative_invalidation` (`crates/jev-graph/tests/graph_ir_cross_file.rs:1017`) | FIXED & VERIFIED |
| **VG-2A3-01** | Differential parity report against frozen `python_auth/ground_truth.json` and Graphify 0.9.112 baselines | `crates/jev-graph/examples/bench_graph_ir.rs` (`--diff-out`), `scripts/run_phase2a3_gate.sh` | `tests/verification/phase2a3_differential_report.md` | FIXED & VERIFIED |
| **VG-2A3-02** | Separated 4-workload Graph IR benchmark (`full_build`, `leaf_mutation`, `core_mutation`, `core_no_op`) | `crates/jev-graph/examples/bench_graph_ir.rs`, `scripts/run_phase2a3_gate.sh` | `benchmarks/phase2a3_graph_ir_results.json` | FIXED & VERIFIED |

---

## 2. Pre/Post Reproducer Summary

- **P0-INC-2A3-01 (`.py` vs `.pyi` & root vs `src/` precedence):**
  - *Before:* Adding `service.py` alongside `service.pyi` (or root `pkg/mod.py` alongside `src/pkg/mod.py`) updated `ModuleIndex`, but existing resolved importers kept stale edges unless manually invalidated.
  - *After:* `apply_changes` (`crates/jev-graph/src/python_ir.rs:4611`) diffs old vs. new `ModuleIndex`, emits `InvalidationReason::ModuleResolutionPrecedenceChanged`, invalidates old lookup dependents, parent packages, unresolved waiters, and transitive re-export chains, and produces incremental graphs identical to full rebuild (`p2a3_h1_module_precedence_invalidation_bidirectional_and_reexports`).
- **P0-RES-2A3-01 (Lexical import binding identity):**
  - *Before:* Function-local/nested imports could collide on bare name or leak into module exports.
  - *After:* `ScopedImportEnv` (`crates/jev-graph/src/python_ir.rs:1904`) keys bindings by `(defined_byte, bound_name)`, keeps `Unresolved`/`Ambiguous` fail-closed (wildcard fallback only on `UnresolvedReason::NotFound`), and restricts `resolve_module_export` / `collect_public_exports` to `scope_id == 0` (`p2a3_h2_scoped_import_binding_identity_lexical_rules_and_export_isolation`).

---

## 3. Workspace Test & 9-Gate Verification Summary

Executed via `bash scripts/run_phase2a3_gate.sh > tests/verification/phase2a3_gate_log.txt 2>&1` against code commit `feaecb29d38950790ad4b5367266c8e8bed8c41f` (exit code `0`, `=== ALL PHASE 2A.3 VERIFICATION GATES PASSED ===`):

- **[1/9] Acceptance Tags:** `v2.0-phase2a1-accepted -> 9c06a2ff3e6e8c3a7bd21243793dabc32bb1471f`, `v2.0-phase2a2-accepted -> 611048678f966fdbcd0aeffba066e88b0a6091db`.
- **[2/9] Workspace Tests (81/81 passed, 0 failed, 0 skipped):**
  - `contract_v1_anchor_hooks`: 4/4
  - `migration_and_storage`: 5/5
  - `phase1_soak_and_latency`: 1/1
  - `phase2a2_unified_resolver`: 11/11
  - `contract_v1_jev_client`: 11/11
  - `jev-core`: 4/4
  - `jev-graph` (lib): 1/1
  - `graph_ir_cross_file`: 12/12 (includes `p2a3_h1`..`p2a3_h4`)
  - `python_ast_v2`: 16/16
  - `jev-judgment`: 3/3
  - `jev-memory` (lib): 1/1
  - `contract_v1_memory`: 9/9
  - `jev-symbol` (lib): 3/3
- **[3/9] Strict Clippy & Feature Check:** `cargo clippy` + `cargo check -p jev-graph --no-default-features` — PASS.
- **[4/9] ADR-004 Boundaries:** `ADR004_BOUNDARIES_CLEAN`.
- **[5/9] Online & Offline Release Builds:** PASS.
- **[6/9] Offline Tree Hygiene:** `OFFLINE_TREE_CLEAN`.
- **[7/9] License Audit:** `licenses ok`.
- **[8/9] Docs & Frozen v1.3.3 Baseline Checksums:** PASS.
- **[9/9] Differential Report & Benchmark:** PASS.

---

## 4. Differential Parity Summary (`VG-2A3-01`)

Full details in `tests/verification/phase2a3_differential_report.md`:

- **`python_auth` vs `ground_truth.json`:** `calls` Ref=4, JEV=6, Matched=4, Missing=0, Extra=2 (P=0.6667, R=1.0000, F1=0.8000); `imports_from` Ref=0, JEV=4; `inherits` 0/0; `references` Ref=0, JEV=1. Unresolved references: `0`.
- **`python_auth` vs Graphify 0.9.112:** `calls` Graphify=5, JEV=6, Matched=5, Missing=0, Extra=1 (P=0.8333, R=1.0000, F1=0.9091); `imports_from` 4/4 (P=1.0000, R=1.0000, F1=1.0000); `references` 0 vs 1.
- **`jev-suite-installer/scripts` vs Graphify 0.9.112:** `calls` Graphify=433, JEV=444, Matched=426, Missing=7, Extra=18 (P=0.9595, R=0.9838, F1=0.9715); `indirect_call` 24 vs 0; `inherits` 6/6 (P=1.0000, R=1.0000, F1=1.0000); `rationale_for` 92 vs 0; `references` 6 vs 14 (Matched=6, Extra=8, R=1.0000). Unresolved references: `2253` (`Call × DynamicReceiver`: 1520, `Call × DynamicCallee`: 463, `Call × UnboundName`: 102, `Call × AmbiguousTarget`: 95, `Import × ExternalOrMissingModule`: 72, `Inheritance × UnboundName`: 1).

---

## 5. Benchmark Summary (`VG-2A3-02`)

Full JSON in `benchmarks/phase2a3_graph_ir_results.json` (`git_head_sha`: `feaecb29d38950790ad4b5367266c8e8bed8c41f`, `git_tree_sha`: `00a05ab8578b03433bf76f773dd3cbceda5da4bc`):

### Corpus Metrics
- **`python_auth`:** `files=3`, `nodes=10`, `edges=11`, `calls_edges=6`, `unresolved_references=0`.
- **`jev_suite_installer_scripts` (5 runs):** `files=4`, `nodes=252`, `edges=621` (`extracted=618`, `inferred=3`), `unresolved_references=2253`; `full_build` `min=296.060 ms`, `median=296.707 ms`, `p95=302.881 ms`, `max=302.881 ms`.

### Synthetic 50-Module Repo (`warmup_runs=3`, 10 measured runs, `incremental_equals_full_verified=true`)

| Workload | Min (ms) | Median (ms) | P95 (ms) | Max (ms) | Incremental Stats |
|---|---:|---:|---:|---:|---|
| `full_build` | 4.215 | 4.297 | 4.928 | 4.928 | full rebuild (50 files) |
| `leaf_mutation` | 0.432 | 0.463 | 0.511 | 0.511 | `reparsed=1, reresolved=1, reused=49, affected_importers=0, conservative=true` |
| `core_mutation` | 0.837 | 0.944 | 1.009 | 1.009 | `reparsed=1, reresolved=50, reused=0, conservative=true` |
| `core_no_op` | 0.344 | 0.369 | 0.464 | 0.464 | `reparsed=0, reresolved=0, reused=50, conservative=false` |
