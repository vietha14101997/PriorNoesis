# Phase 2A.3 Micro-Fix Verification Report — Cross-File Python Graph IR

**Status:** MICRO-FIX VERIFIED (6/6 Phase 2A.3 findings closed; awaiting GPT Final Engineering Acceptance)
**Code Commit (`HEAD`):** `92c0855731a88977079642dd24bea952c62c09a5`
**Code Tree SHA:** `ef2a6cd7d9149f64202945a23f3823f9ecd9d78d`
**Prior Residual Hardening Code Commit:** `ea436a4f8a932d65c95f86b8dd04ac5905ee47dd`
**Prior Acceptance Baseline:** `v2.0-phase2a1-accepted` (`9c06a2ff3e6e8c3a7bd21243793dabc32bb1471f`), `v2.0-phase2a2-accepted` (`611048678f966fdbcd0aeffba066e88b0a6091db`)

---

## 1. Phase 2A.3 Complete Closure Matrix (6/6 Findings)

### Previously Closed Findings (Unchanged)
- **`P0-INC-2A3-01` — RESOLVED:** Module resolution precedence invalidation (`p2a3_h1_module_precedence_invalidation_bidirectional_and_reexports`).
- **`P1-IR-01` — RESOLVED:** `compute_module_body_fp` reuses `ast_v2` `AstTokenClass` / `classify_python_ast_node` / `is_allowlisted_python_pragma` (`p2a3_h4_module_body_fp_p0_ast_01_r1_normalization_and_conservative_invalidation`).
- **`P1-MRO-2A3-01` — RESOLVED:** `SentinelBase` C3 constraints, implicit `object` root, duplicate-base rejection, anti-shadowing, and cycle regression (`p2a3_h3`, `p2a3_h6`, `c3_mro_cross_file_cycle_exercises_cyclic_branch`).
- **`VG-2A3-01` — RESOLVED:** Differential report semantics, SHA-256 fixture checksums, `N/A` zero-denominator conventions, explicit coverage, and raw vs. reviewed semantic assessment (`tests/verification/phase2a3_differential_report.md`).
- **`VG-2A3-02` — RESOLVED:** Separated 4-workload Graph IR benchmark with conventional even-count median and nearest-rank p95 (`benchmarks/phase2a3_graph_ir_results.json`).

### Final Closure Check (`P0-RES-2A3-01` Recursive Unresolved Wildcard)
| Finding | Summary | Implementation Location(s) | Regression / Verification Evidence | Status |
|---|---|---|---|---|
| **P0-RES-2A3-01** | Added `ExportLookup::UnknownWildcard { evidence_files }` so recursive `resolve_module_export` preserves unknown wildcard surface across 1-hop and multi-hop chains (`NotFound` remains distinguishable as proven absent); bounded `collect_public_export_names_and_surface` propagates transitive unknown wildcard surface (`depth`/`cycle` never treated as proven absent, static `__all__` exclusion preserved) into `env.unresolved_wildcards` and `forward_file_deps`; explicit import consumers emit `WildcardSourceUnavailable` | `crates/jev-graph/src/python_ir.rs:1411-1413` (`ExportLookup::UnknownWildcard`), `:1744-1945` (`resolve_module_export`), `:2000-2106` (`collect_public_export_names_and_surface`, `collect_public_exports`), `:2337-2355`, `:2566-2581` (`resolve_import_env`) | `p2a3_h5_conditional_reexport_and_wildcard_fail_closed` (`crates/jev-graph/tests/graph_ir_cross_file.rs:1124`) + `p2a3_h7_recursive_unresolved_wildcard_and_direct_wildcard_closure` (`crates/jev-graph/tests/graph_ir_cross_file.rs:1463`) | FIXED & VERIFIED |

### Documented `ACCEPTED_TRADEOFF`s
- **`typing_extensions.{Generic,Protocol}`:** Aliased to `<stdlib>:typing.Generic` / `<stdlib>:typing.Protocol` under the documented Python 3.8+ compatibility assumption.
- **Parameterized `Generic[T]` / runtime `__mro_entries__`:** Static sentinel C3 fails closed (`Inconsistent`) on `class D(Generic[T], A[T]):` while `class D(A[T], Generic[T]):` resolves cleanly.

---

## 2. Raw Pre-Fix Failing Output (`ea436a4`) vs Post-Fix Passing Output (`92c0855`)

### Pre-Fix Baseline (`ea436a4`, clean compile, actual failing assertion — NOT compile error)
```text
thread 'p2a3_h7_recursive_unresolved_wildcard_and_direct_wildcard_closure' panicked at crates/jev-graph/tests/graph_ir_cross_file.rs:1568:9:
unexpected Calls edge for fail-closed consumer cons_1hop.py
test p2a3_h7_recursive_unresolved_wildcard_and_direct_wildcard_closure ... FAILED
```
*(Prior Round 2 baseline failures on `feaecb29` for `p2a3_h5` at `L1270:9` and `p2a3_h6` at `L1406:9` also remain documented and verified.)*

### Post-Fix Verification (`92c0855`)
- `p2a3_h5_conditional_reexport_and_wildcard_fail_closed` ... `ok`
- `p2a3_h6_sentinel_base_c3_constraints_and_cycle_regression` ... `ok`
- `p2a3_h7_recursive_unresolved_wildcard_and_direct_wildcard_closure` ... `ok` (verifies 1-hop & 2-hop recursive unknown wildcards, static `__all__` inclusion/exclusion controls, direct-wildcard ambiguity, unconditional overwrite, and two independent incremental-vs-full baseline builders when `external_mod.py` appears with and without `run()`).

---

## 3. Workspace Test & 9-Gate Verification Summary

Executed via `JEV_REQUIRE_EXTERNAL_FIXTURES=1 bash scripts/run_phase2a3_gate.sh > tests/verification/phase2a3_gate_log.txt 2>&1` against code commit `92c0855731a88977079642dd24bea952c62c09a5` (exit code `0`, `=== ALL PHASE 2A.3 VERIFICATION GATES PASSED ===`):

- **[1/9] Acceptance Tags:** `v2.0-phase2a1-accepted -> 9c06a2ff3e6e8c3a7bd21243793dabc32bb1471f`, `v2.0-phase2a2-accepted -> 611048678f966fdbcd0aeffba066e88b0a6091db`.
- **[2/9] Workspace Tests (85/85 passed, 0 failed, 0 skipped):**
  - `contract_v1_anchor_hooks`: 4/4
  - `migration_and_storage`: 5/5
  - `phase1_soak_and_latency`: 1/1
  - `phase2a2_unified_resolver`: 11/11
  - `contract_v1_jev_client`: 11/11
  - `jev-core`: 4/4
  - `jev-graph` (lib): 2/2
  - `graph_ir_cross_file`: 15/15 (includes `p2a3_h1`..`p2a3_h7`)
  - `python_ast_v2`: 16/16
  - `jev-judgment`: 3/3
  - `jev-memory` (lib): 1/1
  - `contract_v1_memory`: 9/9
  - `jev-symbol` (lib): 3/3
- **[3/9] Strict Clippy & Feature Check:** `cargo clippy --workspace --all-targets -- -D warnings` + `cargo check -p jev-graph --no-default-features` — PASS.
- **[4/9] ADR-004 Boundaries:** `ADR004_BOUNDARIES_CLEAN`.
- **[5/9] Online & Offline Release Builds:** PASS.
- **[6/9] Offline Tree Hygiene:** `OFFLINE_TREE_CLEAN`.
- **[7/9] License Audit:** `licenses ok`.
- **[8/9] Docs & Frozen v1.3.3 Baseline Checksums:** PASS.
- **[9/9] Differential Report & Benchmark:** PASS.

---

## 4. Differential Parity Summary (`tests/verification/phase2a3_differential_report.md`)

- **Reference Fixture SHA-256s:**
  - `tests/golden_fixtures/sample_repos/python_auth/ground_truth.json`: `f5329c842e96e75b11524d3e6a9375a370bc35838df698055f945c44ac7d19a0`
  - `tests/golden_fixtures/graphify_0_9_112/python_auth.graph.json`: `2928800424ced6b9ba6c63ffe34b1846452286f945db1cd09c450cad25ceed02`
  - `tests/golden_fixtures/graphify_0_9_112/jev_suite_v133_scripts.graph.json`: `3ae95070b35dccef6b5d88e8a3f2dc42f9d912217e75e5ea315539a96e1d0542`
- **`python_auth` vs `ground_truth.json`:** `calls` Ref=4, JEV=6, Matched=4, Missing=0, Extra=2 (P=0.6667, R=1.0000, F1=0.8000); `imports_from` 0 vs 4 (R=N/A, F1=N/A); `inherits` 0 vs 0 (P/R/F1=N/A); `references` 0 vs 1 (R=N/A, F1=N/A). Unresolved references: `0` (reconciled).
- **`python_auth` vs Graphify 0.9.112:** `calls` 5 vs 6 (Matched=5, Extra=1, P=0.8333, R=1.0000, F1=0.9091); `imports_from` 4/4 (P/R/F1=1.0000); `references` 0 vs 1 (R=N/A, F1=N/A).
- **`jev-suite-installer/scripts` vs Graphify 0.9.112:** `calls` 433 vs 444 (Matched=426, Missing=7, Extra=18, P=0.9595, R=0.9838, F1=0.9715); `indirect_call` 24 vs 0 (P=N/A, R=0.0000, F1=N/A); `inherits` 6/6 (P/R/F1=1.0000); `rationale_for` 92 vs 0 (P=N/A, R=0.0000, F1=N/A); `references` 6 vs 14 (Matched=6, Extra=8, P=0.4286, R=1.0000, F1=0.6000). Unresolved references: `2253` (reconciled).

---

## 5. Benchmark Summary (`benchmarks/phase2a3_graph_ir_results.json`)

Conventions: `median_ms` = conventional even-count average `(sorted[n/2 - 1] + sorted[n/2]) / 2.0`; `p95_ms` = nearest-rank `ceil(p * n) - 1`.

### Corpus Metrics
- **`python_auth`:** `files=3`, `nodes=10`, `edges=11`, `calls_edges=6`, `unresolved_references=0`.
- **`jev_suite_installer_scripts` (5 runs):** `files=4`, `nodes=252`, `edges=621` (`extracted=618`, `inferred=3`), `unresolved_references=2253`; `full_build` `min=288.182 ms`, `median=289.809 ms`, `p95=298.155 ms`, `max=298.155 ms`.

### Synthetic 50-Module Repo (`warmup_runs=3`, 10 measured runs, `incremental_equals_full_verified=true`)

| Workload | Min (ms) | Median (ms) | P95 (ms) | Max (ms) | Incremental Stats |
|---|---:|---:|---:|---:|---|
| `full_build` | 3.908 | 4.196 | 4.487 | 4.487 | full rebuild (50 files) |
| `leaf_mutation` | 0.409 | 0.426 | 0.502 | 0.502 | `reparsed=1, reresolved=1, reused=49, affected_importers=0, conservative=true` |
| `core_mutation` | 0.822 | 0.868 | 0.968 | 0.968 | `reparsed=1, reresolved=50, reused=0, conservative=true` |
| `core_no_op` | 0.327 | 0.354 | 0.457 | 0.457 | `reparsed=0, reresolved=0, reused=50, conservative=false` |
