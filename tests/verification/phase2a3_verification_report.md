# Phase 2A.3 Residual Hardening Verification Report — Cross-File Python Graph IR

**Status:** RESIDUAL HARDENING VERIFIED (awaiting GPT Phase 2A.3 Final Engineering Acceptance)
**Code Commit (`HEAD`):** `ea436a4f8a932d65c95f86b8dd04ac5905ee47dd`
**Code Tree SHA:** `9c66e6da52631d8324e5dc36c0e77f9a0e5cef1f`
**Prior Round 1 Hardening Code Commit:** `feaecb29d38950790ad4b5367266c8e8bed8c41f`
**Prior Acceptance Baseline:** `v2.0-phase2a1-accepted` (`9c06a2ff3e6e8c3a7bd21243793dabc32bb1471f`), `v2.0-phase2a2-accepted` (`611048678f966fdbcd0aeffba066e88b0a6091db`)

---

## 1. Phase 2A.3 Complete Closure Matrix

### Previously Closed Findings (Round 1 — Unchanged)
- **`P0-INC-2A3-01` — RESOLVED:** Module resolution precedence invalidation (`.py` vs `.pyi`, root vs `src/`, submodule add/remove, re-export chains, waiter expansion). Verified by `p2a3_h1_module_precedence_invalidation_bidirectional_and_reexports`.
- **`P1-IR-01` — RESOLVED:** `compute_module_body_fp` reuses `ast_v2` `AstTokenClass` / `classify_python_ast_node` / `is_allowlisted_python_pragma` (Option B; `ast_v2.rs` unchanged since `feaecb29` with `pub(crate)` visibility-only changes). Verified by `p2a3_h4_module_body_fp_p0_ast_01_r1_normalization_and_conservative_invalidation`.
- **`VG-2A3-02` — RESOLVED:** Separated 4-workload Graph IR benchmark (`full_build`, `leaf_mutation`, `core_mutation`, `core_no_op`).

### Round 2 Residual Hardening Findings
| Finding | Summary | Implementation Location(s) | Regression / Verification Evidence | Status |
|---|---|---|---|---|
| **P0-RES-2A3-01-R1** | Unified declaration-order `scope_id == 0` explicit & wildcard re-export resolution; per-branch `visited.clone()` (no false diamond `ReExportCycle`); fail-closed `Ambiguous` unless unconditional availability proven and no later unresolved/conflicting wildcard; `ExportLookup::Ambiguous` propagates `evidence_files` to `forward_file_deps` | `crates/jev-graph/src/python_ir.rs:1407-1410` (`ExportLookup::Ambiguous`), `:1463-1990` (`resolve_module_export`), `:2203`, `:2388-2412` | `p2a3_h5_conditional_reexport_and_wildcard_fail_closed` (`crates/jev-graph/tests/graph_ir_cross_file.rs:1124`) | FIXED & VERIFIED |
| **P1-MRO-2A3-01-R1** | `DirectBaseKind::SentinelBase` (`<builtin>:object`, `<stdlib>:abc.ABC`, `<stdlib>:typing.Generic`, `<stdlib>:typing.Protocol`) preserves C3 ordering constraints, implicit `object` root, duplicate-base rejection, unresolved-wildcard `object` anti-shadowing, and conservative sentinel dunder/underscore interception | `crates/jev-graph/src/python_ir.rs:2816-2895` (`classify_sentinel_base`), `:3023-3150` (`compute_c3_mro`), `:3223-3250` (`lookup_method_in_mro_slice`), `:5043` | `p2a3_h6_sentinel_base_c3_constraints_and_cycle_regression` (`crates/jev-graph/tests/graph_ir_cross_file.rs:1339`) + `c3_mro_cross_file_cycle_exercises_cyclic_branch` (`crates/jev-graph/src/python_ir.rs:5043`) | FIXED & VERIFIED |
| **VG-2A3-01-R1** | Differential report discloses 4 Graph IR-specific normalization adaptations vs `normalize_and_compare.py`, embeds fixture paths & SHA-256 checksums, uses `N/A` on zero-denominator/unannotated cells, adds explicit coverage classification, and separates raw reference agreement from reviewed semantic assessment | `crates/jev-graph/examples/bench_graph_ir.rs:31-118` (`sha256_hex`), `:249-277` (`prf1_display`), `:373-505` (`diff_out`) | `tests/verification/phase2a3_differential_report.md` (verified against `shasum -a 256` & benchmark JSON) | FIXED & VERIFIED |
| **Non-blocking Cleanup** | Conventional even-count `median_ms` `(sorted[n/2 - 1] + sorted[n/2]) / 2.0` and explicit nearest-rank `p95_ms` (`ceil(p * n) - 1`) with `summary_conventions` declared in JSON | `crates/jev-graph/examples/bench_graph_ir.rs:120-156`, `:629-632` | `benchmarks/phase2a3_graph_ir_results.json` | FIXED & VERIFIED |

### Documented `ACCEPTED_TRADEOFF`s
- **`typing_extensions.{Generic,Protocol}`:** Aliased to `<stdlib>:typing.Generic` / `<stdlib>:typing.Protocol` under the documented Python 3.8+ compatibility assumption (only when resolved via `LocalNameTarget::ExternalStdlib`, never raw name whitelisting).
- **Parameterized `Generic[T]` / runtime `__mro_entries__`:** Static sentinel C3 does not model runtime `__mro_entries__` rewriting (e.g., `class D(Generic[T], A[T]):` fails closed as `Inconsistent` with zero false `Calls` edges, while `class D(A[T], Generic[T]):` resolves cleanly).

---

## 2. Raw Baseline Failing Output (`feaecb29`) vs Post-Fix Passing Output

### Pre-Fix Baseline (`feaecb29`, clean compile, actual failing assertions — NOT compile errors)
- **`p2a3_h5_conditional_reexport_and_wildcard_fail_closed`** (exit `101`):
  ```text
  thread 'p2a3_h5_conditional_reexport_and_wildcard_fail_closed' panicked at crates/jev-graph/tests/graph_ir_cross_file.rs:1270:9:
  unexpected Calls edge for fail-closed consumer cons_wc_ab.py
  test p2a3_h5_conditional_reexport_and_wildcard_fail_closed ... FAILED
  ```
- **`p2a3_h6_sentinel_base_c3_constraints_and_cycle_regression`** (exit `101`):
  ```text
  thread 'p2a3_h6_sentinel_base_c3_constraints_and_cycle_regression' panicked at crates/jev-graph/tests/graph_ir_cross_file.rs:1406:9:
  unexpected Calls edge from fail-closed method obj_cases.py::DBadObj.execute#method
  test p2a3_h6_sentinel_base_c3_constraints_and_cycle_regression ... FAILED
  ```

### Post-Fix Verification (`ea436a4`)
- `python_ir::tests::c3_mro_cross_file_cycle_exercises_cyclic_branch` ... `ok` (directly exercises `MroResolution::Cyclic` on cross-file `CycA`/`CycB` and `MroResolution::Inconsistent` on `D(object, A)`).
- `p2a3_h5_conditional_reexport_and_wildcard_fail_closed` ... `ok`.
- `p2a3_h6_sentinel_base_c3_constraints_and_cycle_regression` ... `ok`.

---

## 3. Workspace Test & 9-Gate Verification Summary

Executed via `JEV_REQUIRE_EXTERNAL_FIXTURES=1 bash scripts/run_phase2a3_gate.sh > tests/verification/phase2a3_gate_log.txt 2>&1` against code commit `ea436a4f8a932d65c95f86b8dd04ac5905ee47dd` (exit code `0`, `=== ALL PHASE 2A.3 VERIFICATION GATES PASSED ===`):

- **[1/9] Acceptance Tags:** `v2.0-phase2a1-accepted -> 9c06a2ff3e6e8c3a7bd21243793dabc32bb1471f`, `v2.0-phase2a2-accepted -> 611048678f966fdbcd0aeffba066e88b0a6091db`.
- **[2/9] Workspace Tests (84/84 passed, 0 failed, 0 skipped):**
  - `contract_v1_anchor_hooks`: 4/4
  - `migration_and_storage`: 5/5
  - `phase1_soak_and_latency`: 1/1
  - `phase2a2_unified_resolver`: 11/11
  - `contract_v1_jev_client`: 11/11
  - `jev-core`: 4/4
  - `jev-graph` (lib): 2/2 (includes `c3_mro_cross_file_cycle_exercises_cyclic_branch`)
  - `graph_ir_cross_file`: 14/14 (includes `p2a3_h1`..`p2a3_h6`)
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

## 4. Differential Parity Summary (`VG-2A3-01-R1`)

Full report (including the 4 Graph IR-specific normalization adaptations, SHA-256 fixture checksums, coverage classifications, and raw vs. reviewed semantic assessment) is in `tests/verification/phase2a3_differential_report.md`:

- **Reference Fixture SHA-256s:**
  - `tests/golden_fixtures/sample_repos/python_auth/ground_truth.json`: `f5329c842e96e75b11524d3e6a9375a370bc35838df698055f945c44ac7d19a0`
  - `tests/golden_fixtures/graphify_0_9_112/python_auth.graph.json`: `2928800424ced6b9ba6c63ffe34b1846452286f945db1cd09c450cad25ceed02`
  - `tests/golden_fixtures/graphify_0_9_112/jev_suite_v133_scripts.graph.json`: `3ae95070b35dccef6b5d88e8a3f2dc42f9d912217e75e5ea315539a96e1d0542`
- **`python_auth` vs `ground_truth.json`:** `calls` (Annotated, non-exhaustive on constructors) Ref=4, JEV=6, Matched=4, Missing=0, Extra=2 (P=0.6667, R=1.0000, F1=0.8000); `imports_from` (Unannotated) 0 vs 4 (R=N/A, F1=N/A); `inherits` (Unannotated, empty-set agreement) 0 vs 0 (P/R/F1=N/A); `references` (Unannotated) 0 vs 1 (R=N/A, F1=N/A). Unresolved references: `0` (reconciled).
- **`python_auth` vs Graphify 0.9.112:** `calls` 5 vs 6 (Matched=5, Extra=1, P=0.8333, R=1.0000, F1=0.9091); `imports_from` 4/4 (P/R/F1=1.0000); `references` 0 vs 1 (R=N/A, F1=N/A).
- **`jev-suite-installer/scripts` vs Graphify 0.9.112:** `calls` 433 vs 444 (Matched=426, Missing=7, Extra=18, P=0.9595, R=0.9838, F1=0.9715); `indirect_call` (Unsupported/Deferred) 24 vs 0 (P=N/A, R=0.0000, F1=N/A); `inherits` 6/6 (P/R/F1=1.0000); `rationale_for` (Unsupported/Deferred) 92 vs 0 (P=N/A, R=0.0000, F1=N/A); `references` 6 vs 14 (Matched=6, Extra=8, P=0.4286, R=1.0000, F1=0.6000). Unresolved references: `2253` (reconciled: `Call × DynamicReceiver`: 1520, `Call × DynamicCallee`: 463, `Call × UnboundName`: 102, `Call × AmbiguousTarget`: 95, `Import × ExternalOrMissingModule`: 72, `Inheritance × UnboundName`: 1).

---

## 5. Benchmark Summary (`benchmarks/phase2a3_graph_ir_results.json`)

Conventions: `median_ms` = conventional even-count average `(sorted[n/2 - 1] + sorted[n/2]) / 2.0`; `p95_ms` = nearest-rank `ceil(p * n) - 1`.

### Corpus Metrics
- **`python_auth`:** `files=3`, `nodes=10`, `edges=11`, `calls_edges=6`, `unresolved_references=0`.
- **`jev_suite_installer_scripts` (5 runs):** `files=4`, `nodes=252`, `edges=621` (`extracted=618`, `inferred=3`), `unresolved_references=2253`; `full_build` `min=289.502 ms`, `median=294.316 ms`, `p95=306.048 ms`, `max=306.048 ms`.

### Synthetic 50-Module Repo (`warmup_runs=3`, 10 measured runs, `incremental_equals_full_verified=true`)

| Workload | Min (ms) | Median (ms) | P95 (ms) | Max (ms) | Incremental Stats |
|---|---:|---:|---:|---:|---|
| `full_build` | 3.941 | 4.171 | 4.396 | 4.396 | full rebuild (50 files) |
| `leaf_mutation` | 0.424 | 0.469 | 0.564 | 0.564 | `reparsed=1, reresolved=1, reused=49, affected_importers=0, conservative=true` |
| `core_mutation` | 0.830 | 0.859 | 1.021 | 1.021 | `reparsed=1, reresolved=50, reused=0, conservative=true` |
| `core_no_op` | 0.333 | 0.359 | 0.401 | 0.401 | `reparsed=0, reresolved=0, reused=50, conservative=false` |
