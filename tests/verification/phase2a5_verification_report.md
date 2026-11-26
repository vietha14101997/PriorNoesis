# Phase 2A.5 Verification Report — TypeScript, JavaScript & Rust Language Support (Final Contract Guard Round)

## 1. Authoritative Commit & Baseline Lineage

| Item | SHA |
| :--- | :--- |
| **Phase 2A.4 Accepted Code SHA (`v2.0-phase2a4-accepted`)** | `84d40823c0f371eb79ea1dd521e2165904ff86c0` |
| **Phase 2A.4 Accepted Evidence SHA** | `02e479258809435dcf5836e3c01ff9229f4d0cdf` |
| **Phase 2A.5 Initial Code Commit SHA** | `3709c5e21029504c53d42ef05da5a9e09f326c8a` |
| **Phase 2A.5 Hardening Code Commit SHA** | `a725aa4f8c47a5e6ee77314c70e19e5f522f8c60` |
| **Phase 2A.5 Residual Correction Code Commit SHA** | `e4f8227b1bb6a31543f3da2780c2e6288dcde329` |
| **Phase 2A.5 Baseline Evidence SHA (Parent of Final Guard Commit)** | `11c0feee2c8d3777df1ab637950d616c4106d88b` |
| **Phase 2A.5 Final Contract Guard Code Commit SHA** | `009bca3c5253bde86a0b62bda35f98b828e3a55c` |
| **Phase 2A.5 Final Contract Guard Code Tree SHA** | `84b217cabfc73ae8a7a5cd12c599b6c4cbe236c7` |
| **External Fixtures Mode** | `JEV_REQUIRE_EXTERNAL_FIXTURES=1` |

## 2. Final Contract Guard Scope, Clean-Generation Policy & Protected-File Audit

### Final Contract Guard Code Commit Diff (`11c0feee2c8d3777df1ab637950d616c4106d88b..009bca3c5253bde86a0b62bda35f98b828e3a55c`)

Exact 3 authorized code files modified (zero new dependencies, H1–H5, H2-R1, H3-R1 preserved intact):

1. `crates/jev-graph/src/ts_js_ir.rs` (G1 presence-based `obj.contains_key("extends")` fail-closed guard)
2. `crates/jev-graph/src/rust_ir.rs` (G2 duplicate normal/dev match restricted strictly to `DepResolution::Local(_)`)
3. `crates/jev-graph/tests/phase2a5_multilang.rs` (G1 string/array/number/bool/null/object `extends` negative controls + no-`extends` positive control; G2 duplicate normal/dev `External`/`External` negative control)

### Clean-Generation Policy & Protected-File Audit

- **Clean-Generation Policy:** `CURRENT_BUILDER_SEMANTICS_VER = 2` is retained for this unreleased Phase 2A.5 candidate; all verification tests and benchmarks run against fresh isolated `TempDir` graph-cache directories with zero reuse of superseded candidate generations.
- **Protected-File Audit:** `PROTECTED_FILE_SCOPE_CLEAN (36 changed files audited)` against `02e479258809435dcf5836e3c01ff9229f4d0cdf` — zero modifications to `docs/**`, `deny.toml`, `benchmarks/differential/normalize_and_compare.py`, `tests/golden_fixtures/{sample_repos,graphify_0_9_112,mutations}/**`, `crates/jev-{symbol,storage,core,judgment,client,locate,memory,anchor,hooks,cli}/**`, `crates/jev-graph/src/{python,python_ir,csr,mmap_view,publish,scanner}.rs`.

## 3. G1 & G2 Final Contract Guard Closure Evidence

### G1 — Presence-Based `tsconfig.json` `extends` Rejection

- **Pre-Fix Raw Failure (`11c0feee2c8d3777df1ab637950d616c4106d88b`):**
  ```text
  ARRAY_EXTENDS edges      = [("a.ts::<module>#module", "b.ts::b#function", ImportsFrom), ("a.ts::a#function", "b.ts::b#function", Calls)]
  ARRAY_EXTENDS unresolved = {}
  ARRAY_EXTENDS BUG REPRODUCED: array-valued tsconfig extends bypassed guard and emitted cross-file concrete edges!
  test repros::repro_ts5_array_extends_bypasses_guard ... FAILED
  ```
- **Post-Fix Raw Pass:**
  ```text
  ARRAY_EXTENDS edges      = []
  ARRAY_EXTENDS unresolved = {UnresolvedReference { file: "a.ts", enclosing_symbol: Some("a.ts::<module>#module"), line: 1, kind: Import, raw_target: "./b", reason: UnsupportedBuildConfig { detail: "unsupported tsconfig extends in tsconfig.json" } }}
  test repros::repro_ts5_array_extends_bypasses_guard ... ok
  ```
- **Closure:** `ts_js_ir.rs` rejects `extends` by key presence (`obj.contains_key("extends")`), failing closed on strings, TypeScript 5.0 arrays, numbers, booleans, `null`, and objects with `UnsupportedBuildConfig` and zero concrete cross-file edges, while preserving the no-`extends` positive control (`p2a5_h2_r1_manifest_projection_and_complete_graph_ir_equality`).

### G2 — Duplicate Normal/Dev Dependency Identity (`Local`-Only Alignment)

- **Closure:** `rust_ir.rs` accepts duplicate raw-key declarations across `[dependencies]` and `[dev-dependencies]` only when both resolve to the exact same verified `DepResolution::Local(_)` target; duplicate `External`/`External` declarations fail closed to `DepResolution::Unsupported` (`UnsupportedBuildConfig`), verified in `p2a5_h3_r1_normalized_alias_occupancy_and_collisions` while preserving valid same-target `Local`/`Local` resolution.

### Prior Hardening & Residual Status Preserved

- **H1, H2, H2-R1, H3, H3-R1, H4, H5:** All CLOSED and verified passing.

## 4. Verification Gate Results (`12/12 PASS` on Code SHA `009bca3c5253bde86a0b62bda35f98b828e3a55c`)

1. **Prior Acceptance Tags (`2A1..2A4`):** `TAGS_VERIFIED: 2A1..2A4 intact`
2. **Workspace, `tier1a-langs`, and 5 Isolated-Feature Runtime Suites:** 100% PASS (0 failed, 0 ignored):
   - `--no-default-features`: 6/6 PASS
   - `lang-python`: 8/8 PASS
   - `lang-typescript`: 7/7 PASS
   - `lang-javascript`: 7/7 PASS
   - `lang-rust`: 6/6 PASS
3. **Strict Clippy (`-D warnings`) & Single-Language Checks:** PASS (`--workspace --all-targets`, `jev-graph --features tier1a-langs`, `--no-default-features`, `lang-python`, `lang-typescript`, `lang-javascript`, `lang-rust`)
4. **ADR-004 & Dependency Boundaries:** `MEMMAP2_DEPENDENTS_VERIFIED: ['gix-ref', 'jev-graph'] | TREE_SITTER=['0.25.10']`; `jev-symbol`, `jev-memory`, `jev-anchor`, `jev-hooks` free of `tree-sitter`/`rkyv`
5. **Online & Offline Release Builds (`jev-cli`):** PASS
6. **Zero-Network Audit (`jev-offline`):** `OFFLINE_TREE_CLEAN` (all 4 Tier 1A grammars present, zero network crates)
7. **`cargo deny check licenses bans sources` + Wildcard/Git Guard:** `bans ok, licenses ok, sources ok` (`EXTERNAL_DEP_WILDCARD_GUARD_CLEAN`)
8. **Docs Snapshot, Frozen `v1.3.3` Baseline & Protected Scope:** PASS (`JEV_REQUIRE_EXTERNAL_FIXTURES=1`, `PROTECTED_FILE_SCOPE_CLEAN (36 changed files audited)`)
9. **Phase 2A.1–2A.4 Regression Rerun:** `python_ast_v2` 16/16 PASS, `graph_ir_cross_file` 15/15 PASS, `csr_generation_publication` 26/26 PASS
10. **Phase 2A.5 `P2A5-T01`–`T32` Suite:** `phase2a5_multilang` 16/16 PASS + `workspace_ir::tests` 1/1 PASS + `csr::tests` 2/2 PASS + `ast_v2::tests` 1/1 PASS + `unified::disabled_lang_tests` 1/1 PASS + `unified::isolated_feature_runtime_tests` 1/1 PASS
11. **Dual-Track Differential Parity:** Verified in `p2a5_t30_t31_dual_track_differential_parity_per_language_and_relation`
12. **Multi-Language Benchmark:** `benchmarks/phase2a5_multilang_results.json` stamped with `code_sha = 009bca3c5253bde86a0b62bda35f98b828e3a55c`, `code_tree_sha = 84b217cabfc73ae8a7a5cd12c599b6c4cbe236c7`

## 5. `P2A5-T01`–`P2A5-T32` Traceability Matrix

| ID Range | Test Target | Result |
| :--- | :--- | :--- |
| `T01`, `T25`–`T27` | `csr::tests::p2a5_t01_t25_t26_t27_csr_no_default_features_multilang_and_rejections` + `p2a5_t25_t26_t27_t28_...` | PASS |
| `T02`–`T04` | Gate `[2/12]`–`[7/12]` (`--no-default-features` + all 4 isolated `lang-*` runtime suites, `jev-offline`, `cargo deny`) | PASS |
| `T05`–`T06` | `p2a5_t05_t06_ts_js_ast_v2_comments_pragmas_decorators_exports_directives` | PASS |
| `T07`–`T08` | `p2a5_t07_t08_jsx_literal_fidelity_and_parse_error_isolation` | PASS |
| `T09`–`T11` | `p2a5_t09_t10_t11_rust_ast_v2_attrs_impl_raw_strings_and_parse_isolation` | PASS |
| `T12`–`T14` | `p2a5_t12_t13_t14_canonical_identity_overloads_traits_and_collisions` + `ast_v2::tests::p2a5_t14_...` | PASS |
| `T15` (R1, H1) | `p2a5_t15_r1_same_target_legacy_proof_and_no_silent_downgrade` + `unified::disabled_lang_tests` | PASS |
| `T16` | `p2a5_t16_ts_service_ground_truth_and_inferred_dispatch` | PASS |
| `T17`–`T18` (R3) | `p2a5_t17_t18_ts_js_profiles_t17_precedence_and_wildcards` | PASS |
| `T19` | `p2a5_t19_rust_mini_ground_truth_and_macro_argument_call` | PASS |
| `T20` (R3, H3, H3-R1, G2) | `p2a5_t20_rust_t20_contexts_cfg_e0761_trait_dispatch_and_macros` + `p2a5_h3_r1_normalized_alias_occupancy_and_collisions` | PASS |
| `T21`–`T24` (R2, H2, H2-R1, G1, H4, H5) | `p2a5_t21_t22_t23_t24_r2_conservative_invalidation_and_full_equivalence` + `p2a5_h2_r1_manifest_projection_and_complete_graph_ir_equality` + `workspace_ir::tests::p2a5_t24_...` | PASS |
| `T28`–`T29` | `p2a5_t25_t26_t27_t28_polyglot_publish_owned_mmap_parity_abi_v1_and_dirty_sig_v2` + Gate `[9/12]` | PASS |
| `T30`–`T31` (H5) | `p2a5_t30_t31_dual_track_differential_parity_per_language_and_relation` | PASS |
| `T32` (H5) | `p2a5_t32_real_corpus_crates_jev_core_publish_and_determinism` | PASS |
| Epoch Lock | `p2a5_ast_v2_epoch1_golden_lock` (`tests/golden_fixtures/phase2a5/ast_v2_epoch1_golden.json`) | PASS |

## 6. Dual-Track Differential Parity Results (Unaggregated)

### Track 2 — Ground Truth (`normalize_and_compare.py`, `mode = ground_truth`)

| Fixture | Exhaustive? | Symbols (P / R / F1) | `calls` (P / R / F1) | `inherits` (P / R / F1) | Unannotated Relations |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `phase2a5/ts_app` (TypeScript) | Yes | 1.0 / 1.0 / **1.0** | 1.0 / 1.0 / **1.0** | 1.0 / 1.0 / **1.0** | Verified empty (`0` edges) |
| `phase2a5/js_app` (JavaScript/JSX) | Yes | 1.0 / 1.0 / **1.0** | 1.0 / 1.0 / **1.0** | — | Verified empty (`0` edges) |
| `phase2a5/rust_app` (Rust) | Yes | 1.0 / 1.0 / **1.0** | 1.0 / 1.0 / **1.0** | 1.0 / 1.0 / **1.0** | Verified empty (`0` edges) |
| `sample_repos/python_auth` | No | 1.0 / 1.0 / **1.0** | 0.6667 / 1.0 / 0.8 | — | Non-exhaustive (not empty) |
| `sample_repos/ts_service` | No | 0.8 / 1.0 / 0.8889 | 1.0 / 0.5 / 0.6667 | — | Non-exhaustive (direct edges verified in T16/T30) |
| `sample_repos/rust_mini` | No | 0.5714 / 1.0 / 0.7273 | 0.5 / 1.0 / 0.6667 | — | Non-exhaustive (not empty) |

### Track 1 — Raw Graphify 0.9.112 Comparison (`mode = graph_vs_graph`)

| Language / Repo | Symbols (P / R / F1) | `calls` (P / R / F1) | `imports_from` (P / R / F1) |
| :--- | :--- | :--- | :--- |
| TypeScript (`ts_service`) | 0.75 / 0.8571 / 0.8 | 0.0 / 0.0 / 0.0 | 0.0 / 0.0 / 0.0 |
| Rust (`rust_mini`) | 0.5556 / 0.7143 / 0.625 | 0.0 / 0.0 / 0.0 | 0.6667 / 0.6667 / 0.6667 |
| Python (`python_auth`) | 0.7 / 0.7 / 0.7 | 0.5 / 0.6 / 0.5455 | 0.25 / 0.5 / 0.3333 |

## 7. Reconciled Multi-Language Benchmark Statistics (`350` Samples, `0` Mismatches)

Source: `benchmarks/phase2a5_multilang_results.json` (10 runs after warmup per workload).

| Corpus | Files / Nodes / Edges / Bytes | `parse_and_ir_build` med / p95 (ms) | `csr_compile_and_serialize` med / p95 (ms) | `full_publish_cold` med / p95 (ms) | `publish_noop_reuse` med / p95 (ms) | `mmap_header_check` med / p95 (ms) | `mmap_full_validated_open` med / p95 (ms) | `csr_1hop_traversal` med / p95 (ms) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `ts_service` | 3 / 8 / 5 / 1584 | 0.81 / 1.132 | 0.01 / 0.012 | 21.565 / 27.868 | 2.967 / 3.924 | 0.688 / 0.88 | 0.699 / 0.938 | 0.006 / 0.006 |
| `rust_mini` | 2 / 9 / 6 / 1640 | 0.359 / 0.506 | 0.007 / 0.012 | 20.969 / 83.656 | 2.967 / 3.73 | 0.739 / 0.975 | 0.861 / 1.103 | 0.006 / 0.007 |
| `python_auth` | 3 / 10 / 11 / 1960 | 0.669 / 0.837 | 0.009 / 0.02 | 26.141 / 29.889 | 3.161 / 3.51 | 0.767 / 0.956 | 0.747 / 0.965 | 0.007 / 0.007 |
| `crates_jev_core` | 6 / 103 / 96 / 16728 | 26.379 / 27.155 | 0.093 / 0.131 | 54.216 / 57.288 | 3.159 / 12.012 | 0.777 / 0.942 | 0.832 / 1.073 | 0.036 / 0.042 |
| `synthetic_150_polyglot` | 150 / 353 / 589 / 56224 | 16.707 / 17.347 | 0.412 / 0.443 | 41.928 / 47.505 | 8.248 / 8.717 | 0.702 / 0.724 | 0.896 / 0.924 | 0.018 / 0.02 |

## 8. Carried-Forward Deferrals

- **Phase 2A.6:** Per-file TS/JS & Rust incremental local-only reuse optimization (currently conservative full-partition rebuild for correctness).
- **Phase 2A.4 Carry-Forwards:** `crates_jev_core` / `mmap_full_validated_open` performance investigation and native Windows scanner/publication/reader support (fail-closed).
