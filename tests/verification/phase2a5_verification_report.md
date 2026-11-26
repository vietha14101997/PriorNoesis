# Phase 2A.5 Verification Report — TypeScript, JavaScript & Rust Language Support (Residual Correction Round)

## 1. Authoritative Commit & Baseline Lineage

| Item | SHA |
| :--- | :--- |
| **Phase 2A.4 Accepted Code SHA (`v2.0-phase2a4-accepted`)** | `84d40823c0f371eb79ea1dd521e2165904ff86c0` |
| **Phase 2A.4 Accepted Evidence SHA** | `02e479258809435dcf5836e3c01ff9229f4d0cdf` |
| **Phase 2A.5 Initial Code Commit SHA** | `3709c5e21029504c53d42ef05da5a9e09f326c8a` |
| **Phase 2A.5 Hardening Code Commit SHA** | `a725aa4f8c47a5e6ee77314c70e19e5f522f8c60` |
| **Phase 2A.5 Baseline Evidence SHA (Parent of Residual Code Commit)** | `bc90c6732f98f6f37dd4d1e718beeb630b30529c` |
| **Phase 2A.5 Residual Correction Code Commit SHA** | `e4f8227b1bb6a31543f3da2780c2e6288dcde329` |
| **Phase 2A.5 Residual Correction Code Tree SHA** | `5d6ad7fe3a946e6f55e0240c7df83b69fe08b25e` |
| **External Fixtures Mode** | `JEV_REQUIRE_EXTERNAL_FIXTURES=1` |

## 2. Residual Correction Scope, Clean-Generation Policy & Protected-File Audit

### Residual Correction Code Commit Diff (`bc90c6732f98f6f37dd4d1e718beeb630b30529c..e4f8227b1bb6a31543f3da2780c2e6288dcde329`)

Exact 4 authorized code files modified (zero new dependencies, zero `Cargo.toml`/`Cargo.lock` edits, H1/H4/H5 preserved intact):

1. `crates/jev-graph/src/workspace_ir.rs` (H2-R1 shared disjoint `is_rust_manifest` / `is_ts_js_manifest` predicates, manifest projection on full & newly initialized partitions, exact basename delta routing)
2. `crates/jev-graph/src/ts_js_ir.rs` (H2-R1 `is_ts_js_manifest` projection in `build_full_from_map_with_manifests`, `apply_changes`, and `resolution_fp` hashing; fail-closed `tsconfig.json` `"extends"`)
3. `crates/jev-graph/src/rust_ir.rs` (H2-R1 `is_rust_manifest` projection in `build_full_from_map_with_manifests`, `apply_changes`, `discover_crates`, and `resolution_fp` hashing; H3-R1 `DepResolution::{Local, External, Unsupported}`, normalized alias collision precomputation across all declared dependencies before filtering, and combined normal/dev `test_deps` collision/consistency enforcement)
4. `crates/jev-graph/tests/phase2a5_multilang.rs` (H2-R1 and H3-R1 comprehensive positive and negative controls)

### Clean-Generation Policy & Protected-File Audit

- **Clean-Generation Policy:** `CURRENT_BUILDER_SEMANTICS_VER = 2` is retained for this unreleased Phase 2A.5 candidate; all verification tests and benchmarks run against fresh isolated `TempDir` graph-cache directories with zero reuse of superseded candidate generations.
- **Protected-File Audit:** `PROTECTED_FILE_SCOPE_CLEAN (36 changed files audited)` against `02e479258809435dcf5836e3c01ff9229f4d0cdf` — zero modifications to `docs/**`, `deny.toml`, `benchmarks/differential/normalize_and_compare.py`, `tests/golden_fixtures/{sample_repos,graphify_0_9_112,mutations}/**`, `crates/jev-{symbol,storage,core,judgment,client,locate,memory,anchor,hooks,cli}/**`, `crates/jev-graph/src/{python,python_ir,csr,mmap_view,publish,scanner}.rs`.

## 3. H2-R1 & H3-R1 Residual Closure Evidence (With Raw Pre/Post-Fix Counterexamples)

### H2-R1 (`P0`) — Disjoint Language-Specific Manifest Projection

- **Pre-Fix Raw Failure (`bc90c6732f98f6f37dd4d1e718beeb630b30529c`):**
  ```text
  test repros::repro_h2_r1_cargo_toml_mutation_stales_ts_resolution_fp ...
  H2-R1 inc  web.ts resolution_fp = 5a517d393db23a1f852b64004d73ae97
  H2-R1 full web.ts resolution_fp = 80df74859ff53b9ba4341662336fbed9
  assertion `left == right` failed: H2-R1 BUG REPRODUCED: Cargo.toml-only update left TS resolution_fp stale vs fresh full rebuild!
  ```
- **Post-Fix Raw Pass:**
  ```text
  test repros::repro_h2_r1_cargo_toml_mutation_stales_ts_resolution_fp ...
  H2-R1 inc  web.ts resolution_fp = 28f4583d5d4d1257fe589a3d8820c5a5
  H2-R1 full web.ts resolution_fp = 28f4583d5d4d1257fe589a3d8820c5a5
  ok
  ```
- **Closure:** Shared `is_rust_manifest` (`Cargo.toml`) and `is_ts_js_manifest` (`tsconfig.json`, `jsconfig.json`, `package.json`) predicates in `workspace_ir.rs` enforce disjoint projection across full init, incremental routing, new-partition init, direct `TsJsGraphBuilder` / `RustGraphBuilder` calls, and `resolution_fp` hashing; `tsconfig.json` `"extends"` fails closed. Verified in `p2a5_h2_r1_manifest_projection_and_complete_graph_ir_equality` across `Cargo.toml` and TS/JS manifest add/modify/remove, unrelated manifests, genuine no-op updates, direct builders, and complete `GraphIr` equality.

### H3-R1 (`P0`) — Complete Normalized Alias Occupancy & Collision Precomputation

- **Pre-Fix Raw Failure (`bc90c6732f98f6f37dd4d1e718beeb630b30529c`):**
  ```text
  test repros::repro_h3_r1_registry_and_local_normalized_alias_collision ...
  H3-R1 edges      = [("app/src/lib.rs::<module>#module", "engine_core/src/lib.rs::run#function", ImportsFrom), ("app/src/lib.rs::entry#function", "engine_core/src/lib.rs::run#function", Calls)]
  H3-R1 unresolved = {}
  H3-R1 BUG REPRODUCED: registry `engine-core = "1.0"` omitted before checking collision with `engine_core`!
  ```
- **Post-Fix Raw Pass:**
  ```text
  test repros::repro_h3_r1_registry_and_local_normalized_alias_collision ...
  H3-R1 edges      = []
  H3-R1 unresolved = {UnresolvedReference { file: "app/src/lib.rs", enclosing_symbol: Some("app/src/lib.rs::<module>#module"), line: 1, kind: Import, raw_target: "engine_core", reason: UnsupportedBuildConfig { detail: "unsupported or ambiguous dep spec 'engine_core'" } }}
  ok
  ```
- **Closure:** `rust_ir.rs` precomputes normalized alias counts across all declared dependency keys (registry, local, workspace-inherited, unsupported) before filtering, preserves `DepResolution::External` occupancy, and enforces combined normal/dev `test_deps` collision and identical-target consistency checks. Verified in `p2a5_h3_r1_normalized_alias_occupancy_and_collisions` across `[dependencies]`/`[dev-dependencies]`/`[build-dependencies]` registry+local collisions, cross-table normal/dev collisions, no silent normal-to-dev fallback, and unique valid local dependency positive controls.

### Prior Hardening Status Preserved

- **H1 (`P0-ID-2A5-01-R1`):** CLOSED (untouched, `p2a5_t15` PASS).
- **H4 (`P1-INC-2A5-01-R2`):** CLOSED (untouched, `p2a5_t21` PASS).
- **H5 (`P1-VG-2A5-01-R1`):** CLOSED (untouched, `p2a5_t30`–`T32` & 5 isolated-feature suites PASS).

## 4. Verification Gate Results (`12/12 PASS` on Code SHA `e4f8227b1bb6a31543f3da2780c2e6288dcde329`)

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
10. **Phase 2A.5 `P2A5-T01`–`T32` Suite:** `phase2a5_multilang` 16/16 PASS (includes `p2a5_h2_r1_...` and `p2a5_h3_r1_...`) + `workspace_ir::tests` 1/1 PASS + `csr::tests` 2/2 PASS + `ast_v2::tests` 1/1 PASS + `unified::disabled_lang_tests` 1/1 PASS + `unified::isolated_feature_runtime_tests` 1/1 PASS
11. **Dual-Track Differential Parity:** Verified in `p2a5_t30_t31_dual_track_differential_parity_per_language_and_relation`
12. **Multi-Language Benchmark:** `benchmarks/phase2a5_multilang_results.json` stamped with `code_sha = e4f8227b1bb6a31543f3da2780c2e6288dcde329`, `code_tree_sha = 5d6ad7fe3a946e6f55e0240c7df83b69fe08b25e`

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
| `T20` (R3, H3, H3-R1) | `p2a5_t20_rust_t20_contexts_cfg_e0761_trait_dispatch_and_macros` + `p2a5_h3_r1_normalized_alias_occupancy_and_collisions` | PASS |
| `T21`–`T24` (R2, H2, H2-R1, H4, H5) | `p2a5_t21_t22_t23_t24_r2_conservative_invalidation_and_full_equivalence` + `p2a5_h2_r1_manifest_projection_and_complete_graph_ir_equality` + `workspace_ir::tests::p2a5_t24_...` | PASS |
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
| `ts_service` | 3 / 8 / 5 / 1584 | 0.851 / 3.286 | 0.013 / 0.017 | 30.519 / 37.315 | 3.274 / 3.85 | 0.938 / 1.188 | 0.896 / 1.211 | 0.006 / 0.006 |
| `rust_mini` | 2 / 9 / 6 / 1640 | 0.408 / 0.467 | 0.007 / 0.012 | 21.09 / 24.014 | 3.058 / 3.715 | 0.817 / 1.064 | 0.745 / 1.007 | 0.006 / 0.006 |
| `python_auth` | 3 / 10 / 11 / 1960 | 0.667 / 0.798 | 0.01 / 0.013 | 23.039 / 27.002 | 2.895 / 3.382 | 0.757 / 0.868 | 0.75 / 0.84 | 0.007 / 0.007 |
| `crates_jev_core` | 6 / 103 / 96 / 16728 | 25.319 / 25.715 | 0.083 / 0.094 | 50.799 / 65.984 | 3.582 / 7.88 | 0.85 / 1.827 | 0.777 / 1.271 | 0.039 / 0.043 |
| `synthetic_150_polyglot` | 150 / 353 / 589 / 56224 | 16.757 / 17.841 | 0.417 / 0.451 | 44.915 / 48.026 | 9.097 / 9.839 | 0.761 / 0.912 | 0.867 / 0.961 | 0.018 / 0.02 |

## 8. Carried-Forward Deferrals

- **Phase 2A.6:** Per-file TS/JS & Rust incremental local-only reuse optimization (currently conservative full-partition rebuild for correctness).
- **Phase 2A.4 Carry-Forwards:** `crates_jev_core` / `mmap_full_validated_open` performance investigation and native Windows scanner/publication/reader support (fail-closed).
