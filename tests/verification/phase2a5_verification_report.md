# Phase 2A.5 Verification Report — TypeScript, JavaScript & Rust Language Support

## 1. Authoritative Commit & Baseline Lineage

| Item | SHA |
| :--- | :--- |
| **Phase 2A.4 Accepted Code SHA (`v2.0-phase2a4-accepted`)** | `84d40823c0f371eb79ea1dd521e2165904ff86c0` |
| **Phase 2A.4 Accepted Evidence SHA (Parent of 2A.5 Code Commit)** | `02e479258809435dcf5836e3c01ff9229f4d0cdf` |
| **Phase 2A.5 Code Commit SHA** | `3709c5e21029504c53d42ef05da5a9e09f326c8a` |
| **Phase 2A.5 Code Tree SHA** | `273efa5661c1b53dbe421a9cc2779c60c8bf8460` |
| **External Fixtures Mode** | `JEV_REQUIRE_EXTERNAL_FIXTURES=1` |

## 2. Changed-File Inventory & Protected-File Audit

Exact `git diff --name-only 02e479258809435dcf5836e3c01ff9229f4d0cdf..3709c5e21029504c53d42ef05da5a9e09f326c8a` (33 files):

- **Dependencies:** `Cargo.toml` (only `tree-sitter-typescript = "0.23.2"`, `tree-sitter-javascript = "0.25.0"`, `tree-sitter-rust = "0.24.2"`), `Cargo.lock`
- **`crates/jev-graph/`:**
  - `Cargo.toml` (`default = ["lang-python"]`, `tier1a-langs`, `lang-typescript`, `lang-javascript`, `lang-rust`)
  - `src/{lib,ast_v2,unified,ir,csr,scanner,publish}.rs`
  - New: `src/{ts_js,rust_lang,ts_js_ir,rust_ir,workspace_ir}.rs`
  - Tests & Examples: `tests/csr_generation_publication.rs` (1-line `call_graph = 0` adaptation on `readme.txt` fixture), `tests/phase2a5_multilang.rs`, `examples/bench_phase2a5_multilang.rs`, `examples/bench_graph_ir.rs` (minimal 8-line exhaustive `UnresolvedRefReason` match adaptation so `cargo clippy --workspace --all-targets -- -D warnings` compiles)
- **Verification Gate & Golden Fixtures:**
  - `scripts/run_phase2a5_gate.sh`
  - `tests/golden_fixtures/phase2a5/ast_v2_epoch1_golden.json`
  - `tests/golden_fixtures/phase2a5/{ts_app,js_app,rust_app}/...`
- **Protected-File Audit:** `PROTECTED_FILE_SCOPE_CLEAN (33 changed files audited)` — zero modifications to `docs/**`, `deny.toml`, `benchmarks/differential/normalize_and_compare.py`, `tests/golden_fixtures/{sample_repos,graphify_0_9_112,mutations}/**`, `crates/jev-{symbol,storage,core,judgment,client,locate,memory,anchor,hooks,cli}/**`, `crates/jev-graph/src/{python,python_ir}.rs`.

## 3. Verification Gate Results (`12/12 PASS`)

1. **Prior Acceptance Tags (`2A1..2A4`):** `TAGS_VERIFIED: 2A1..2A4 intact`
2. **Workspace + `tier1a-langs` + `--no-default-features` Tests:** 100% PASS (0 failed, 0 ignored)
3. **Strict Clippy (`-D warnings`) & Single-Language Checks:** PASS (`--workspace --all-targets`, `jev-graph --features tier1a-langs`, `--no-default-features`, `lang-python`, `lang-typescript`, `lang-javascript`, `lang-rust`)
4. **ADR-004 & Dependency Boundaries:** `MEMMAP2_DEPENDENTS_VERIFIED: ['gix-ref', 'jev-graph'] | TREE_SITTER=['0.25.10']`; `jev-symbol`, `jev-memory`, `jev-anchor`, `jev-hooks` free of `tree-sitter`/`rkyv`
5. **Online & Offline Release Builds (`jev-cli`):** PASS
6. **Zero-Network Audit (`jev-offline`):** `OFFLINE_TREE_CLEAN` (all 4 Tier 1A grammars present, zero network crates)
7. **`cargo deny check licenses bans sources` + Wildcard/Git Guard:** `bans ok, licenses ok, sources ok` (`EXTERNAL_DEP_WILDCARD_GUARD_CLEAN`)
8. **Docs Snapshot, Frozen `v1.3.3` Baseline & Protected Scope:** PASS (`JEV_REQUIRE_EXTERNAL_FIXTURES=1`)
9. **Phase 2A.1–2A.4 Regression Rerun:** `python_ast_v2` 16/16 PASS, `graph_ir_cross_file` 15/15 PASS, `csr_generation_publication` 26/26 PASS
10. **Phase 2A.5 `P2A5-T01`–`T32` Suite:** `phase2a5_multilang` 14/14 PASS + `csr::tests` 2/2 PASS + `ast_v2::tests` 1/1 PASS + `unified::disabled_lang_tests` 1/1 PASS
11. **Dual-Track Differential Parity:** Verified in `p2a5_t30_t31_dual_track_differential_parity_per_language_and_relation`
12. **Multi-Language Benchmark:** `benchmarks/phase2a5_multilang_results.json` stamped with `code_sha = 3709c5e21029504c53d42ef05da5a9e09f326c8a`, `code_tree_sha = 273efa5661c1b53dbe421a9cc2779c60c8bf8460`

## 4. `P2A5-T01`–`P2A5-T32` Traceability Matrix

| ID Range | Test Target | Result |
| :--- | :--- | :--- |
| `T01`, `T25`–`T27` | `csr::tests::p2a5_t01_t25_t26_t27_csr_no_default_features_multilang_and_rejections` + `p2a5_t25_t26_t27_t28_...` | PASS |
| `T02`–`T04` | Gate steps `[2/12]`–`[7/12]` (`--no-default-features`, single-lang checks, `jev-offline`, `cargo deny`) | PASS |
| `T05`–`T06` | `p2a5_t05_t06_ts_js_ast_v2_comments_pragmas_decorators_exports_directives` | PASS |
| `T07`–`T08` | `p2a5_t07_t08_jsx_literal_fidelity_and_parse_error_isolation` | PASS |
| `T09`–`T11` | `p2a5_t09_t10_t11_rust_ast_v2_attrs_impl_raw_strings_and_parse_isolation` | PASS |
| `T12`–`T14` | `p2a5_t12_t13_t14_canonical_identity_overloads_traits_and_collisions` + `ast_v2::tests::p2a5_t14_...` | PASS |
| `T15` (R1) | `p2a5_t15_r1_same_target_legacy_proof_and_no_silent_downgrade` + `unified::disabled_lang_tests::p2a5_t15_...` | PASS |
| `T16` | `p2a5_t16_ts_service_ground_truth_and_inferred_dispatch` | PASS |
| `T17`–`T18` (R3) | `p2a5_t17_t18_ts_js_profiles_t17_precedence_and_wildcards` | PASS |
| `T19` | `p2a5_t19_rust_mini_ground_truth_and_macro_argument_call` | PASS |
| `T20` (R3) | `p2a5_t20_rust_t20_contexts_cfg_e0761_trait_dispatch_and_macros` | PASS |
| `T21`–`T24` (R2) | `p2a5_t21_t22_t23_t24_r2_conservative_invalidation_and_full_equivalence` | PASS |
| `T28`–`T29` | `p2a5_t25_t26_t27_t28_polyglot_publish_owned_mmap_parity_abi_v1_and_dirty_sig_v2` + Gate `[9/12]` | PASS |
| `T30`–`T31` | `p2a5_t30_t31_dual_track_differential_parity_per_language_and_relation` | PASS |
| `T32` | `p2a5_t32_real_corpus_crates_jev_core_publish_and_determinism` | PASS |
| Epoch Lock | `p2a5_ast_v2_epoch1_golden_lock` (`tests/golden_fixtures/phase2a5/ast_v2_epoch1_golden.json`) | PASS |

## 5. Dual-Track Differential Parity Results (Unaggregated)

### Track 2 — Ground Truth (`normalize_and_compare.py`, `mode = ground_truth`)

| Fixture | Exhaustive? | Symbols (P / R / F1) | `calls` (P / R / F1) | `inherits` (P / R / F1) |
| :--- | :--- | :--- | :--- | :--- |
| `phase2a5/ts_app` (TypeScript) | Yes | 1.0 / 1.0 / **1.0** | 1.0 / 1.0 / **1.0** | 1.0 / 1.0 / **1.0** |
| `phase2a5/js_app` (JavaScript/JSX) | Yes | 1.0 / 1.0 / **1.0** | 1.0 / 1.0 / **1.0** | — |
| `phase2a5/rust_app` (Rust) | Yes | 1.0 / 1.0 / **1.0** | 1.0 / 1.0 / **1.0** | 1.0 / 1.0 / **1.0** |
| `sample_repos/python_auth` | No | 1.0 / 1.0 / **1.0** | 0.6667 / 1.0 / 0.8 | — |
| `sample_repos/ts_service` | No | 0.8 / 1.0 / 0.8889 | 1.0 / 0.5 / 0.6667 | — |
| `sample_repos/rust_mini` | No | 0.5714 / 1.0 / 0.7273 | 0.5 / 1.0 / 0.6667 | — |

*Note on non-exhaustive `sample_repos/`:* All annotated symbols achieve `1.0` recall; `ts_service/ground_truth.json:L11` uses file-level `"service.test.ts"` without `::`, which `normalize_and_compare.py` cannot match directly against `service.test.ts::service.test.ts` (verified directly in `P2A5-T16`).

### Track 1 — Raw Graphify 0.9.112 Comparison (`mode = graph_vs_graph`)

| Language / Repo | Symbols (P / R / F1) | `calls` (P / R / F1) | `imports_from` (P / R / F1) |
| :--- | :--- | :--- | :--- |
| TypeScript (`ts_service`) | 0.75 / 0.8571 / 0.8 | 0.0 / 0.0 / 0.0 | 0.0 / 0.0 / 0.0 |
| Rust (`rust_mini`) | 0.5556 / 0.7143 / 0.625 | 0.0 / 0.0 / 0.0 | 0.6667 / 0.6667 / 0.6667 |
| Python (`python_auth`) | 0.7 / 0.7 / 0.7 | 0.5 / 0.6 / 0.5455 | 0.25 / 0.5 / 0.3333 |

*Delta note:* Graphify 0.9.112 labels methods as `.verify()`, omits `rust_mini` `check_payload -> StrictVerifier::verify`, and emits `contains`/`method` structural edges.

## 6. Reconciled Multi-Language Benchmark Statistics (`350` Samples, `0` Mismatches)

Source: `benchmarks/phase2a5_multilang_results.json` (10 runs after warmup per workload).

| Corpus | Files / Nodes / Edges / Bytes | `parse_and_ir_build` med / p95 (ms) | `csr_compile_and_serialize` med / p95 (ms) | `full_publish_cold` med / p95 (ms) | `publish_noop_reuse` med / p95 (ms) | `mmap_header_check` med / p95 (ms) | `mmap_full_validated_open` med / p95 (ms) | `csr_1hop_traversal` med / p95 (ms) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `ts_service` | 3 / 8 / 5 / 1584 | 0.511 / 1.369 | 0.01 / 0.015 | 28.005 / 30.977 | 3.651 / 3.952 | 0.827 / 1.357 | 0.858 / 1.275 | 0.005 / 0.013 |
| `rust_mini` | 2 / 9 / 6 / 1640 | 0.434 / 0.641 | 0.007 / 0.016 | 24.952 / 29.196 | 3.415 / 4.637 | 1.035 / 1.695 | 1.029 / 1.625 | 0.006 / 0.033 |
| `python_auth` | 3 / 10 / 11 / 1960 | 0.64 / 1.245 | 0.01 / 0.017 | 24.601 / 29.333 | 3.552 / 3.974 | 0.804 / 1.736 | 0.879 / 1.233 | 0.007 / 0.007 |
| `crates_jev_core` | 6 / 103 / 96 / 16728 | 27.488 / 28.226 | 0.084 / 0.092 | 51.523 / 90.93 | 3.279 / 3.687 | 0.74 / 0.956 | 0.833 / 1.053 | 0.036 / 0.039 |
| `synthetic_150_polyglot` | 150 / 353 / 589 / 56224 | 17.499 / 19.797 | 0.411 / 0.424 | 46.581 / 51.994 | 11.821 / 12.799 | 0.866 / 1.129 | 1.117 / 1.414 | 0.018 / 0.019 |
