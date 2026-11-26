# Phase 2A.5 Verification Report — TypeScript, JavaScript & Rust Language Support (Hardening Round)

## 1. Authoritative Commit & Baseline Lineage

| Item | SHA |
| :--- | :--- |
| **Phase 2A.4 Accepted Code SHA (`v2.0-phase2a4-accepted`)** | `84d40823c0f371eb79ea1dd521e2165904ff86c0` |
| **Phase 2A.4 Accepted Evidence SHA** | `02e479258809435dcf5836e3c01ff9229f4d0cdf` |
| **Phase 2A.5 Initial Code Commit SHA** | `3709c5e21029504c53d42ef05da5a9e09f326c8a` |
| **Phase 2A.5 Baseline Evidence SHA (Parent of Hardening Code Commit)** | `06674f2c8e1137a1de47bb7108f540f0d26c9838` |
| **Phase 2A.5 Hardening Code Commit SHA** | `a725aa4f8c47a5e6ee77314c70e19e5f522f8c60` |
| **Phase 2A.5 Hardening Code Tree SHA** | `1e026bdd5ee2bf7475f2b496e3f635708e308abe` |
| **External Fixtures Mode** | `JEV_REQUIRE_EXTERNAL_FIXTURES=1` |

## 2. Hardening Scope, Owner Ratification & Protected-File Audit

### Hardening Code Commit Diff (`06674f2c8e1137a1de47bb7108f540f0d26c9838..a725aa4f8c47a5e6ee77314c70e19e5f522f8c60`)

Exact 6 authorized code files modified (zero new dependencies, zero `Cargo.toml`/`Cargo.lock` edits):

1. `crates/jev-graph/src/unified.rs` (H1 restricted ASCII-post-comment-strip replay + legacy hash binding; H5 isolated-feature runtime matrix)
2. `crates/jev-graph/src/workspace_ir.rs` (H2 authoritative manifest retention & transactional commit; H4 untouched-partition reuse; H5 T24 private post-merge fault-injection rollback unit test)
3. `crates/jev-graph/src/rust_ir.rs` (H3 removal of name-only fallback & verified path + raw Cargo package identity; H4 truthful conservative full-partition rebuild counters; invariant `unresolved_counts` reconciliation from deduplicated `BTreeSet`)
4. `crates/jev-graph/src/ts_js_ir.rs` (H4 truthful conservative full-partition rebuild counters)
5. `crates/jev-graph/tests/phase2a5_multilang.rs` (H1–H5 adversarial regressions, valid inline Cargo manifest keys in T20, strengthened T30 precision/recall/empty-set/positive-edge checks, strengthened T32 reordered & reversed incremental determinism)
6. `scripts/run_phase2a5_gate.sh` (H5 execution of `--no-default-features` and all four isolated language-feature `--lib` runtime suites)

### Cumulative Protected-File Audit & Scope Ratification

- **Owner Scope Ratification:** The prior 8-line `UnresolvedRefReason` enum exhaustiveness adaptation in `crates/jev-graph/examples/bench_graph_ir.rs` (from initial Code Commit `3709c5e21029504c53d42ef05da5a9e09f326c8a`) was formally ratified by Owner GO with zero additional edits to that file.
- **Protected-File Audit:** `PROTECTED_FILE_SCOPE_CLEAN (36 changed files audited)` against `02e479258809435dcf5836e3c01ff9229f4d0cdf` — zero modifications to `docs/**`, `deny.toml`, `benchmarks/differential/normalize_and_compare.py`, `tests/golden_fixtures/{sample_repos,graphify_0_9_112,mutations}/**`, `crates/jev-{symbol,storage,core,judgment,client,locate,memory,anchor,hooks,cli}/**`, `crates/jev-graph/src/{python,python_ir,csr,mmap_view,publish,scanner}.rs`.

## 3. H1–H5 Closure Evidence (Pre-Fix Failure → Post-Fix Pass)

| ID | Finding | Pre-Fix Reproduction | Post-Fix Resolution & Verification |
| :--- | :--- | :--- | :--- |
| **H1** | `P0-ID-2A5-01-R1` | Preceding `"function\u{00a0}run() { return 1; }"` + `export function run() { return 2; }` falsely returned `AnchorUnchanged` + `Some(AnchorUpgrade)` (`sha1:1032ee4227141f09` != `sha1:cd40519752cf332c`). | **CLOSED:** Strict ASCII-post-comment-strip replay (`is_regex_ascii_ws` including `\x0b`/`\x0c`, exact `pat3` anchor/backtracking, `legacy_v1::skip_balanced_delim` reuse, double-strip & prefix guards, exact saved `fp_v1_legacy` binding). Verified in scratch repro (`VerificationUnavailable`, `upgrade: None`) and `p2a5_t15` (distinct/identical NBSP, `\x0b`, non-ASCII code, UTF-8 comment controls preserved). |
| **H2** | `P0-INC-2A5-01-R1` | Workspace with `helper.py` + `tsconfig.json` (`NodeNext`) + `crate_a/Cargo.toml` + `crate_b/Cargo.toml` lost manifests on first `.ts`/`.rs` `apply_changes` (`inc.graph() != full.graph()`). | **CLOSED:** `WorkspaceGraphBuilder` retains normalized `manifests`, passes complete `&next_manifests` to newly initialized partitions, and commits `graph`/`manifests`/sub-builders atomically after validation. Verified in scratch repro and `p2a5_t21` (absence, manifest-only edits, first arrival, empty-to-populated, full equality). |
| **H3** | `P0-RES-2A5-01-R1` | Both `alias_b = { path = "../does_not_exist", package = "crate-b" }` (H3a) and `wrong_dep = { path = "../crate_b" }` (H3b) falsely emitted `crate_a -> crate_b` call edges. | **CLOSED:** Deleted `dir_by_name` and name-only fallback; separated raw Cargo identity from Rust `-` → `_` identifiers; verified declared path + raw package identity for normal, renamed, and unambiguous enclosing `[workspace.dependencies]`. Verified in scratch repro (H3a/H3b fail closed to `UnsupportedBuildConfig`) and `p2a5_t20` (hyphen/underscore mismatch, duplicates, positive controls). |
| **H4** | `P1-INC-2A5-01-R2` | TS/JS & Rust `apply_changes` populated `unchanged_reused_files` while executing full-partition rebuilds. | **CLOSED:** Intentional Phase 2A.5 conservative full-partition rebuilds truthfully set `conservative_fallback_triggered = true`, report all rebuilt partition files in `reparsed_files` & `reresolved_files`, report zero reuse for rebuilt partitions, genuinely reuse untouched partitions, and short-circuit true no-op updates. Per-file TS/JS/Rust reuse optimization remains deferred to Phase 2A.6. |
| **H5** | `P1-VG-2A5-01-R1` | Missing independent P/R, exhaustive-empty checks, real `apply_changes` rollback test, reordered determinism, and JS/Rust single-feature runtime execution. | **CLOSED:** Strengthened `p2a5_t30` (independent P/R/F1, explicit relation sets, exhaustive empty-set verification, direct non-exhaustive edge checks), `p2a5_t24` (`workspace_ir::tests` private post-merge fault injection), `p2a5_t32` (dir/fwd/rev/reversed-incremental `GraphIr` & CSR byte equality), and 5 isolated-feature `--lib` runtime suites in `unified.rs` & `run_phase2a5_gate.sh`. |

## 4. Verification Gate Results (`12/12 PASS` on Hardening Code SHA `a725aa4f8c47a5e6ee77314c70e19e5f522f8c60`)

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
10. **Phase 2A.5 `P2A5-T01`–`T32` Suite:** `phase2a5_multilang` 14/14 PASS + `workspace_ir::tests` 1/1 PASS + `csr::tests` 2/2 PASS + `ast_v2::tests` 1/1 PASS + `unified::disabled_lang_tests` 1/1 PASS + `unified::isolated_feature_runtime_tests` 1/1 PASS
11. **Dual-Track Differential Parity:** Verified in `p2a5_t30_t31_dual_track_differential_parity_per_language_and_relation`
12. **Multi-Language Benchmark:** `benchmarks/phase2a5_multilang_results.json` stamped with `code_sha = a725aa4f8c47a5e6ee77314c70e19e5f522f8c60`, `code_tree_sha = 1e026bdd5ee2bf7475f2b496e3f635708e308abe`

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
| `T20` (R3, H3) | `p2a5_t20_rust_t20_contexts_cfg_e0761_trait_dispatch_and_macros` | PASS |
| `T21`–`T24` (R2, H2, H4, H5) | `p2a5_t21_t22_t23_t24_r2_conservative_invalidation_and_full_equivalence` + `workspace_ir::tests::p2a5_t24_...` | PASS |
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
| `ts_service` | 3 / 8 / 5 / 1584 | 0.397 / 0.535 | 0.008 / 0.012 | 22.104 / 23.12 | 2.838 / 3.123 | 0.873 / 1.113 | 0.794 / 1.125 | 0.006 / 0.006 |
| `rust_mini` | 2 / 9 / 6 / 1640 | 0.39 / 0.44 | 0.007 / 0.01 | 22.003 / 23.037 | 3.005 / 3.577 | 0.784 / 1.175 | 0.716 / 0.953 | 0.006 / 0.019 |
| `python_auth` | 3 / 10 / 11 / 1960 | 0.683 / 0.833 | 0.009 / 0.015 | 21.071 / 23.212 | 2.745 / 3.643 | 0.746 / 1.075 | 0.807 / 1.277 | 0.007 / 0.007 |
| `crates_jev_core` | 6 / 103 / 96 / 16728 | 26.612 / 26.835 | 0.083 / 0.091 | 49.449 / 59.868 | 3.361 / 3.777 | 0.935 / 2.908 | 0.86 / 1.184 | 0.037 / 0.04 |
| `synthetic_150_polyglot` | 150 / 353 / 589 / 56224 | 17.1 / 17.448 | 0.422 / 0.474 | 44.156 / 46.099 | 9.372 / 10.07 | 0.704 / 0.75 | 0.956 / 1.28 | 0.018 / 0.019 |

## 8. Carried-Forward Deferrals

- **Phase 2A.6:** Per-file TS/JS & Rust incremental local-only reuse optimization (currently conservative full-partition rebuild for correctness).
- **Phase 2A.4 Carry-Forwards:** `crates_jev_core` / `mmap_full_validated_open` performance investigation and native Windows scanner/publication/reader support (fail-closed).
