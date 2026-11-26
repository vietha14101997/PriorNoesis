# Phase 2A.4 Verification Report — Final Residual Closure (`H4-R1` & `H5-R1`)

## 1. Release Identification & Provenance

- **Final Residual Code Commit SHA:** `84d40823c0f371eb79ea1dd521e2165904ff86c0`
- **Final Residual Code Tree SHA:** `1c274c90a8d26c2e314b8f801cb20eb025e77b08`
- **Prior Accepted Hardening Code SHA:** `b0f4e758fb33cc8da0a92c3e9e8fb76d6bbe5665` (Evidence SHA `4b37d04c6602c0f0d1107b221fb4ad60b7b8d185`, direct parent of `84d4082`)
- **Required External Fixtures:** `JEV_REQUIRE_EXTERNAL_FIXTURES=1` (`../jev-suite-installer` present; all frozen checksums verified)
- **Final Residual Code Scope (exactly 3 authorized files):**
  - `crates/jev-storage/src/graph_store.rs` (`H4-R1`: `open_dir_componentwise_nofollow` with top-level macOS `/var`/`/tmp`/`/etc` OS-alias restriction only, `open_worktree_leaf_nofollow` & `sync_dir` using component-wise no-follow, `ensure_strict_private_dir` rewritten via `openat(..., O_DIRECTORY | O_NOFOLLOW)` + `mkdirat(..., 0o700)` + reopen-and-validate + target-only `uid`/`fchmod(0o700)`)
  - `crates/jev-graph/src/csr.rs` (`H5-R1`: `SnapshotValidationError::FileKindCapabilityMismatch` enforcing exact `path` ↔ `FileKind` ↔ `FileCapability.language` consistency in `validate_framed_snapshot`)
  - `crates/jev-graph/tests/csr_generation_publication.rs` (`p2a4_h4_r1_symlinked_cache_ancestor_rejected`, `p2a4_h5_r1_path_kind_capability_consistency_and_empty_postings`, updated `p2a4_h5` subcases (2) & (5))

---

## 2. Residual Closure Table (`H4-R1`, `H5-R1`, and Preserved `H1`–`H6`)

| Finding ID | Closure Scope | Implementation Location | Regression Test(s) | Status |
| :--- | :--- | :--- | :--- | :--- |
| `H4-R1` | Component-wise cache ancestor no-follow & `mkdirat` reopen | `crates/jev-storage/src/graph_store.rs` | `p2a4_h4_r1_symlinked_cache_ancestor_rejected` | **CLOSED** |
| `H5-R1` | Exact `path` / `FileKind` / `FileCapability.language` cross-check | `crates/jev-graph/src/csr.rs` | `p2a4_h5_r1_path_kind_capability_consistency_and_empty_postings` | **CLOSED** |
| `H1`–`H3`, `H6`, `H4` (mmap/Owned), `H5` (module/fallback), `Option A1` | Previously accepted & preserved | `b0f4e758fb33cc8da0a92c3e9e8fb76d6bbe5665` | `p2a4_h1`–`p2a4_h6`, `T01`–`T30` | **CLOSED (PRESERVED)** |

---

## 3. Pre-Fix Runtime Failure Evidence (`b0f4e75`) vs. Post-Fix PASS (`84d4082`)

### 3.1 Verbatim Pre-Fix Runtime Assertion Failures on `b0f4e75`

```text
running 2 tests

thread 'prefix_h5_r1_python_path_unknown_kind_empty_postings_must_fail' (24130941) panicked at crates/jev-graph/tests/tmp_r1_prefix_repro.rs:93:5:
H5-R1: Python path with Unknown kind, python capability, 0 module nodes, and empty postings must fail

thread 'prefix_h4_r1_symlinked_cache_ancestor_must_be_rejected' (24130940) panicked at crates/jev-graph/tests/tmp_r1_prefix_repro.rs:44:5:
H4-R1: symlinked cache ancestor must be rejected (open_err=false, dir_err=false)

failures:
    prefix_h4_r1_symlinked_cache_ancestor_must_be_rejected
    prefix_h5_r1_python_path_unknown_kind_empty_postings_must_fail

test result: FAILED. 0 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s
```

### 3.2 Verbatim Post-Fix PASS Excerpts (`tests/verification/phase2a4_gate_log.txt`)

```text
TAGS_VERIFIED: 2A1->9c06a2ff3e6e8c3a7bd21243793dabc32bb1471f | 2A2->611048678f966fdbcd0aeffba066e88b0a6091db | 2A3->92c0855731a88977079642dd24bea952c62c09a5
test result: ok. 26 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.36s
test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.54s
test result: ok. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.14s
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
MEMMAP2_DEPENDENTS_VERIFIED: ['gix-ref', 'jev-graph']
ADR004_BOUNDARIES_CLEAN
OFFLINE_TREE_CLEAN
bans ok, licenses ok, sources ok
EXTERNAL_DEP_WILDCARD_GUARD_CLEAN
PROTECTED_FILE_SCOPE_CLEAN (13 changed files audited)
=== ALL PHASE 2A.4 VERIFICATION GATES PASSED ===
```

---

## 4. Dependency Policy, Scope Audit & Documented Limitations

- **Option A1 & `cargo deny check licenses bans sources`:** `bans ok, licenses ok, sources ok`; `EXTERNAL_DEP_WILDCARD_GUARD_CLEAN` (0 external wildcards, 0 Git deps, all 10 `jev-*` internal deps pinned locally).
- **`memmap2` Direct-Dependent Audit:** `MEMMAP2_DEPENDENTS_VERIFIED: ['gix-ref', 'jev-graph']`.
- **Protected-File & Frozen Checksums:** `PROTECTED_FILE_SCOPE_CLEAN (13 changed files audited)`; `docs/docs_snapshot_manifest.sha256` & `tests/baseline_v1_3_3_manifest.sha256` all `OK`.
- **Documented Limitation:** Native Windows scanner/publication/reader safety remains explicitly deferred fail-closed (`UnsupportedPlatformNoFollow` / `UnsupportedPlatform`).

---

## 5. Reconciled Workspace Test Totals (116/116 + 3/3)

| Crate / Target | Passed | Failed | Ignored | Notes |
| :--- | ---: | ---: | ---: | :--- |
| `jev-anchor` (lib) | 0 | 0 | 0 | |
| `jev-cli` (bin + 4 integration suites) | 21 | 0 | 0 | `4 + 5 + 1 + 11` |
| `jev-client` (lib + `contract_v1_jev_client`) | 11 | 0 | 0 | `0 + 11` |
| `jev-core` (lib) | 5 | 0 | 0 | |
| `jev-graph` (lib) | 4 | 0 | 0 | |
| `jev-graph` (`csr_generation_publication`) | 26 | 0 | 0 | Excludes 2 nested subprocess helper invocations |
| `jev-graph` (`graph_ir_cross_file`) | 15 | 0 | 0 | |
| `jev-graph` (`python_ast_v2`) | 16 | 0 | 0 | |
| `jev-hooks` (lib) | 0 | 0 | 0 | |
| `jev-judgment` (lib) | 3 | 0 | 0 | |
| `jev-locate` (lib) | 0 | 0 | 0 | |
| `jev-memory` (lib + `contract_v1_memory`) | 10 | 0 | 0 | `1 + 9` |
| `jev-storage` (lib) | 2 | 0 | 0 | |
| `jev-symbol` (lib) | 3 | 0 | 0 | |
| **Total Workspace (`--workspace --tests`)** | **116** | **0** | **0** | All 114 prior tests + `p2a4_h4_r1` & `p2a4_h5_r1` |
| `jev-graph --lib --no-default-features` | **3** | **0** | **0** | |

---

## 6. Reconciled Benchmark Results (`benchmarks/phase2a4_csr_results.json`)

All 240 raw samples (4 corpora × 6 workloads × 10 runs) reconcile exactly with conventional median and nearest-rank p95, stamped with `code_sha = 84d40823c0f371eb79ea1dd521e2165904ff86c0` and `code_tree_sha = 1c274c90a8d26c2e314b8f801cb20eb025e77b08`.

| Corpus | Files / Nodes / Edges | Bytes (B/node, B/edge) | `csr_compile_and_serialize` (med / p95 ms) | `full_publish_cold` (med / p95 ms) | `publish_noop_reuse` (med / p95 ms) | `mmap_header_check` (med / p95 ms) | `mmap_full_validated_open` (med / p95 ms) | `csr_1hop_traversal` (med / p95 ms) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `python_auth` | 3 / 10 / 11 | 1,960 (196.00 / 178.18) | 0.017 / 0.021 | 30.981 / 54.868 | 3.475 / 4.103 | 0.823 / 1.015 | 0.804 / 0.945 | 0.007 / 0.012 |
| `jev_suite_installer_scripts` | 4 / 252 / 621 | 53,760 (213.33 / 86.57) | 0.369 / 0.383 | 336.108 / 347.060 | 3.551 / 9.089 | 0.822 / 1.176 | 0.929 / 1.282 | 0.074 / 0.078 |
| `synthetic_50_modules` | 50 / 151 / 246 | 22,256 (147.39 / 90.47) | 0.148 / 0.153 | 37.349 / 44.626 | 5.139 / 5.784 | 0.740 / 1.059 | 0.831 / 1.162 | 0.016 / 0.016 |
| `synthetic_200_modules` | 200 / 601 / 996 | 87,960 (146.36 / 88.31) | 0.678 / 0.739 | 54.367 / 57.060 | 41.044 / 108.775 | 0.994 / 4.481 | 3.424 / 5.079 | 0.018 / 0.018 |
