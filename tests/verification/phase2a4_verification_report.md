# Phase 2A.4 Verification Report — Residual Hardening & Option A1 Closure

## 1. Release Identification & Provenance

- **Hardening Code Commit SHA:** `b0f4e758fb33cc8da0a92c3e9e8fb76d6bbe5665`
- **Hardening Code Tree SHA:** `9d06cc30459b21affe85ff879203304d5170da68`
- **Baseline Code SHA:** `0f37563dae9f191b97af87047f2ec21d5e72fecc`
- **Baseline Evidence SHA:** `a6bdf9b890196661a005edcc528d9bbaa3505077` (direct parent of `b0f4e758fb33cc8da0a92c3e9e8fb76d6bbe5665`)
- **Required External Fixtures:** `JEV_REQUIRE_EXTERNAL_FIXTURES=1` (`../jev-suite-installer` present; all frozen checksums verified)
- **Hardening Code Scope (10 files, `deny.toml` & `Cargo.lock` unchanged):**
  - `Cargo.toml` (Option A1: pinned `version = "2.0.0-alpha.0"` on all 10 internal workspace path dependencies)
  - `crates/jev-storage/src/lib.rs` (`StorageError::UnsupportedPlatform`)
  - `crates/jev-storage/src/graph_store.rs` (`DurabilityStatus::UnconfirmedReuse`, `graphs_dir`+`snapshots/` `0700`+`uid` checks, `.jev` `0400` `(mode & 0o277) == 0` check, `manifest.json` `0600` check, non-Unix fail-closed)
  - `crates/jev-graph/src/scanner.rs` (component-wise `openat(..., O_DIRECTORY | O_NOFOLLOW)` root open with macOS `/private/{var,tmp,etc}` alias handling, `on_before_root_component` TOCTOU hook, `normalize_rel_path_str` mismatch/collision rejection, non-Unix `UnsupportedPlatformNoFollow`)
  - `crates/jev-graph/src/csr.rs` (exact 1 `<path>::<module>#module` node per `.py`/`.pyi` file, spoofed module marker rejection, posting target module-node validation, removed `.unwrap_or(ns)` fallback, `OwnedCsrView::from_bytes_with_expectation` / `from_aligned_bytes`)
  - `crates/jev-graph/src/mmap_view.rs` (`pub unsafe fn` on all `MmapCsrView` mapping constructors, safe bounded `OwnedCsrView::{open_latest, open_latest_with_hook, open_for_manifest, open_for_manifest_with_max_bytes, from_reader_bounded}`)
  - `crates/jev-graph/src/publish.rs` (`GenerationIdOverflow` via `checked_add(1)`, `OwnedCsrView::open_for_manifest` + `DurabilityStatus::UnconfirmedReuse` on fast-exit, post-lock GC & `BeforePostLockGc` hook gated strictly on `DurabilityStatus::Confirmed`)
  - `crates/jev-graph/tests/csr_generation_publication.rs` (`unsafe` `MmapCsrView` wrappers, split `T25`, `p2a4_h1`–`p2a4_h6` regression suite)
  - `crates/jev-graph/examples/bench_phase2a4_csr.rs` (`unsafe` `MmapCsrView` wrappers, `code_sha` & `code_tree_sha` JSON metadata)
  - `scripts/run_phase2a4_gate.sh` (Gate 4 `memmap2` resolved direct-dependent audit, Gate 7 `cargo deny check licenses bans sources` + structured external/git/internal-path guard, Gate 8 automated protected-file scope audit)

---

## 2. Residual Finding Closure Table (`H1`–`H6`)

| Finding ID | Micro-Fix | Implementation Location | Regression Test(s) | Status |
| :--- | :--- | :--- | :--- | :--- |
| `P0-PUB-2A4-02-R1` | `H1` | `crates/jev-graph/src/publish.rs` | `p2a4_h1_dirsync_failed_skips_gc_and_retains_prior_gen`, `T25` | **CLOSED** |
| `P0-PUB-2A4-02-R2` | `H2` | `crates/jev-storage/src/graph_store.rs`, `crates/jev-graph/src/publish.rs` | `p2a4_h2_reuse_reports_unconfirmed_reuse_and_skips_gc` | **CLOSED** |
| `P0-SCAN-2A4-01-R1` | `H3` | `crates/jev-graph/src/scanner.rs`, `crates/jev-storage/src/graph_store.rs` | `p2a4_h3_scanner_rejects_symlink_parent_root_toctou_and_path_collisions` | **CLOSED** |
| `P1-FS-2A4-01-R1` | `H4` | `crates/jev-graph/src/mmap_view.rs`, `crates/jev-graph/src/csr.rs`, `crates/jev-storage/src/graph_store.rs` | `p2a4_h4_owned_view_parity_permissions_and_bounded_reads`, `p2a4_t03_mmap_view_no_default_features_open_latest` | **CLOSED** |
| `P1-CSR-2A4-01-R1` / `P1-VAL-2A4-01-R1` | `H5` | `crates/jev-graph/src/csr.rs` | `p2a4_h5_module_node_and_posting_target_validation` | **CLOSED** |
| `P1-GC-2A4-01` | `H6` | `crates/jev-graph/src/publish.rs` | `p2a4_h6_generation_id_overflow_preserves_manifest_and_snapshot` | **CLOSED** |

---

## 3. Pre-Fix Runtime Failure Evidence (Baseline `0f37563`) vs. Post-Fix PASS (`b0f4e75`)

### 3.1 Verbatim Pre-Fix Runtime Assertion Failures on `0f37563`

```text
running 6 tests

thread 'prefix_h3_symlinked_root_must_be_rejected_fail_closed' (24035178) panicked at crates/jev-graph/tests/tmp_prefix_repro.rs:87:5:
H3: symlinked root must be rejected fail-closed without canonicalize

thread 'prefix_h5_python_file_without_module_node_must_fail_validation' (24035180) panicked at crates/jev-graph/tests/tmp_prefix_repro.rs:142:5:
H5: Python file with 0 module nodes must fail snapshot validation

H6: u64::MAX generation must fail: PublishResult { outcome: Published { generation_id: 18446744073709551615, ... }, durability: Confirmed, ... }

thread 'prefix_h2_reuse_must_report_unconfirmed_reuse_not_confirmed' (24035177) panicked at crates/jev-graph/tests/tmp_prefix_repro.rs:70:5:
assertion `left != right` failed: H2: reuse fast-exit must not claim DurabilityStatus::Confirmed without dir sync
  left: "Confirmed"
 right: "Confirmed"

thread 'prefix_h4_permissive_snapshot_file_mode_must_be_rejected' (24035179) panicked at crates/jev-graph/tests/tmp_prefix_repro.rs:102:5:
H4: permissive 0o644 snapshot file must be rejected

thread 'prefix_h1_dirsync_failed_must_retain_gen1_and_skip_gc' (24035176) panicked at crates/jev-graph/tests/tmp_prefix_repro.rs:56:5:
H1: DirSyncFailed must skip GC and retain gen-1 snapshot

test result: FAILED. 0 passed; 6 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.08s
```

### 3.2 Verbatim Post-Fix PASS Excerpts (`tests/verification/phase2a4_gate_log.txt`)

```text
TAGS_VERIFIED: 2A1->9c06a2ff3e6e8c3a7bd21243793dabc32bb1471f | 2A2->611048678f966fdbcd0aeffba066e88b0a6091db | 2A3->92c0855731a88977079642dd24bea952c62c09a5
test result: ok. 24 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.32s
test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.49s
test result: ok. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.11s
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
MEMMAP2_DEPENDENTS_VERIFIED: ['gix-ref', 'jev-graph']
ADR004_BOUNDARIES_CLEAN
OFFLINE_TREE_CLEAN
bans ok, licenses ok, sources ok
EXTERNAL_DEP_WILDCARD_GUARD_CLEAN
PROTECTED_FILE_SCOPE_CLEAN (10 changed files audited)
=== ALL PHASE 2A.4 VERIFICATION GATES PASSED ===
```

---

## 4. Dependency Policy (Option A1), Scope Audit & Documented Limitations

- **Option A1 Dependency Pinning:** Added `version = "2.0.0-alpha.0"` to all 10 internal workspace path dependency declarations in root `Cargo.toml`. `deny.toml` remains unchanged with strict `wildcards = "deny"`. `Cargo.lock` is unchanged.
- **`cargo deny check licenses bans sources`:** `bans ok, licenses ok, sources ok`.
- **External Wildcard / Git / Internal Path Guard:** `EXTERNAL_DEP_WILDCARD_GUARD_CLEAN` verified 0 external wildcard dependencies, 0 Git dependencies, and all 10 `jev-*` workspace dependencies resolving to local workspace paths.
- **`memmap2` Resolved Direct-Dependent Audit:** `MEMMAP2_DEPENDENTS_VERIFIED: ['gix-ref', 'jev-graph']` (no unexpected direct dependents).
- **Protected-File & Frozen Checksums Audit:** `PROTECTED_FILE_SCOPE_CLEAN (10 changed files audited)`; `docs/docs_snapshot_manifest.sha256` and `tests/baseline_v1_3_3_manifest.sha256` all `OK`.
- **Documented Limitation (Deferred Platform Support):** Native Windows scanner/publication/reader safety is explicitly deferred fail-closed (`SnapshotScanError::UnsupportedPlatformNoFollow`, `StorageError::UnsupportedPlatform`). Non-Unix graph operations never fall back to path-based traversal or report `DurabilityStatus::Confirmed` from a no-op `sync_dir`.

---

## 5. Reconciled Workspace Test Totals (114/114 + 3/3)

| Crate / Target | Passed | Failed | Ignored | Notes |
| :--- | ---: | ---: | ---: | :--- |
| `jev-anchor` (lib) | 0 | 0 | 0 | |
| `jev-cli` (bin + 4 integration suites) | 21 | 0 | 0 | `4 + 5 + 1 + 11` |
| `jev-client` (lib + `contract_v1_jev_client`) | 11 | 0 | 0 | `0 + 11` |
| `jev-core` (lib) | 5 | 0 | 0 | |
| `jev-graph` (lib) | 4 | 0 | 0 | |
| `jev-graph` (`csr_generation_publication`) | 24 | 0 | 0 | Excludes 2 nested subprocess helper invocations |
| `jev-graph` (`graph_ir_cross_file`) | 15 | 0 | 0 | |
| `jev-graph` (`python_ast_v2`) | 16 | 0 | 0 | |
| `jev-hooks` (lib) | 0 | 0 | 0 | |
| `jev-judgment` (lib) | 3 | 0 | 0 | |
| `jev-locate` (lib) | 0 | 0 | 0 | |
| `jev-memory` (lib + `contract_v1_memory`) | 10 | 0 | 0 | `1 + 9` |
| `jev-storage` (lib) | 2 | 0 | 0 | |
| `jev-symbol` (lib) | 3 | 0 | 0 | |
| **Total Workspace (`--workspace --tests`)** | **114** | **0** | **0** | All 108 prior tests + `p2a4_h1`–`p2a4_h6` |
| `jev-graph --lib --no-default-features` | **3** | **0** | **0** | |

---

## 6. Reconciled Benchmark Results (`benchmarks/phase2a4_csr_results.json`)

All 240 raw samples (4 corpora × 6 workloads × 10 runs) reconcile exactly with conventional median and nearest-rank p95, stamped with `code_sha = b0f4e758fb33cc8da0a92c3e9e8fb76d6bbe5665` and `code_tree_sha = 9d06cc30459b21affe85ff879203304d5170da68`.

| Corpus | Files / Nodes / Edges | Bytes (B/node, B/edge) | `csr_compile_and_serialize` (med / p95 ms) | `full_publish_cold` (med / p95 ms) | `publish_noop_reuse` (med / p95 ms) | `mmap_header_check` (med / p95 ms) | `mmap_full_validated_open` (med / p95 ms) | `csr_1hop_traversal` (med / p95 ms) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `python_auth` | 3 / 10 / 11 | 1,960 (196.00 / 178.18) | 0.015 / 0.022 | 21.768 / 29.443 | 1.148 / 1.893 | 0.200 / 0.312 | 0.202 / 0.228 | 0.007 / 0.007 |
| `jev_suite_installer_scripts` | 4 / 252 / 621 | 53,760 (213.33 / 86.57) | 0.370 / 0.381 | 314.672 / 336.165 | 2.002 / 2.252 | 0.365 / 1.366 | 0.375 / 0.655 | 0.076 / 0.086 |
| `synthetic_50_modules` | 50 / 151 / 246 | 22,256 (147.39 / 90.47) | 0.148 / 0.152 | 32.981 / 45.863 | 2.591 / 4.674 | 0.192 / 0.205 | 0.265 / 0.388 | 0.017 / 0.023 |
| `synthetic_200_modules` | 200 / 601 / 996 | 87,960 (146.36 / 88.31) | 0.679 / 0.704 | 52.987 / 58.743 | 8.712 / 9.177 | 0.189 / 0.250 | 0.483 / 0.597 | 0.018 / 0.019 |
