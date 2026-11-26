# Phase 2A.4 Verification Report — Immutable CSR & Graph Generation Publication

- **Status:** VERIFIED — 10/10 VERIFICATION GATES PASSED (awaiting GPT Final Engineering Acceptance)
- **Code Commit (`HEAD^`):** `0f37563dae9f191b97af87047f2ec21d5e72fecc`
- **Code Tree SHA:** `a8fe9387fcd6bdf1977bd398bde1d425c455159d`
- **Prior Acceptance Tags Verified:**
  - `v2.0-phase2a1-accepted` -> `9c06a2ff3e6e8c3a7bd21243793dabc32bb1471f`
  - `v2.0-phase2a2-accepted` -> `611048678f966fdbcd0aeffba066e88b0a6091db`
  - `v2.0-phase2a3-accepted` -> `92c0855731a88977079642dd24bea952c62c09a5`
- **Evidence Artifacts:**
  - `tests/verification/phase2a4_gate_log.txt`
  - `tests/verification/phase2a4_verification_report.md`
  - `benchmarks/phase2a4_csr_results.json`

---

## 1. Round 1 Design Finding Closure Matrix (8/8 Resolved)

| Finding | Severity | Implementation Location(s) | Test Coverage | Status |
|---|---|---|---|---|
| **P0-FMT-2A4-01** | P0 | `crates/jev-graph/src/csr.rs` (`encode_preamble`, `decode_preamble`, `serialize_framed_snapshot`, `validate_framed_snapshot` Stage 1 & Stage 4 zeroed archived checksums + 9-field equality) | `p2a4_t07_..._t23_t29_layer_isolated_corruption_and_non_circular_framing` | RESOLVED |
| **P0-PUB-2A4-01** | P0 | `crates/jev-graph/src/publish.rs` (`manifest_matches_for_reuse` + `MmapCsrView::open_for_manifest` live 6-stage validation under `build.lock`; `builder_semantics_ver` check) | `p2a4_t24_fast_exit_noop_and_corrupt_missing_snapshot_recovery` | RESOLVED |
| **P0-SCAN-2A4-01** | P0 | `crates/jev-graph/src/scanner.rs` (Unix `open(O_DIRECTORY\|O_CLOEXEC)` + `fstatat(AT_SYMLINK_NOFOLLOW)` + `openat(O_NOFOLLOW\|O_NONBLOCK\|O_CLOEXEC)` + handle `fstat` + RAII `DirGuard`; Windows `FILE_FLAG_OPEN_REPARSE_POINT`) | `p2a4_t20_unreadable_file_and_dir_fail_closed`, `p2a4_t21_t27_symlink_fifo_and_deterministic_toctou_mutation`, `p2a4_plan_review_matrix_completions_...` | RESOLVED |
| **P0-PUB-2A4-02** | P0 | `crates/jev-storage/src/graph_store.rs` (`prepare_manifest_tmp`, `commit_manifest_tmp` via `tempfile::NamedTempFile::persist`, `confirm_dir_sync`) + `crates/jev-graph/src/publish.rs` (`DurabilityStatus`, `GcReport`, no post-commit rollback) | `p2a4_t14_t15_t16_t25_real_subprocess_crash_recovery_and_commit_point_faults` | RESOLVED |
| **P1-CSR-2A4-01** | P1 | `crates/jev-graph/src/csr.rs` (`GraphNodeRef.kind` via `SymbolKey::from_canonical_string`, `ast_fp = [0; 8]` on clean module nodes, `archived_search_terms` `file_id -> module NodeId`, 1:1 `CompactEdge` multiplicity) + `crates/jev-graph/src/mmap_view.rs` | `p2a4_t02_t28_complete_csr_projection_fidelity_corpora_and_search`, `p2a4_plan_review_matrix_completions_...` | RESOLVED |
| **P1-VAL-2A4-01** | P1 | `crates/jev-graph/src/csr.rs` (`validate_framed_snapshot` 6 stages, closed `CompactFileCapability` tables, `0 = Unassigned` community sentinel, full 5-tuple edge symmetry, `OwnedCsrView::from_bytes` aligned copy) + `crates/jev-graph/src/ir.rs` (`GraphIr::validate_invariants`) | `p2a4_t07_..._t23_t29_layer_isolated_corruption_and_non_circular_framing`, `p2a4_t13_expanded_graph_ir_validator`, `p2a4_plan_review_matrix_completions_...` | RESOLVED |
| **P1-GC-2A4-01** | P1 | `crates/jev-storage/src/graph_store.rs` (`max_on_disk_generation_including_tmp`, `cleanup_stale_tmp_under_lock`, post-lock `gc_old_generations` fail-closed on invalid manifest, cutoff `K < min(published_by_me, manifest_gen)`) | `p2a4_t26_concurrent_post_lock_gc_vs_newer_writer_interleaving`, `gc_abort_on_invalid_manifest_and_simulated_sharing_violation` | RESOLVED |
| **P1-FS-2A4-01** | P1 | `crates/jev-storage/src/graph_store.rs` (`ensure_strict_private_dir` `0700` + `uid`/`mode` check, `open_manifest_nofollow`, `open_snapshot_nofollow`, `finalize_readonly_file` `0400`) + `crates/jev-storage/src/locks.rs` (`WorktreeBuildLock` stable inode) + `crates/jev-graph/src/mmap_view.rs` (`open_latest_header_only`, `unsafe` arbitrary-path API) | `p2a4_t09_manifest_tampering_and_path_traversal`, `p2a4_t17_active_mmap_reader_survives_gc_and_lock_inode_stable`, `p2a4_plan_review_matrix_completions_...` | RESOLVED |

---

## 2. D1–D7 Architectural Compliance

- **D1 (Non-Circular Framing):** 128-byte fixed little-endian `IndexHeader` preamble (`[0..128]`) + `rkyv 0.8` archived payload (`[128..EOF]`); archived `header_checksum` and `payload_blake3` strictly `[0; 8]` / `[0; 32]` and validated; 9 non-checksum metadata fields verified equal.
- **D2 (`rkyv 0.8` Pointer Width):** `pointer_width_64` + `bytecheck` + `little_endian`; compile-time alignment assertion `PREAMBLE_SIZE.is_multiple_of(align_of::<ArchivedCsrGraphSnapshot>())` and `CURRENT_ABI_FLAGS` verification.
- **D3 (Option A — `CompactFileCapability`):** Parallel `file_capabilities: Vec<CompactFileCapability>` (`len == files.len()`) with closed `u8` encoding tables validated in Stage 6, preserving lossless `FileCapability` while keeping `manifest.json` `<= 1024` bytes.
- **D4 (Owner-Approved Non-Git / Unborn `git_oid_len = 0`):** `read_git_head_oid_bytes` distinguishes `Sha1([u8; 20])`, `Sha256([u8; 32])`, `NotGitRepo`, and `UnbornHead` (`git_oid_len = 0`, zeroed `git_head_oid`) while failing closed on Git discovery/HEAD/ref errors. Verified on real `git init --object-format=sha1` and `--object-format=sha256` repos.
- **D5 (`worktree_id`):** Per-worktree `wt_<blake3_128_hex(canonical_worktree_root)>`, verified distinct across `git worktree add` linked worktrees while preserving shared `$GIT_COMMON_DIR` `store_key`.
- **D6 (Deferred Fields):** `community_id = 0` (`Unassigned`), `community_names = []`; `terms = []`, `term_idf_q16 = []`, `posting_offsets = [0]`, `posting_file_ids = []`, `posting_scores_q16 = []` (with populated `search_terms` tested via `OwnedCsrView`); `ir_cache.sqlite` deferred to Phase 2A.5+.
- **D7 (Edge Projection):** Deterministic 5-tuple `(src_id, dst_id, relation, confidence, source_line)` projection; `EdgeProvenance.kind`/`evidence` remain IR-only metadata; `outgoing_compact_edges` / `incoming_compact_edges` exposed.

---

## 3. Workspace Test & 10-Gate Verification Summary

Executed via `JEV_REQUIRE_EXTERNAL_FIXTURES=1 bash scripts/run_phase2a4_gate.sh > tests/verification/phase2a4_gate_log.txt 2>&1` on Code Commit `0f37563dae9f191b97af87047f2ec21d5e72fecc` (exit code `0`, `=== ALL PHASE 2A.4 VERIFICATION GATES PASSED ===`):

- **[1/10] Acceptance Tags:** `v2.0-phase2a1-accepted`, `v2.0-phase2a2-accepted`, `v2.0-phase2a3-accepted` verified.
- **[2/10] Workspace Tests — 108/108 passed, 0 failed, 0 ignored, 0 filtered** (plus **3/3** `jev-graph --lib --no-default-features`):
  - `contract_v1_anchor_hooks`: 4/4
  - `migration_and_storage`: 5/5
  - `phase1_soak_and_latency`: 1/1
  - `phase2a2_unified_resolver`: 11/11
  - `contract_v1_jev_client`: 11/11
  - `jev-core` (lib): 5/5 (includes `p2a4_t30_worktree_id_and_real_git_oid_variants`)
  - `jev-graph` (lib): 4/4 (includes `p2a4_t03_csr_no_default_features_roundtrip` & `p2a4_t03_mmap_view_no_default_features_open_latest`)
  - `csr_generation_publication`: 18/18 (covers `P2A4-T01`–`T30`, including real subprocess `abort()` crash recovery in `T14`–`T16` and 2-process `build.lock` contention in `T18`)
  - `graph_ir_cross_file`: 15/15
  - `python_ast_v2`: 16/16
  - `jev-judgment` (lib): 3/3
  - `jev-memory` (lib): 1/1
  - `contract_v1_memory`: 9/9
  - `jev-storage` (lib): 2/2
  - `jev-symbol` (lib): 3/3
  - `jev-graph --lib --no-default-features`: 3/3 (`csr_validator`, `p2a4_t03_csr_no_default_features_roundtrip`, `p2a4_t03_mmap_view_no_default_features_open_latest`)
- **[3/10] Strict Clippy & Feature Check:** `cargo clippy --workspace --all-targets -- -D warnings` + `cargo check -p jev-graph --no-default-features` — PASS.
- **[4/10] ADR-004 Boundaries:** `ADR004_BOUNDARIES_CLEAN` (`jev-symbol`, `jev-memory`, `jev-anchor`, `jev-hooks` have 0 `tree-sitter` and 0 `rkyv`).
- **[5/10] Online & Offline Release Builds:** `jev-cli` online & offline builds — PASS.
- **[6/10] Zero-Network Dependency Audit:** `OFFLINE_TREE_CLEAN`.
- **[7/10] License & Source Audit:** `cargo deny check licenses sources` -> `licenses ok, sources ok`.
- **[8/10] Frozen Checksums:** `docs_snapshot_manifest.sha256` & `baseline_v1_3_3_manifest.sha256` — PASS.
- **[9/10] Phase 2A.3 Cross-File Regression:** `graph_ir_cross_file` 15/15 PASS.
- **[10/10] Phase 2A.4 CSR Benchmark:** `benchmarks/phase2a4_csr_results.json` generated cleanly.

---

## 4. Benchmark Summary (`benchmarks/phase2a4_csr_results.json`)

Conventions (`VG-2A3-02`): `median_ms` = conventional even-count average `(sorted[n/2 - 1] + sorted[n/2]) / 2.0`; `p95_ms` = nearest-rank `ceil(0.95 * n) - 1`; `N = 10` measured runs per workload.

| Corpus | Files / Nodes / Edges | Snapshot Bytes (B/node, B/edge) | CSR Compile Median / P95 (ms) | Full Publish Cold Median / P95 (ms) | No-Op Reuse Median / P95 (ms) | Mmap Header Check Median / P95 (ms) | Mmap Validated Open Median / P95 (ms) | 1-Hop Traversal Median / P95 (ms) |
|---|---|---|---|---|---|---|---|---|
| `python_auth` | 3 / 10 / 11 | 1,960 (196.00, 178.18) | 0.012 / 0.017 | 20.434 / 21.997 | 1.563 / 2.008 | 0.430 / 0.587 | 0.386 / 0.492 | 0.007 / 0.008 |
| `jev_suite_installer_scripts` | 4 / 252 / 621 | 53,760 (213.33, 86.57) | 0.388 / 0.540 | 316.445 / 321.627 | 1.935 / 3.010 | 0.596 / 2.644 | 0.668 / 1.243 | 0.079 / 0.087 |
| `synthetic_50_modules` | 50 / 151 / 246 | 22,256 (147.39, 90.47) | 0.149 / 0.157 | 33.475 / 40.872 | 3.593 / 8.950 | 0.258 / 0.296 | 0.272 / 0.312 | 0.017 / 0.017 |
| `synthetic_200_modules` | 200 / 601 / 996 | 87,960 (146.36, 88.31) | 0.688 / 0.803 | 60.003 / 71.137 | 9.907 / 10.549 | 0.201 / 0.247 | 0.506 / 0.626 | 0.018 / 0.018 |

---

## 5. Dependency & Documented Limitations Disclosure

1. **Dependencies:** Added `rkyv = "0.8"` (`MIT`), `memmap2 = "0.9"` (`MIT OR Apache-2.0`, already present in `Cargo.lock` transitively via `gix-ref`), and `libc = "0.2"` (`MIT OR Apache-2.0`, already present in `Cargo.lock`). `rkyv` is strictly isolated to `jev-graph`. `cargo deny check licenses sources` passes cleanly; `OFFLINE_TREE_CLEAN` confirmed.
2. **`mmap` Trust Boundary:** External mutation or truncation of an actively mapped `.jev` file outside the JEV protocol causes **Rust Undefined Behavior** (including `SIGBUS` or torn reads). Mitigated by `0700` private cache dirs, `0400` read-only finalized snapshots, descriptor-anchored `O_NOFOLLOW` opens, and immutable-after-publish discipline.
3. **Observational vs Atomic Filesystem Snapshot:** Pre/post `WorktreeSnapshotDigest` provides bounded observational quiescence consistency (`MAX_SNAPSHOT_CONSISTENCY_RETRIES = 3`), not an atomic OS filesystem snapshot.
4. **Windows Verification Scope:** Native tests ran on macOS (`aarch64-apple-darwin`). Windows `ERROR_SHARING_VIOLATION` (OS error 32) Safe GC behavior is verified via simulated OS error injection (`gc_abort_on_invalid_manifest_and_simulated_sharing_violation`) and is not claimed as native Windows CI execution.
5. **Deferred Scope:** Leiden community clustering (`community_id = 0`, `community_names = []`), BM25 inverted postings, `ir_cache.sqlite` persistence, non-Python languages, and `jev index` CLI remain deferred to subsequent phases.
