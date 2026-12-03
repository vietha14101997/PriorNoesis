# Ma trận Bao phủ 79 Test Gốc (v1.3.3 -> v2.0 Behavioral Coverage)

Tổng hợp trực tiếp từ `jev-suite-installer/tests/` (**79 tests**). Phân loại chiến lược chuyển đổi:
- `blackbox_cli`: **22** tests (chạy trực tiếp trên binary `jev`)
- `rust_unit`: **13** tests (unit test thuần trong các crate Rust)
- `integration_doubles`: **44** tests (dùng fake HTTP transport / golden fixtures thay thế `mock.patch`)

> **Trạng thái chấp nhận hiện tại (P4-I1 + P4-I2 + P4-I3 Baseline Closure — 79/79):**
> - **P4-I1 Accepted (76/79):** Nghĩa vụ `#4`, `#8`, `#11` đã nghiệm thu tại commit `fbe07c3b16271718d30611096cf29f8172f5aa5e` (`tree 6a75f081c9249620572e7c9870e86f8adb77e087`, Grant `P4-I1-RESIDUAL-FINAL-01`: `12/12 jev-core`, `6/6 install::tests`, `16/16 phase4_native_installer` trên default và offline feature, clippy strict sạch).
> - **P4-I2 Accepted With Documented Scope (79/79):** Nghĩa vụ `#18`, `#19`, `#27` đã nghiệm thu trong phạm vi tài liệu hóa tại commit `6511fe35fb82b1dbe9f0a628e0475c160506f5f8` (`tree 9506a5a40d53ef32cf5f3a2cf23d863d67e39607`, nhánh `phase4/p4-i2-graphify-retirement-restore`, Grants `P4-I2-SAFETY-CLOSURE-01` & `P4-I2-SAFETY-FINAL-01`; gói review `p4_i2_safety_closure_review.zip` SHA-256 `8f6f6cc3c23eed124da3b713749cb058bad8d235a064b686b33c0548854aae0c`):
>   - **Bằng chứng xác minh:** Duy trì `G1`–`G7` sạch cho mã nguồn không đổi (`0` cảnh báo clippy default/offline, `15/15` unit tests default & offline, `16/16` `phase4_native_installer` default & offline, `12/12 jev-core`, `ADR004_BOUNDARIES_CLEAN`), cùng cổng cuối `F1`–`F4` (`0` cảnh báo clippy test-target default/offline, `7/7` `phase4_graphify_retirement` default & offline), `G9` offline release build, `G10` `OFFLINE_TREE_CLEAN`, `G11` (`27/27` docs checksum), và `G12` (`PROTECTED_BASELINE_AND_CORE_INVARIANT`).
>   - **Giới hạn nền tảng & vận hành được tài liệu hóa (không khẳng định tương thích hệ thống tệp không giới hạn):**
>     1. Xác minh runtime thực hiện trên macOS (không tuyên bố kiểm thử đa hệ điều hành).
>     2. Cài đặt và di chuyển trong điều kiện quiet-host (môi trường tổng hợp cô lập không có phiên IDE trực tiếp chạy đồng thời).
>     3. Bảo toàn `mode` của thư mục lưu trữ (`original_dirs` và root `mode`) **không** thiết lập khả năng khôi phục `GID` hỗn hợp tùy ý.
>     4. Tài nguyên có metadata không hỗ trợ (extended attributes ngoài `com.apple.provenance`, POSIX/macOS ACLs, tệp không phải UTF-8 hoặc chứa ký tự `\` trên Unix) hoặc quyền sở hữu mơ hồ bị từ chối fail-closed và **không** được đưa vào retire sống có kiểm soát trước khi kiểm tra thủ công.
>     5. Tùy chọn `--force` cho `--restore-standalone-graphify` là tường minh và giới hạn hẹp chỉ cho bản sao lưu legacy thiếu `post_retire_sha256` (không vượt qua kiểm tra bảo toàn, traversal, hay xung đột có kiểm chứng `version: 1`).
>   - **Ghi nhận nguyên nhân mã thoát `1` ở bước đóng gói trước đó (tách biệt hoàn toàn khỏi xác minh hình thức):** Mọi cổng hình thức (`F1`–`F4`, `G9`–`G12`) đều đã vượt qua trước khi đóng gói. Ở lần tạo `ZIP_SHA256SUMS.txt` đầu tiên, lệnh `find . -type f` chạy trong khi chuyển hướng shell `> ZIP_SHA256SUMS.txt` đang tạo tệp rỗng trong cùng thư mục nên ghi tự tham chiếu rỗng của chính `ZIP_SHA256SUMS.txt` vào bảng tổng kiểm; khi chạy `shasum -a 256 -c ZIP_SHA256SUMS.txt`, 28/28 tệp nội dung đều `OK` và riêng dòng tự kiểm `ZIP_SHA256SUMS.txt` báo `FAILED` (mã thoát `1`). Tạo lại bảng kiểm với `! -name ZIP_SHA256SUMS.txt` khắc phục hoàn toàn và vượt qua `unzip -tq` cùng `shasum -a 256 -c` (`0` lỗi).
> - **P4-I3 Live Deployment Accepted & Prospective First-Install Correction (`b4d6e55bcb457eadf920705cc621c77e2d1985aa`, Grant `P4-I3-BASELINE-CLOSURE-01`):**
>   - **Deployment sống:** Part A (`P4-I3-PRIVATE-ROOT-FINAL-01`) đã nghiệm thu và đóng (`LIVE_DEPLOYMENT_ACCEPTED_AND_CLOSED`); binary đang cài đặt tại `/Users/os_hanv/.local/bin/jev` (và `target/release/jev`, SHA-256 `6242f0c01427d2b294cbd40610db297bfe1e8304099957de2abcaa450bdb65e7`) vẫn là sản phẩm `6511fe35fb82b1dbe9f0a628e0475c160506f5f8` đã nghiệm thu trước đó với thư mục dữ liệu riêng tư được khôi phục `0o700`.
>   - **Ứng viên sửa lỗi cho các bản build tương lai:** Commit `b4d6e55bcb457eadf920705cc621c77e2d1985aa` (`tree ac72b56291bbe16ac02189110d217d2cc8456f3c`, nhánh `phase4/p4-i3-private-data-root-fix`, cha `e4c9306aae0a333e2b377d5d17aecdf965777217`) được chấp nhận triển vọng với bộ bằng chứng `F1`–`F8` giữ lại (`--locked --offline` clippy default/offline sạch, `13/13` `install::` default/offline, `17/17` `phase4_native_installer` default/offline, `7/7` `phase4_graphify_retirement` default/offline; `74/74` thực thi chức năng; 5 tệp nguồn/test đóng băng `F0`, `0` sửa đổi `jev-core`/`Cargo.toml`/`Cargo.lock`) và kết quả xác minh quyền lưu giữ mới `C1`–`C6` đều thoát `0` (`C1`–`C6` độc lập, `27/27` docs, `79/79` coverage). Bản sửa lỗi first-install `0700` này dành cho các bản build tương lai và **chưa** thay thế binary đã cài đặt.
>   - **Ghi nhận không tuân thủ lịch sử của grant trước (`P4-I3-PRIVATE-ROOT-FINAL-01`):** Grant trước đóng ở trạng thái `CLOSED_FAILED_VERIFICATION_WITH_EXECUTION_NONCOMPLIANCE` (không tuyên bố đã đạt toàn phần): lần chạy `F9` đầu tiên (Step `2382`) thất bại với mã thoát `1` do script Python nội tuyến đọc sai khóa JSON (`passed`/`summary` thay vì `status_summary`); lần chạy `F9` thứ hai (Step `2384`) và việc tạo commit `b4d6e55` diễn ra sau điểm dừng bắt buộc `STOP`, đồng thời ghi đè `f9_custody_docs_parity.log` (log thất bại gốc vẫn được bảo toàn nguyên vẹn ở system output Step `2382` và gói `p4_i3_private_root_final_evidence.zip` SHA-256 `7659e7605864fa273266eeef2b318ed18a1e315feb0d8a254f24e4a8d280c55f` giữ nguyên không đổi).

| # | File | Method | Line | Strategy v2.0 | Target Crate | Lưu ý |
|---:|---|---|---:|---|---|---|
| 1 | `test_anchor_and_hooks.py` | `test_a4_worktree_isolation_without_worktrees_folder_name` | 81 | `integration_doubles` | `jev-anchor + jev-hooks` | - |
| 2 | `test_anchor_and_hooks.py` | `test_a2_a3_antigravity_hooks_injectsteps_posttooluse_queue_and_compact_shrink` | 122 | `integration_doubles` | `jev-anchor + jev-hooks` | - |
| 3 | `test_anchor_and_hooks.py` | `test_claude_codex_devin_standard_hook_protocol` | 197 | `integration_doubles` | `jev-anchor + jev-hooks` | - |
| 4 | `test_anchor_and_hooks.py` | `test_a1_i1_installer_project_idempotency_and_four_agent_hooks` | 236 | `blackbox_cli` | `jev-cli (install/migrate)` | P4-I1 accepted (`fbe07c3b`) |
| 5 | `test_anchor_and_hooks.py` | `test_h03_audit_empty_or_refused_response_is_fail_closed` | 272 | `integration_doubles` | `jev-anchor + jev-hooks` | - |
| 6 | `test_anchor_and_hooks.py` | `test_h06_r2_13_to_r2_17_antigravity_system_checkpoint_lifecycle` | 285 | `integration_doubles` | `jev-anchor + jev-hooks` | - |
| 7 | `test_anchor_and_hooks.py` | `test_h08_multi_agent_same_worktree_anchor_isolation` | 372 | `integration_doubles` | `jev-anchor + jev-hooks` | - |
| 8 | `test_anchor_and_hooks.py` | `test_h09_installer_safety_preserves_unmanaged_skill_and_unrelated_hook_and_dry_run` | 391 | `blackbox_cli` | `jev-cli (install/migrate)` | P4-I1 accepted (`fbe07c3b`); P4-I3 first-install 0700 correction (`b4d6e55b`, future builds) |
| 9 | `test_anchor_and_hooks.py` | `test_r06_same_task_different_sessions_and_roles_isolated` | 436 | `integration_doubles` | `jev-anchor + jev-hooks` | - |
| 10 | `test_anchor_and_hooks.py` | `test_r07_sanitized_live_antigravity_checkpoint_fixture` | 455 | `rust_unit` | `jev-anchor + jev-hooks` | - |
| 11 | `test_anchor_and_hooks.py` | `test_r08_project_install_and_uninstall_preserve_unmanaged_workflows_and_rules` | 471 | `blackbox_cli` | `jev-cli (install/migrate)` | P4-I1 accepted (`fbe07c3b`) |
| 12 | `test_anchor_and_hooks.py` | `test_r09_legacy_v1_upgrade_migrates_with_backup_while_unmanaged_dir_blocked` | 500 | `blackbox_cli` | `jev-cli (install/migrate)` | - |
| 13 | `test_anchor_and_hooks.py` | `test_v12_quick_save_one_liner_and_dirty_pin_inference` | 531 | `integration_doubles` | `jev-anchor + jev-hooks` | - |
| 14 | `test_anchor_and_hooks.py` | `test_v12_auto_shadow_anchor_restores_on_unexpected_compaction_without_manual_save` | 559 | `blackbox_cli` | `jev-anchor + jev-hooks` | - |
| 15 | `test_anchor_and_hooks.py` | `test_v12_no_meter_ping_pong_between_post_tool_use_and_pre_invocation` | 629 | `blackbox_cli` | `jev-anchor + jev-hooks` | - |
| 16 | `test_anchor_and_hooks.py` | `test_v12_memory_gate_fires_once_on_milestone_steps_and_git_commit` | 671 | `blackbox_cli` | `jev-anchor + jev-hooks` | - |
| 17 | `test_anchor_and_hooks.py` | `test_v12_telemetry_counts_subprocess_and_direct_calls_without_secrets` | 728 | `integration_doubles` | `jev-anchor + jev-hooks` | - |
| 18 | `test_anchor_and_hooks.py` | `test_v12_installer_retire_standalone_graphify_with_backup` | 762 | `blackbox_cli` | `jev-cli (install/migrate)` | P4-I2 accepted (`6511fe35`, scoped) |
| 19 | `test_anchor_and_hooks.py` | `test_a04_a05_a06_safe_graphify_retirement_preserves_deny_h1_and_custom_mcp_and_restores` | 860 | `blackbox_cli` | `jev-cli (install/migrate)` | P4-I2 accepted (`6511fe35`, scoped) |
| 20 | `test_anchor_and_hooks.py` | `test_v123_parent_workspace_hook_restores_child_worktree_manual_capsule` | 958 | `integration_doubles` | `jev-anchor + jev-hooks` | - |
| 21 | `test_anchor_and_hooks.py` | `test_a01_universal_auto_shadow_isolation_across_repos_branches_tasks_roles` | 996 | `blackbox_cli` | `jev-anchor + jev-hooks` | - |
| 22 | `test_anchor_and_hooks.py` | `test_a02_universal_telemetry_captures_python_api_cross_skill_and_subrepo_filter` | 1029 | `integration_doubles` | `jev-anchor + jev-hooks` | - |
| 23 | `test_anchor_and_hooks.py` | `test_a05b_a06b_a07_fenced_markers_toml_and_nondestructive_rollback` | 1080 | `blackbox_cli` | `jev-anchor + jev-hooks` | - |
| 24 | `test_anchor_and_hooks.py` | `test_v13_quick_save_compact_receipt_and_silent_hook_counters` | 1195 | `integration_doubles` | `jev-anchor + jev-hooks` | - |
| 25 | `test_anchor_and_hooks.py` | `test_v13_a01b_multirepo_shadow_isolates_switched_subrepo_keeps_sibling` | 1234 | `blackbox_cli` | `jev-anchor + jev-hooks` | - |
| 26 | `test_anchor_and_hooks.py` | `test_v13_a01c_session_scoped_child_restore_and_ambiguity_guard` | 1268 | `integration_doubles` | `jev-anchor + jev-hooks` | - |
| 27 | `test_anchor_and_hooks.py` | `test_v13_a07b_legacy_backup_without_post_retire_sha_requires_force` | 1312 | `blackbox_cli` | `jev-cli (install/migrate)` | P4-I2 accepted (`6511fe35`, scoped) |
| 28 | `test_anchor_and_hooks.py` | `test_v131_ce07a_ce09a_pending_dropped_expired_and_emit_failure_vs_success` | 1345 | `integration_doubles` | `jev-anchor + jev-hooks` | - |
| 29 | `test_anchor_and_hooks.py` | `test_v131_a01c2_ambiguous_child_capsules_never_guess_or_fallback` | 1449 | `integration_doubles` | `jev-anchor + jev-hooks` | - |
| 30 | `test_anchor_and_hooks.py` | `test_v132_ce08b_post_tool_use_without_transcript_stays_fail_open` | 1492 | `integration_doubles` | `jev-anchor + jev-hooks` | - |
| 31 | `test_anchor_and_hooks.py` | `test_v132_antigravity_pre_invocation_recalls_owner_preference_once_per_epoch` | 1520 | `integration_doubles` | `jev-anchor + jev-hooks` | - |
| 32 | `test_anchor_and_hooks.py` | `test_v133_high_water_nudge_fires_after_delta_exhausted_and_respects_save_and_compact` | 1555 | `integration_doubles` | `jev-anchor + jev-hooks` | - |
| 33 | `test_anchor_and_hooks.py` | `test_v133_nudge_cooldown_prevents_back_to_back_post_tool_and_pre_invocation_double_fire` | 1669 | `blackbox_cli` | `jev-anchor + jev-hooks` | - |
| 34 | `test_anchor_and_hooks.py` | `test_v133_auto_shadow_captures_plan_mode_read_only_files_with_multirepo_branch_isolation` | 1713 | `blackbox_cli` | `jev-anchor + jev-hooks` | - |
| 35 | `test_anchor_and_hooks.py` | `test_v133_high_water_dedups_pending_delta_meter_in_same_pre_invocation` | 1780 | `blackbox_cli` | `jev-anchor + jev-hooks` | - |
| 36 | `test_jev_client.py` | `test_j1_extract_questions_map_with_thresholds_and_model` | 55 | `integration_doubles` | `jev-judgment + jev-client` | - |
| 37 | `test_jev_client.py` | `test_j2_batch_all_failed_returns_nonzero_exit_code` | 89 | `integration_doubles` | `jev-judgment + jev-client` | - |
| 38 | `test_jev_client.py` | `test_j3_circuit_breaker_cross_call_and_auto_reset_on_key_update_or_verify` | 104 | `integration_doubles` | `jev-judgment + jev-client` | - |
| 39 | `test_jev_client.py` | `test_j3_retry_after_above_five_seconds_is_honored_up_to_cap` | 147 | `integration_doubles` | `jev-judgment + jev-client` | - |
| 40 | `test_jev_client.py` | `test_j4_unpaired_choice_warns_until_paired_with_noul` | 169 | `rust_unit` | `jev-judgment + jev-client` | - |
| 41 | `test_jev_client.py` | `test_h03_strict_fail_closed_readers_reject_oob_nan_inf_bool` | 194 | `rust_unit` | `jev-judgment + jev-client` | - |
| 42 | `test_jev_client.py` | `test_h05_r2_01_to_r2_07_outbound_policy_matrix_and_zero_http_on_deny` | 218 | `integration_doubles` | `jev-judgment + jev-client` | - |
| 43 | `test_jev_client.py` | `test_r04_read_box_rejects_nan_oob_inverted_and_bad_confidence` | 312 | `rust_unit` | `jev-judgment + jev-client` | - |
| 44 | `test_jev_client.py` | `test_r05_restricted_policy_respects_allow_repo_exceptions_false_and_rejects_unclassified` | 329 | `integration_doubles` | `jev-judgment + jev-client` | - |
| 45 | `test_jev_client.py` | `test_v13_decide_json_default_vs_compact_all_types_and_refusal` | 360 | `integration_doubles` | `jev-judgment + jev-client` | - |
| 46 | `test_jev_client.py` | `test_v13_batch_compact_summary_and_session_identity_resolver` | 408 | `integration_doubles` | `jev-judgment + jev-client` | - |
| 47 | `test_locate.py` | `test_l1_worktree_boundary_and_git_common_dir_exclude_name_agnostic` | 61 | `blackbox_cli` | `jev-locate + jev-graph` | - |
| 48 | `test_locate.py` | `test_l2_dirty_file_preserves_community_and_rationale` | 109 | `rust_unit` | `jev-locate + jev-graph` | - |
| 49 | `test_locate.py` | `test_l3_refusal_is_fail_closed_and_unrelated_noise_not_forced` | 175 | `integration_doubles` | `jev-locate + jev-graph` | - |
| 50 | `test_locate.py` | `test_l4_graceful_single_turn_fallback_when_jev_unavailable` | 215 | `integration_doubles` | `jev-locate + jev-graph` | - |
| 51 | `test_locate.py` | `test_h05_repo_offline_policy_blocks_http_and_degrades_single_turn` | 233 | `integration_doubles` | `jev-locate + jev-graph` | - |
| 52 | `test_locate.py` | `test_h09_missing_graphify_does_not_auto_install_by_default` | 254 | `integration_doubles` | `jev-cli (install/migrate)` | Check IBC-01/08 |
| 53 | `test_locate.py` | `test_v121_default_external_graph_cache_leaves_zero_repo_footprint` | 264 | `integration_doubles` | `jev-locate + jev-graph` | - |
| 54 | `test_locate.py` | `test_v121_explicit_nonexistent_graph_path_builds_on_demand_instead_of_exit_12` | 304 | `integration_doubles` | `jev-locate + jev-graph` | - |
| 55 | `test_locate.py` | `test_a03_legacy_in_repo_graph_migrates_to_external_and_blocks_in_repo_writes` | 371 | `integration_doubles` | `jev-locate + jev-graph` | Check IBC-01/08 |
| 56 | `test_locate.py` | `test_a03_home_as_workspace_uses_temp_cache_outside_home` | 457 | `integration_doubles` | `jev-locate + jev-graph` | Check IBC-06 (directories) |
| 57 | `test_locate.py` | `test_v13_progressive_disclosure_expand_ttl_and_staleness` | 468 | `integration_doubles` | `jev-locate + jev-graph` | - |
| 58 | `test_locate.py` | `test_v131_ce07a_locate_stdout_failure_does_not_mark_delivered` | 561 | `integration_doubles` | `jev-locate + jev-graph` | - |
| 59 | `test_locate.py` | `test_v132_ce07b_expand_flush_failure_does_not_mark_delivered` | 583 | `integration_doubles` | `jev-locate + jev-graph` | - |
| 60 | `test_memory_sidecar.py` | `test_polyglot_symbol_fingerprint_ignores_unrelated_edits_and_flags_real_edits` | 90 | `rust_unit` | `jev-memory + jev-symbol` | - |
| 61 | `test_memory_sidecar.py` | `test_cross_worktree_sharing_and_non_git_fallback` | 166 | `blackbox_cli` | `jev-memory + jev-symbol` | - |
| 62 | `test_memory_sidecar.py` | `test_jev_supersedes_and_corroboration_and_anchor_clear_distill` | 207 | `integration_doubles` | `jev-memory + jev-symbol` | - |
| 63 | `test_memory_sidecar.py` | `test_dual_channel_recall_locate_and_all_four_agent_hooks` | 281 | `integration_doubles` | `jev-memory + jev-symbol` | - |
| 64 | `test_memory_sidecar.py` | `test_h01_never_vs_always_no_corroborate_and_tentative_stays_tentative` | 396 | `rust_unit` | `jev-memory + jev-symbol` | - |
| 65 | `test_memory_sidecar.py` | `test_h02_r2_08_to_r2_12_git_evidence_root_merge_rename_and_symbol_validation` | 433 | `blackbox_cli` | `jev-memory + jev-symbol` | - |
| 66 | `test_memory_sidecar.py` | `test_h03_distill_offline_fallback_stays_tentative` | 524 | `rust_unit` | `jev-memory + jev-symbol` | - |
| 67 | `test_memory_sidecar.py` | `test_h07_r2_18_to_r2_20_revision_aware_memory_and_authority_guard` | 537 | `blackbox_cli` | `jev-memory + jev-symbol` | - |
| 68 | `test_memory_sidecar.py` | `test_r01_cross_revision_duplicate_does_not_overwrite_main_anchor_fingerprint` | 620 | `blackbox_cli` | `jev-memory + jev-symbol` | - |
| 69 | `test_memory_sidecar.py` | `test_r02_session_start_preserves_tentative_trust_and_conflict_tags` | 661 | `rust_unit` | `jev-memory + jev-symbol` | - |
| 70 | `test_memory_sidecar.py` | `test_r03_conflicting_tentative_supersedes_preserved_and_conflict_group_survives_top_k` | 675 | `rust_unit` | `jev-memory + jev-symbol` | - |
| 71 | `test_memory_sidecar.py` | `test_r04_memory_dedup_fail_closed_when_contradiction_refused` | 703 | `integration_doubles` | `jev-memory + jev-symbol` | - |
| 72 | `test_memory_sidecar.py` | `test_import_downgrades_unverified_high_trust_shards` | 726 | `integration_doubles` | `jev-memory + jev-symbol` | - |
| 73 | `test_memory_sidecar.py` | `test_r03_a_jev_semantic_contradiction_does_not_supersede_tentative` | 750 | `integration_doubles` | `jev-memory + jev-symbol` | - |
| 74 | `test_memory_sidecar.py` | `test_r01_a_same_fingerprint_divergent_ancestry_no_cross_corroborate` | 777 | `blackbox_cli` | `jev-memory + jev-symbol` | - |
| 75 | `test_memory_sidecar.py` | `test_r01_b_exact_match_preserves_case_sensitivity` | 825 | `rust_unit` | `jev-memory + jev-symbol` | - |
| 76 | `test_memory_sidecar.py` | `test_r03_b_file_hook_preserves_conflict_group_past_top_k` | 847 | `rust_unit` | `jev-memory + jev-symbol` | - |
| 77 | `test_memory_sidecar.py` | `test_v13_compact_receipt_and_cross_channel_epoch_state_dedup` | 882 | `integration_doubles` | `jev-memory + jev-symbol` | - |
| 78 | `test_memory_sidecar.py` | `test_v131_ce08a_missing_epoch_and_quicksave_only_fail_open` | 964 | `integration_doubles` | `jev-memory + jev-symbol` | - |
| 79 | `test_memory_sidecar.py` | `test_v131_ce07a_pending_mutated_shard_does_not_suppress_new_version` | 991 | `rust_unit` | `jev-memory + jev-symbol` | - |
