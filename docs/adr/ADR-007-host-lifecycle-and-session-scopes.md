# ADR-007: Host Lifecycle Contracts, `HostSessionKey` vs `WorktreeSessionScope` & Delivery Semantics

- **Trạng thái:** Accepted — Architecture Frozen (`v2.0-final`)
- **Tham chiếu Blueprint:** Mục 6.4

## Context
4 nền tảng Coding Agent (Antigravity 2.0, Claude Code, Codex `0.167+`, Devin CLI) có giao thức hook và cơ chế compaction khác nhau. Nếu dùng chung 1 khóa chính có cả `repo_root` cho `anchor_meters`, một phiên hội thoại chạm 2 sub-repo sẽ bị tách đôi context window và hỏng `compact_epoch`. Ngược lại, nếu thiếu `platform` trong khóa, `session_id` giữa các host có thể đụng độ.

## Decision
1. Chuẩn hóa 3 kiểu khóa tách biệt trong `jev-core`:
   - `HostSessionKey(platform, session_id)` -> cho `anchor_meters`, `hook_pending_queue`, `compact_epoch`.
   - `WorktreeSessionScope(platform, repo_root, worktree_id, branch, session_id, task_id, role)` -> cho `anchor_capsules`, `anchor_shadow_state`.
   - `DeliveryScope(platform, store_key, session_id)` -> cho `memory_seen_deliveries`.
2. Công bố trung thực delivery semantics: **best-effort at-least-once trong phạm vi kiểm soát của suite** + deduplication bằng ID ổn định và `state_sig` (chỉ commit `delivered` sau khi stdout emit thành công; không tuyên bố exactly-once end-to-end khi host không có ACK).
3. Áp dụng **4-Tier Adaptive Context Meter** (1. Host usage + window -> 2. Model config window -> 3. Transcript delta có độ tin cậy -> 4. Milestone/tool-call checkpoint khi không rõ window; bỏ ngưỡng cứng 420k và bỏ fallback đoán mò 200k–500k).

## Alternatives Considered
- Nhét `repository_id` vào khóa chính của `anchor_meters` (làm gãy `compact_epoch` khi làm việc đa sub-repo).
- Giữ ngưỡng cứng 420k (cảnh báo quá muộn trên các model/host có context nhỏ hơn).

## Consequences
- Giữ nguyên 100% tương thích giao thức Antigravity (`injectSteps`, pending queue, JSONL scanner) và `hookSpecificOutput.additionalContext` của Claude/Codex/Devin (kèm 2.5s stdin dedup).

## Invariants
- `mark_shards_delivered` chỉ chạy sau khi stdout emit thành công.
- `compact_epoch` luôn fail-open khi `lifecycle_tracked != true`.

## Acceptance Tests
- Test phiên Antigravity đọc file qua 2 sub-repo giữ nguyên 1 `compact_epoch` và 1 `anchor_meters`.
- Test Devin 2.5s duplicate hook suppression và fail-open khi `cache.sqlite` bị lock > 30 ms.
