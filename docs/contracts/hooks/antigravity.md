# Host Hook Contract: Google Antigravity 2.0

- **Config:** `~/.gemini/config/hooks.json` (project: `.agents/hooks.json`), key `jev_anchor`.
- **Events:** `SessionStart` (flat array), `PreInvocation` (flat array), `PostToolUse` (`{"matcher": "*", "hooks": [...]}`).
- **Output Protocol:**
  - `SessionStart`, `PreInvocation`: `{"injectSteps": [{"systemMessage": {"systemMessage": "<text>"}}]}` (hoặc `{}` nếu rỗng).
  - `PostToolUse`: **Luôn trả `{}` trên stdout**; đẩy pending items vào `hook_pending_queue` (*Best-Effort Ephemeral*, khóa theo `HostSessionKey("antigravity", session_id)`) để `PreInvocation` kế tiếp xả ra.
- **Transcript Scanner:** Quét JSONL tăng dần theo `(transcript_ino, read_offset)`; bắt `SYSTEM/CHECKPOINT` (`status == "DONE"`, `content.lstrip().startswith("# Resuming from a compaction")`) để tăng `compact_epoch`; đọc `PLANNER_RESPONSE.input_tokens + cache_read_tokens` cho Adaptive Meter.
- **Post-Emit Commit:** Chỉ gọi `commit_bound_delivery_receipts` và ghi telemetry khi `PreInvocation`/`SessionStart` emit stdout thành công; no-op đơn điệu hoặc rollback báo cáo `0` dòng đã ghi. Các mục Memory trong `hook_pending_queue` fail-closed khi thiếu `boundary_digest` hoặc `item.repo` nằm ngoài workspace gốc hiện hành, tách biệt với chính sách provider mạng đi ra (`policy.rs`).
