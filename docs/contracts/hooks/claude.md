# Host Hook Contract: Claude Code

- **Config:** `~/.claude/settings.json` (project: `.claude/settings.local.json`), object `hooks`.
- **Events:** `SessionStart`, `UserPromptSubmit`, `PostToolUse`, `PreCompact`.
- **Output Protocol:**
  - `SessionStart`, `UserPromptSubmit`, `PostToolUse`: `{"hookSpecificOutput": {"hookEventName": "<ev>", "additionalContext": "<text>"}}` (hoặc `{}` nếu rỗng).
  - `PreCompact`: Đánh dấu `needs_reinject = 1`, tăng `compact_epoch`, reset meter epoch counters, trả `{}`.
- **Post-Emit Commit:** Chỉ đánh dấu `delivered` khi stdout emit thành công.
