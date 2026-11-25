# Host Hook Contract: OpenAI Codex CLI (`0.167+`)

- **Config:** `~/.codex/hooks.json` (project: `.codex/hooks.json`), object `hooks`.
- **Events:** `SessionStart`, `UserPromptSubmit`, `PostToolUse`, `PreCompact`, `PostCompact`.
- **Output Protocol:** Dùng chung `hookSpecificOutput.additionalContext` cho `SessionStart`, `UserPromptSubmit`, `PostToolUse`.
- **Compaction Dedup:** `PreCompact` và `PostCompact` dùng chung cửa sổ dedup **5.0 giây** khi tăng `compact_epoch` để tránh tăng đúp 2 epoch cho 1 lần compact.
