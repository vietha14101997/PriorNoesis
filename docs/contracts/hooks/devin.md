# Host Hook Contract: Devin CLI / Desktop

- **Config:** `~/.config/devin/config.json` (project: `.devin/hooks.v1.json`, hooks nằm ở root object thay vì lồng dưới `"hooks"`).
- **Events:** `SessionStart`, `UserPromptSubmit`, `PostToolUse`, `PostCompaction`.
- **Output Protocol:** Dùng chung `hookSpecificOutput.additionalContext`.
- **2.5s Stdin Hash Dedup:** Vì Devin CLI có thể nạp cả `~/.claude/settings.json` lẫn `~/.config/devin/config.json`, `jev hook` bắt buộc kiểm tra hash `session_id|event_name|raw_stdin` trong `hook_dedup` với cửa sổ **2.5 giây** để chặn thực thi đúp.
