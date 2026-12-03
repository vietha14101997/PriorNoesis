---
name: memory
description: Save, distill, recall, or inspect code-anchored long-term Memory shards via `jev memory`
---

# Workflow: memory

Follow the `memory` skill (`{{SKILL_ROOT}}/memory/SKILL.md`):

1. Inspect current repository shards and drift status:
   ```bash
   {{JEV_CMD}} memory status --repo .
   {{JEV_CMD}} memory list --repo .
   ```
2. Record only verified `OWNER_PREFERENCE`, `HIDDEN_INVARIANT`, or `COSTLY_DEAD_END` shards via `{{JEV_CMD}} memory remember --compact ...` (or distill when closing an Anchor Capsule via `{{JEV_CMD}} anchor clear --distill --evidence <commit_sha>`).
3. Whenever a recalled shard displays `[CODE_MODIFIED_SINCE_SAVED]`, verify the live implementation before relying on it, and use `{{JEV_CMD}} memory forget --repo . --id <id>` or `remember --supersedes <id>` if behavior changed.

<!-- jev-suite-managed -->
