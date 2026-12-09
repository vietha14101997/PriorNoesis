---
name: memory
description: Save, distill, recall, or inspect code-anchored long-term Memory shards via `priornoesis memory`
---

# Workflow: memory

Follow the `memory` skill (`{{SKILL_ROOT}}/memory/SKILL.md`):

1. Inspect current repository shards and drift status:
   ```bash
   {{JEV_CMD}} memory status --repo .
   {{JEV_CMD}} memory list --repo .
   ```
2. Record only durable `OWNER_PREFERENCE`, `HIDDEN_INVARIANT`, or `COSTLY_DEAD_END` shards via `{{JEV_CMD}} memory remember --compact ...` (explicit offline/online single-shard write) or file-based `{{JEV_CMD}} memory distill --input <capsule.json> --evidence <commit_sha>` (requires live semantic selection; withholds unverified candidates when offline/blocked). Anchor clearing and Memory admission are separate operations (`anchor clear --distill` is retired). Ordinary writes and distilled shards store `TENTATIVE` shards (a Git commit SHA records `weak_commit_file_association` only, not independent technical verification).
3. Whenever a recalled shard displays `[CODE_MODIFIED_SINCE_SAVED]`, verify the live implementation before relying on it, and use `{{JEV_CMD}} memory forget --repo . --id <id>` or `remember --supersedes <id>` if behavior changed.

<!-- jev-suite-managed -->
