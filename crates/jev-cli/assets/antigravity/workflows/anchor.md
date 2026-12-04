---
name: anchor
description: Save, inspect, or clear the phase-boundary Context Anchor Capsule via `jev anchor`
---

# Workflow: anchor

Follow the `anchor` skill (`{{SKILL_ROOT}}/anchor/SKILL.md`):

1. Inspect current bloat meter, active capsule, stored checkpoints, and suite telemetry:
   ```bash
   {{JEV_CMD}} anchor status --repo .
   {{JEV_CMD}} anchor show --repo .
   {{JEV_CMD}} anchor list --repo .
   {{JEV_CMD}} anchor telemetry
   ```
2. At a clean phase boundary (stored outside the repo in durable `JEV_DATA_DIR/state.sqlite` + `JEV_CACHE_DIR/cache.sqlite`), save a fast checkpoint via `{{JEV_CMD}} anchor quick-save --compact --repo . --goal "<objective>" --pin "<file:L# — invariant>" --next "<next step>"` (or full JSON via `{{JEV_CMD}} anchor save --compact`), then compact context safely. Use `--target-platform <P> --target-session <S>` to stage an explicit handoff and `{{JEV_CMD}} anchor claim <checkpoint_id> --repo . --source-revision <rev> --source-nonce <nonce>` in the designated receiver (using the receipt's revision and 32-hex nonce; pass `--replace` if overwriting an existing destination). Use `--include-legacy` only from an unbound standalone CLI session to inspect legacy unresolved records.
3. Run `{{JEV_CMD}} anchor clear --repo .` (or `--distill --evidence <commit_sha>` to promote verified invariants into `/memory`) when the task is complete.

<!-- jev-suite-managed -->
