---
name: anchor
description: Save, inspect, or clear the phase-boundary Context Anchor Capsule via `priornoesis anchor`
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
2. Save a checkpoint at a clean phase boundary **only when useful unresolved working memory exists** (context pressure alone is not checkpoint value; stored outside the repo in durable `JEV_DATA_DIR/state.sqlite` + `JEV_CACHE_DIR/cache.sqlite`, 100% standalone/offline capable via `--no-jev` / `--offline`). Native host CLI shells bind automatically via `CODEX_THREAD_ID`, `CLAUDE_CODE_SESSION_ID`, `ANTIGRAVITY_CONVERSATION_ID`, or `DEVIN_SESSION_ID` — never infer session identity from transcripts or latest session history; reserve `--session` / `--platform` for intentional handoff, manual workflows, or hosts lacking native env. Run `{{JEV_CMD}} anchor quick-save --compact --repo . --goal "<objective>" --pin "<file:L# — invariant>" --next "<next step>"` (or full JSON via `{{JEV_CMD}} anchor save --compact --no-jev`), then compact context safely. Use `--target-platform <P> --target-session <S>` to stage an explicit handoff and `{{JEV_CMD}} anchor claim <checkpoint_id> --repo . --source-revision <rev> --source-nonce <nonce>` in the designated receiver (using the receipt's revision and 32-hex nonce; pass `--replace` if overwriting an existing destination). Use `--include-legacy` only from an unbound standalone CLI session to inspect legacy unresolved records.
3. When the task is complete, record any durable invariants separately via `{{JEV_CMD}} memory remember` (or `{{JEV_CMD}} memory distill --input <capsule.json>`) and run `{{JEV_CMD}} anchor clear --repo .` (`--distill` is retired) so finished work is never resurrected by a stale checkpoint (historical instructions/`GO` records never grant fresh authority).

<!-- jev-suite-managed -->
