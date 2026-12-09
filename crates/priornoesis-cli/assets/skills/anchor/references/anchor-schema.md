# `priornoesis anchor` — Schema, Quality Gate & Lifecycle Hooks Reference

Technical reference for `{{JEV_CMD}} anchor` and `{{JEV_CMD}} hook`.

## 1. Five-Slot Anchor Capsule Schema (`<= 2,200` chars / `<= ~550` est. tokens)

| Field | Type | Bounds | Purpose |
|---|---|---|---|
| `goal` | `string` | required | Active objective |
| `user_constraints` | `string[]` | bounded list | Explicit user rules that must survive compaction |
| `pinned_locations` | `string[]` | verified pre-save | Exact `path:L<line>` symbols & invariants |
| `dead_ends` | `string[]` | bounded list | Tested/ruled-out approaches + why |
| `completed_evicted` | `string[]` | `<= 160` chars/item | 1-line completed outcomes |
| `next_steps` | `string[]` | bounded list | Immediate next actions |

Manual checkpoints persist in durable `JEV_DATA_DIR/state.sqlite` (`anchor_capsules` + `anchor_handoff_claims`, `AUTO_EXPIRE_SECONDS = 18h`) with non-authority historical framing and domain-separated BLAKE3-256 identity scoping (`SessionPrivate`, `ManualUnbound`, `TargetedHandoff`, `LegacyUnresolved`). Ordinary native CLI calls bind automatically via `CODEX_THREAD_ID`, `CLAUDE_CODE_SESSION_ID`, `ANTIGRAVITY_CONVERSATION_ID`, or `DEVIN_SESSION_ID` (explicit `--session`/`--platform` is for intentional handoff, manual workflows, or hosts/older versions without a native session variable; nested/conflicting identity fails closed with `IDENTITY_CONFLICT`; never discover session identity from transcripts or latest history; pressure alone is not checkpoint value, historical instructions/`GO` records grant no fresh authority, and finished tasks must be cleared so they are not resurrected). Shadow tracking and adaptive context meters persist outside every repository in `JEV_CACHE_DIR/cache.sqlite` as best-effort ephemeral session state. Under the local trusted-installation model, caller-supplied CLI flags identify local boundaries for the same OS user and do not authenticate hostile principals with direct SQLite file access.

## 2. Native CLI Flags

- `{{JEV_CMD}} anchor save [--input <FILE>] [--repo .] [--platform <P>] [--task <ID>] [--session <ID>] [--role <ROLE>] [--handoff] [--target-platform <P> --target-session <S>] [--no-jev] [--no-verify-pins] [--force] [--compact]`
- `{{JEV_CMD}} anchor quick-save [--repo .] --goal <TEXT> [--constraint <TEXT>...] [--pin <TEXT>...] [--dead-end <TEXT>...] [--done <TEXT>...] [--next <TEXT>...] [--platform <P>] [--task <ID>] [--session <ID>] [--role <ROLE>] [--handoff] [--target-platform <P> --target-session <S>] [--audit] [--no-verify-pins] [--force] [--compact]`
- `{{JEV_CMD}} anchor show [--repo .] [--id <ID>] [--platform <P>] [--task <ID>] [--session <ID>] [--role <ROLE>] [--include-legacy] [--json]`
- `{{JEV_CMD}} anchor list [--repo .] [--platform <P>] [--session <ID>] [--task <ID>] [--role <ROLE>] [--include-legacy] [--all] [--json]`
- `{{JEV_CMD}} anchor claim <ID> [--repo .] [--platform <P>] [--session <ID>] [--task <ID>] [--role <ROLE>] --source-revision <REV> --source-nonce <NONCE> [--replace] [--compact]`
- `{{JEV_CMD}} anchor status [--repo .] [--platform <P>] [--task <ID>] [--session <ID>] [--role <ROLE>]`
- `{{JEV_CMD}} anchor clear [--repo .] [--platform <P>] [--task <ID>] [--session <ID>] [--role <ROLE>]` (`--distill` is retired and rejected non-destructively with `DISTILL_CLEAR_DECOUPLED`; use `memory remember` or `memory distill --input` separately)
- `{{JEV_CMD}} anchor telemetry [--repo .] [--since-hours 0] [--json]`

## 3. Multi-Host Lifecycle Hook (`{{JEV_CMD}} hook --platform <host>`)

Installed host integrations invoke `{{JEV_CMD}} hook --platform <host>` with explicit host provenance and resolve `session_id` from hook payloads (cross-checked against active native session env when present):

- **Antigravity:** `SessionStart`, `PreInvocation`, `PostToolUse` (`injectSteps`, incremental transcript JSONL scanner, pending queue).
- **Claude Code:** `SessionStart`, `UserPromptSubmit`, `PostToolUse`, `PreCompact` (`hookSpecificOutput.additionalContext`).
- **OpenAI Codex:** `SessionStart`, `UserPromptSubmit`, `PostToolUse`, `PreCompact`, `PostCompact` (`5s` compaction dedup).
- **Devin CLI:** `SessionStart`, `UserPromptSubmit`, `PostToolUse`, `PostCompaction` (`2.5s` stdin hash dedup).
