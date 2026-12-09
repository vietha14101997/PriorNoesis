---
name: anchor
description: >-
  Proactive phase-boundary context compaction & lossless working-memory anchor (`priornoesis anchor`).
  Checkpoints a <=2,200-char (~550-token) 5-slot Anchor Capsule (constraints, pinned locations,
  dead-ends, 1-line completed outcomes, next steps) in durable `state.sqlite` outside the repo and
  re-injects it automatically via `priornoesis hook` after compaction or resume.
argument-hint: "[quick-save|save|show|list|claim|status|clear|telemetry]"
allowed-tools:
  - read
  - exec
triggers:
  - user
  - model
---

# `/anchor` — Proactive Phase-Boundary Context Compaction

`/anchor` (`{{JEV_CMD}} anchor`) preserves critical working memory across context compaction
via a **5-slot Anchor Capsule (`2,200`-char ceiling, `~550` est. tokens)** stored in durable
`JEV_DATA_DIR/state.sqlite` outside every repository.

---

## 1. Storage & Hook Guarantees

- **Zero Repo Footprint:** `{{JEV_CMD}} anchor` writes ONLY outside every repository to durable `JEV_DATA_DIR/state.sqlite` (manual checkpoints, worktree + session isolated) and `JEV_CACHE_DIR/cache.sqlite` (best-effort ephemeral meter & auto-shadow state) — never modifies repository files or `$GIT_COMMON_DIR`.
- **Non-Authoritative Historical Framing:** Saved capsules, shadow traces, and meter nudges are historical/advisory only; they do not grant write authorization. Historical instructions or past `GO` records do not grant fresh authority, recorded constraints/next steps (defaulting to `Next action: unspecified`) must be verified against the current user prompt before acting, and a completed task must never be resurrected merely because an old checkpoint remains stored.
- **Session Isolation, Boundary Access & Explicit Handoff:** Checkpoints default to `SessionPrivate` / `ManualUnbound` and never silently broadcast across unrelated sessions. `show --id` and `list` (`--all` is a selection option only, never a cross-repo/cross-worktree/cross-branch grant) enforce full caller boundaries (`--include-legacy` is restricted to unbound standalone CLI recovery). Deliberate cross-session transfer requires an explicit `TargetedHandoff` (`--target-platform <P> --target-session <S>`, optional `--task` / `--role`), whose compact or JSON receipt provides `(checkpoint_id, revision, save_nonce)` for generation-bound claiming via `{{JEV_CMD}} anchor claim <id> --repo . --source-revision <rev> --source-nonce <nonce>` (destination-preserving unless `--replace` is given).
- **Native Session Binding (`ResolveMode::Cli` & Hooks):** Ordinary native CLI commands bind automatically via `CODEX_THREAD_ID` (Codex), `CLAUDE_CODE_SESSION_ID` (Claude Code), `ANTIGRAVITY_CONVERSATION_ID` (Antigravity), and `DEVIN_SESSION_ID` (Devin). Installed hooks pass `--platform <host>` and bind `session_id` from host payloads (cross-checked against native env when present). Reserve explicit `--session <ID>` (and `--platform <P>`) for intentional handoffs, explicit manual workflows, or hosts/older versions lacking a native session variable; ambient `JEV_SESSION_ID` without matching native env or nested/conflicting host variables fails closed (`IDENTITY_CONFLICT`, exit `12`). Never discover or guess session identity by scanning transcripts or latest session history.
- **When to Use / When Not to Use Anchor:**
  - Save only at clean phase boundaries when useful unresolved working memory exists (active constraints, verified `file:L#` invariants, ruled-out dead ends, or unfinished next steps) before compaction or resume.
  - `[Anchor Meter]` context pressure alone is not checkpoint value — do not create or inject a checkpoint when no useful unresolved working memory exists.
  - Clear finished tasks via `{{JEV_CMD}} anchor clear --repo .` (after recording any reusable invariants separately via `{{JEV_CMD}} memory remember` or `{{JEV_CMD}} memory distill --input <capsule.json>`) so completed work is never resurrected by a stale checkpoint.
  - Runs 100% standalone offline (`quick-save`, `save --no-jev`, or `--offline`) without external orchestration, Bridge, or API keys.
- **Automatic Shadow Safety Net (`[AUTO_SHADOW_ANCHOR]`):** If host compaction fires before a manual save on an eligible session, `{{JEV_CMD}} hook` injects an honestly labeled historical shadow summary (`$0`).

---

## 2. Fast Checkpoint (`quick-save`) & Full JSON (`save`)

```bash
{{JEV_CMD}} anchor quick-save --compact \
  --repo . \
  --goal "Fix timeout vs permission classification precedence and sanitize stderr leaks" \
  --constraint "Keep modified files focused and preserve existing interfaces" \
  --pin "src/core/permissions.rs:L143 — check permission markers before TimeoutExpired" \
  --dead-end "Raw DEADLINE_EXCEEDED matches generic gRPC logs" \
  --done "Phase 1 root-cause reproduction green" \
  --next "Patch classify_cli_result() and run unit test suite"
```

Or pass a full 5-slot JSON payload to `{{JEV_CMD}} anchor save` (runs JEV quality audit unless `--no-jev` or `--offline` is passed):

```bash
{{JEV_CMD}} anchor save --repo . --no-jev <<'EOF'
{
  "goal": "Fix timeout vs permission classification precedence",
  "user_constraints": ["Never touch tracked .gitignore"],
  "pinned_locations": ["src/core/permissions.rs:L143 — check permission markers first"],
  "dead_ends": ["Matching raw DEADLINE_EXCEEDED alone false-positives"],
  "completed_evicted": ["Phase 1 reproduction green"],
  "next_steps": ["Patch classify_cli_result() and run tests"]
}
EOF
```

Full schema & hook mechanics: [references/anchor-schema.md](./references/anchor-schema.md).

---

## 3. Inspecting, Resuming & Clearing

```bash
# View active Anchor Capsule (+ git drift check) or inspect a checkpoint by ID
{{JEV_CMD}} anchor show --repo .
{{JEV_CMD}} anchor show --id <checkpoint_id>

# List stored checkpoints for this repo (read-only)
{{JEV_CMD}} anchor list --repo .

# Claim a targeted handoff generation into the active host session (using receipt revision & nonce)
{{JEV_CMD}} anchor claim <checkpoint_id> --repo . --source-revision <rev> --source-nonce <nonce>

# Check accumulated raw tool-output tokens & context meter state
{{JEV_CMD}} anchor status --repo .

# Clear active Anchor Capsule when task completes (after separate /memory admission if needed; `--distill` is retired)
{{JEV_CMD}} anchor clear --repo .

# Inspect exact invocation telemetry
{{JEV_CMD}} anchor telemetry --since-hours 12
```

---

## 4. Input Context Firewall

- Redirect verbose test/build dumps to `/tmp/*.log` and print only summaries + failing tracebacks.
- Use adaptive routing (`SKIP` / `DIRECT` / `{{JEV_CMD}} locate` / `expand`) to avoid exploratory file bloat.
