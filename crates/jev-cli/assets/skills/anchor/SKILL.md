---
name: anchor
description: >-
  Proactive phase-boundary context compaction & lossless working-memory anchor (`jev anchor`).
  Checkpoints a <=2,200-char (~550-token) 5-slot Anchor Capsule (constraints, pinned locations,
  dead-ends, 1-line completed outcomes, next steps) in durable `state.sqlite` outside the repo and
  re-injects it automatically via `jev hook` after compaction or resume.
argument-hint: "[quick-save|save|show|status|clear|telemetry]"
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

- **Zero Repo Footprint:** `{{JEV_CMD}} anchor` writes ONLY to `JEV_DATA_DIR/state.sqlite` (manual capsules) and `JEV_CACHE_DIR/cache.sqlite` (best-effort ephemeral meter & auto-shadow state) — never modifies repository files or `$GIT_COMMON_DIR`.
- **Automatic Shadow Safety Net (`[AUTO_SHADOW_ANCHOR]`):** If host compaction fires before a manual save, `{{JEV_CMD}} hook` injects an honestly labeled shadow summary from tracked session edits and steps (`$0`).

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
# View active Anchor Capsule (+ git drift check)
{{JEV_CMD}} anchor show --repo .

# Check accumulated raw tool-output tokens & context meter state
{{JEV_CMD}} anchor status --repo .

# Clear active Anchor Capsule when task completes
{{JEV_CMD}} anchor clear --repo .

# Or distill verified durable invariants into /memory before clearing
{{JEV_CMD}} anchor clear --repo . --distill --evidence "<commit_sha_or_test_cmd>"

# Inspect exact invocation telemetry
{{JEV_CMD}} anchor telemetry --since-hours 12
```

---

## 4. Input Context Firewall

- Redirect verbose test/build dumps to `/tmp/*.log` and print only summaries + failing tracebacks.
- Use adaptive routing (`SKIP` / `DIRECT` / `{{JEV_CMD}} locate` / `expand`) to avoid exploratory file bloat.
