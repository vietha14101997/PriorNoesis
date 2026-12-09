---
name: memory
description: >-
  Code-anchored long-term Memory Sidecar (`priornoesis memory`) for Antigravity, Claude Code, Codex, and
  Devin. Stores `OWNER_PREFERENCE`, `HIDDEN_INVARIANT`, and `COSTLY_DEAD_END` shards in durable
  `state.sqlite` (shared across git worktrees), verifies live symbol fingerprints to detect drift,
  and recalls automatically via `priornoesis locate` and `priornoesis hook`.
argument-hint: "[remember|distill|recall|list|status|prune|forget|purge|export|import|doctor|upgrade-anchors]"
allowed-tools:
  - read
  - exec
triggers:
  - user
  - model
---

# `/memory` — Code-Anchored Long-Term Memory Sidecar

`/memory` (`{{JEV_CMD}} memory`) stores durable engineering knowledge across sessions and
git worktrees in `JEV_DATA_DIR/state.sqlite` without touching repository files.

---

## 1. Strict 3-Kind Write Policy

Only record non-obvious verified facts:
1. `OWNER_PREFERENCE` — Durable architectural/workflow rules explicitly stated by the user (`--scope repository`, omit `--file`).
2. `HIDDEN_INVARIANT` — Non-obvious cross-module, schema, or state-machine invariants anchored to `--file` (and `--symbol` when applicable).
3. `COSTLY_DEAD_END` — Plausible approaches proven to fail or cause regressions, anchored to `--file` (`--symbol`). Pass a Git commit SHA in `--evidence` when available to record a commit-file provenance link (`weak_commit_file_association`, not independent technical verification; ordinary writes store `TENTATIVE`).

Never save temporary progress or speculative guesses.

---

## 2. Core Native Commands (`priornoesis memory`)

```bash
# Save a non-obvious hidden invariant or dead-end anchored to a symbol (stored as TENTATIVE)
{{JEV_CMD}} memory remember --compact \
  --repo . \
  --kind HIDDEN_INVARIANT \
  --file "src/core/ledger.rs" \
  --symbol "check_admission_gate" \
  --evidence "239d079" \
  --statement "Stopped tasks retain status='IN_PROGRESS' after delegation close."

# Save a repository-wide owner preference
{{JEV_CMD}} memory remember --compact \
  --repo . \
  --kind OWNER_PREFERENCE \
  --evidence "user_explicit" \
  --statement "Keep generated indexes outside tracked repository files."

# Distill candidate items from an explicit capsule JSON file (requires semantic selection; withholds offline/blocked; `anchor clear --distill` is retired)
{{JEV_CMD}} memory distill --repo . --input capsule.json --evidence "<commit_sha>"

# Inspect, query, forget, purge, prune, or check relocations
{{JEV_CMD}} memory status --repo .
{{JEV_CMD}} memory list --repo .
{{JEV_CMD}} memory recall --repo . --file "src/app.py" --symbol "run"
{{JEV_CMD}} memory forget --repo . --id mem_xxxxxxxxxx
{{JEV_CMD}} memory purge --repo . --id mem_xxxxxxxxxx [--secure]
{{JEV_CMD}} memory purge --repo . --all [--secure]
{{JEV_CMD}} memory prune --repo .
{{JEV_CMD}} memory doctor --repo .
```

- `purge` requires an explicit `--id <ID>` or `--all` scope (`--secure` enables `secure_delete` + WAL `TRUNCATE` + `VACUUM` but does not select scope and cannot guarantee forensic SSD/backup erasure).
- `forget` soft-deletes an existing shard in the resolved namespace (`outcome=forgotten|already_forgotten`; missing, foreign, or blank IDs fail non-zero with `SHARD_NOT_FOUND` / `INVALID_SHARD_ID`).
- `prune` archives active shards whose anchored files are missing or (for `HIDDEN_INVARIANT` / `COSTLY_DEAD_END`) decayed below threshold, while retaining active `OWNER_PREFERENCE` shards across age decay without inflating retrieval eligibility.

---

## 3. Dual-Channel Recall & Verification Discipline

1. **Channel 1 (`priornoesis locate` Stage 3):** Joins active shards across shortlisted files, 1-hop AST neighbors, and communities (default on; opt out via `--no-memory`).
2. **Channel 2 (`priornoesis hook`):** `SessionStart` / `PreInvocation` surfaces active `OWNER_PREFERENCE` shards once per compaction epoch; `PostToolUse` surfaces file-anchored shards once per session epoch.

Shards carry `[ANCHOR_UNCHANGED]`, `[CODE_MODIFIED_SINCE_SAVED]`, `[PARTIAL_ANCHOR_REMOVED]`, `[TARGET_REMOVED]`, or `[UNRESOLVED_CONFLICT]`. Legacy stored trust labels (`EVIDENCE_VERIFIED`, `OWNER_CONFIRMED`, `REFERENCE_CONFIRMED`) are historical claims evaluated conservatively (`effective_trust=TENTATIVE` unless backed by verified L5 provenance), not independently established authority. Always verify live source code before relying on any historical shard. Architecture details: [references/memory-architecture.md](./references/memory-architecture.md).
