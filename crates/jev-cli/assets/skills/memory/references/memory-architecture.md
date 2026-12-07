# `jev memory` — Storage, Fingerprinting & Lifecycle Reference

Technical reference for `{{JEV_CMD}} memory`.

## 1. Durable Storage (`JEV_DATA_DIR/state.sqlite`)

- **Isolation:** Memory shards (`memory_shards`), anchors (`memory_anchors`), links (`memory_links`), and revision counters (`memory_store_revisions`) reside in durable SQLite WAL storage (`PRAGMA synchronous = FULL`) keyed by git common dir (shared across linked worktrees) or canonical directory fallback.
- **Cache-wipe safe:** Deleting `JEV_CACHE_DIR` never removes Memory shards or manual Anchor capsules.

## 2. AST-v2 Fingerprinting & Anchor States

- Native `UnifiedSymbolResolver` verifies structural `ast-v2` fingerprints across supported languages without Python runtime dependency (`VERIFICATION_UNAVAILABLE` on parse `ERROR`/`MISSING` subtrees).
- Multi-anchor shards with partial deletion return `PARTIAL_ANCHOR_REMOVED`; complete loss returns `TARGET_REMOVED`; active conflicts preserve `[UNRESOLVED_CONFLICT]`.
- `jev memory doctor --repo .` scans for `RELOCATION_CANDIDATE` targets on demand (never on the hook hot path).

## 3. Native CLI Reference

- `remember`, `distill`, `recall`, `list`, `status`, `forget`, `purge [--secure]`, `prune`, `export`, `import`, `doctor`, `upgrade-anchors [--allow-python-bridge]`
- `distill --input <capsule.json>` requires complete valid semantic selection (`jev_filtered` / `jev_rejected_all`) before persisting `TENTATIVE` shards and withholds extracted candidates non-destructively when offline, `--no-jev`, policy-blocked, failed, or incomplete (combined `anchor clear --distill` is retired with `DISTILL_CLEAR_DECOUPLED`).
- `export`/`import` provide portable JSONL interchange (strict atomic admission validation for `active` shards, `INVALID_IMPORT_INPUT` on malformed lines or symlink-escaped anchors without echoing raw inputs, full material equivalence separating `skipped_duplicates` from `skipped_divergent_existing` without overwrite, conservative `TENTATIVE` re-evaluation, transactional active-polarity conflict counts without reconstructing `memory_links`, honest `TARGET_REMOVED` / `VERIFICATION_UNAVAILABLE` via repo-contained `O_NOFOLLOW` checks; not a full backup/restore mechanism).
