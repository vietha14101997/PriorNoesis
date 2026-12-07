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

- `remember`, `distill`, `recall`, `list`, `status`, `forget`, `purge (--id <ID> | --all) [--secure]`, `prune`, `export`, `import`, `doctor`, `upgrade-anchors [--allow-python-bridge]`
- `distill --input <capsule.json>` requires complete valid semantic selection (`jev_filtered` / `jev_rejected_all`) before persisting `TENTATIVE` shards and withholds extracted candidates non-destructively when offline, `--no-jev`, policy-blocked, failed, or incomplete (combined `anchor clear --distill` is retired with `DISTILL_CLEAR_DECOUPLED`).
- `export`/`import` provide portable JSONL interchange (strict atomic admission validation for `active` shards, `INVALID_IMPORT_INPUT` on malformed lines or symlink-escaped anchors without echoing raw inputs, full material equivalence separating `skipped_duplicates` from `skipped_divergent_existing` without overwrite, conservative `TENTATIVE` re-evaluation, transactional active-polarity conflict counts without reconstructing `memory_links`, honest `TARGET_REMOVED` / `VERIFICATION_UNAVAILABLE` via repo-contained `O_NOFOLLOW` checks; not a full backup/restore mechanism).
- **Lifecycle & Explicit Forgetting (`MEMORY-03B`):** Storage uses 4 statuses (`active`, `superseded`, `archived`, `forgotten`; `purge` physically deletes rows instead of adding a DB status). `recall`, `hook`, and `Locate` read `status = 'active'` only, whereas `list --all` / `export --all` / `status` expose historical rows. `remember` and `distill` never reactivate retired shards, and `import` isolates diverging historical snapshots into `skipped_divergent_existing`. `purge` rejects missing/conflicting/blank scope (`INVALID_PURGE_SCOPE`, exit `12`) before storage or client setup; `forget` rejects blank/missing/foreign IDs (`INVALID_SHARD_ID` / `SHARD_NOT_FOUND`, exit `12`) while keeping repeated forget on a forgotten shard idempotent; `prune` does not archive active `OWNER_PREFERENCE` shards solely by age decay (`0.12`), leaving 14d/90d retrieval decay and explicit forget/supersession intact.
- **Cached Locate Memory Freshness (`MEMORY-04A`):** `jev locate` binds `memory_freshness` (`store_key` + `observed_revision` read in one `BEGIN DEFERRED` snapshot) into cached `locate_artifacts`; `jev locate expand --section memory|full` verifies live `memory_store_revisions` strictly read-only and fails closed (`MEMORY_ARTIFACT_STALE` / `MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE`, exit `12`, non-overridable by `--allow-stale`) without emitting stale advisories or mutating `state.sqlite`, while graph-only sections stay decoupled.
- **Shared Canonical Delivery Identity & 1-Way Dedup (`MEMORY-04B`):** Locate/Expand and hook channels share deterministic versioned `dsig-v1:` semantic signatures (`compute_delivery_identity_v1`) covering shard identity, statement, stored/effective trust, raw/classified evidence, metadata validity, normalized anchor state/anchors, applicability, and conflict partners (invariant to timestamps, continuous decay, and presentation). Delivery receipts require explicit non-conflicting `DeliveryScope(platform, store_key, session_id)` and active `compact_epoch` after verified stdout flush; they prove CLI/hook emission only (never host uptake), never suppress explicit `memory recall` or `locate`/`expand`, and fail open on missing/conflicting session identity, changed epoch/material semantics, or incompatible legacy receipts.
