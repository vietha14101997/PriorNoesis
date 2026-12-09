# `priornoesis locate` — Native Architecture & CLI Reference

Technical reference for `{{JEV_CMD}} locate` and `{{JEV_CMD}} locate expand`.

## 1. Native Pipeline (Zero Repo Footprint, Zero External Graphify Runtime)

1. **Stage 0 (External CSR Graph):** Checks `JEV_CACHE_DIR/graphs/<worktree_id>/manifest.json` + dirty worktree files. Builds or updates immutable `rkyv` CSR generation snapshots in external `JEV_CACHE_DIR` on demand (unless `--no-build`), leaving zero traces in the repo or `.git/info/exclude`. Fails closed (exit `12`) if `--no-build` is passed without a usable graph or if `JEV_CACHE_DIR` points inside the workspace.
2. **Stage 1 (Deterministic Harvest):** Inverted BM25/IDF term harvest + live dirty-file overlay + Leiden community centrality (`--wide-limit 40`).
3. **Stage 2 (Shortlist & Optional JEV Rerank):** Deterministic Stage-2 shortlist (`--deep-limit 10`, `--top 6`). With online JEV enabled and authorized, applies `ValidationMode::Strict` reranking; degrades cleanly in one turn (`--no-jev` semantics, exit `0`, explicit warning) on refusal, missing key, or offline repo policy.
4. **Stage 3 (CSR Impact + Bounded Memory Join):** 1-hop `GraphIndexView` impact traversal + read-only `state.sqlite` Memory advisory join (default on; opt out via `--no-memory`).

## 2. Exact Native CLI Reference

```bash
{{JEV_CMD}} locate \
  --repo . \
  --goal "<observable runtime behavior>" \
  [--terms "term1,term2"] \
  [--scope "sub/path"] \
  [--top 6] [--wide-limit 40] [--deep-limit 10] [--threshold 0.32] \
  [--detail brief|compact|impact|full] \
  [--json] [--no-jev] [--allow-build | --no-build] \
  [--include-memory | --no-memory] [--no-cache-result]

{{JEV_CMD}} locate expand <result_id> \
  --repo . \
  --section impact|callers|deps|tests|peers|memory|full \
  [--json] [--allow-stale]
```

- **Progressive Disclosure (`brief|compact|impact|full`):** `--detail compact` remains the default. Opt-in `--detail brief --json` emits the reduced structured ranked-path discovery envelope (path-only v1 with `range: null`, explicit `retrieval_qualifications`, observed 1-hop `impact_counts`, qualified operational Memory advisories, status/warnings, and Expand hint) while still persisting the complete `24h` artifact for `locate expand`; plain-text `--detail brief` (`range=none`) preserves the same qualifications and may be larger than `--detail compact` text. Path-only delivery does not assert the absence of matching symbols.
- **Expand Freshness & Shared Delivery Receipts (`MEMORY-04A` / `MEMORY-04B` / `MEMORY-04B-R1`):** Cached results expire hard at `24h` (`RESULT_EXPIRED`, exit `12`, non-overridable). For Memory-bearing sections (`--section memory` or `full`), `locate expand` checks the artifact's `memory_freshness` snapshot binding against `memory_store_revisions` strictly read-only (`MEMORY_ARTIFACT_STALE` on mismatch; `MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE` on legacy/missing/malformed/unavailable binding; both exit `12`, non-overridable via `--allow-stale`, zero stale Memory body emitted, while graph-only sections remain decoupled). Repository/branch/HEAD/dirty/graph drift within `24h` returns `STALE_RESULT` (exit `12`) unless `--allow-stale` is passed (returns historical data with `is_current=false` and `0` delivery receipts when Memory freshness holds or the section is graph-only). Both `locate` and current `locate expand --section memory|full` emit shared canonical `dsig-v1:` `delivery_refs` (framed BLAKE3-128: `dsig-v1:` + 32 hex chars = 40 chars) for eligible advisories, bind the delivery scope and live tracked `compact_epoch` before stdout emission, and commit `memory_seen_deliveries` receipts strictly post-flush only if the live tracked epoch still matches (or an explicit `--delivery-epoch` override applies), suppressing redundant automatic hook repeats within that same scope and `compact_epoch` without claiming host uptake or suppressing explicit `locate`/`memory recall`.
- **Zero-Network Flag:** Pass `--offline` (global) or `--no-jev` for strictly local operation.

## 3. Operational Boundaries (Evidence, Privacy & Policy)

- **Decision-Oriented Framing:** Keep task intent, the Locate retrieval request (`--goal`/`--terms`), and subsequent direct source verification conceptually separate without introducing a new structured schema. Include the pending source-verification decision in `--goal` when it materially distinguishes candidates, and keep `--terms` small and domain-focused rather than treating longer goals or more terms as automatically better.
- **Evidence Qualification:** Candidate ranks and optional judgment scores reflect visible metadata ordering, not proof of actual source behavior; read live source directly before making consequential implementation claims or edits.
- **Non-Absence & Bounded Follow-Up:** Missing candidates, incomplete/truncated retrieval, and low judgment scores do not prove source absence. Use `DIRECT` lookup or targeted follow-up only when unresolved uncertainty can change the decision; do not blindly raise `--top`, `--wide-limit`, or `--deep-limit`.
- **Free-Text `--goal` & Outbound Authority:** When optional online judgment runs, `--goal` is sent as `query_text_untrusted`; metadata-only validation is not universal DLP. Never place secrets, private source excerpts, sensitive user content, or absolute local paths in `--goal`. Respect machine/repository outbound policy and caller authority, and do not enable online judgment merely because the provider is inexpensive.
