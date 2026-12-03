# `jev locate` — Native Architecture & CLI Reference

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
- **Expand Freshness:** Cached results expire hard at `24h` (`RESULT_EXPIRED`, exit `12`, non-overridable). Repository/branch/HEAD/dirty/graph drift within `24h` returns `STALE_RESULT` (exit `12`) unless `--allow-stale` is passed (returns historical data with `is_current=false` and `0` delivery receipts).
- **Zero-Network Flag:** Pass `--offline` (global) or `--no-jev` for strictly local operation.
