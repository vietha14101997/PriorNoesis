---
name: locate
description: >-
  Native AST/CSR & JEV System One code and impact locator (`jev locate`). Use when structural
  discovery or semantic navigation would materially improve the next action. Skip when current
  context is sufficient, use direct grep/glob/read when exact paths/symbols/literals are known or
  exhaustive search is required, and use `jev locate expand` when additional context is needed after Locate.
argument-hint: "--goal \"<behavior>\" [--terms <csv>] [--scope <prefix>]"
allowed-tools:
  - read
  - grep
  - glob
  - exec
triggers:
  - user
  - model
---

# `/locate` — Native Precision Code & Impact Locator

`{{JEV_CMD}} locate` uses the built-in `jev-graph` Tree-sitter AST/CSR engine (stored externally in
`JEV_CACHE_DIR/graphs/` with zero repository footprint) and optional JEV System One reranking to
surface ranked candidate files, 1-hop callers/dependencies, community peers, linked unit tests,
and active `/memory` advisories.

---

## 1. Adaptive Tool Selection (`SKIP` / `DIRECT` / `LOCATE` / `EXPAND`)

Choose the lowest-overhead tool that answers the active question accurately; **do not require Locate for every task**:

1. **`SKIP`:** Current context is sufficient (you have already inspected the relevant code or settled a deterministic question). Do not run `grep` or `jev locate`.
2. **`DIRECT`:** The exact file path, symbol name, literal error/log string, config/env key, or route literal is known, OR an exhaustive line-by-line search across the repository is required (e.g., symbol rename). Use `grep` / `glob` / `read` directly.
3. **`LOCATE`:** Structural discovery, cross-module behavioral search, architectural ownership, or blast-radius/impact navigation would materially improve the next action (or initial direct lookup missed or returned noisy unrelated hits). Run `{{JEV_CMD}} locate` once (`--detail compact` is default; choose `--detail brief --json` for the reduced structured ranked-path discovery envelope when selecting files to read directly—plain-text `--detail brief` is also supported and may be larger than `--detail compact` text because it preserves additional qualifications; choose `--detail impact` for relationship/change-impact analysis, or `--detail full` when rich accounting/diagnostics are needed).
4. **`EXPAND`:** Additional local context (`impact`, `callers`, `deps`, `tests`, `peers`, `memory`, `full`) is necessary *after* a `jev locate` run returned a `result_id`. Run `{{JEV_CMD}} locate expand <result_id> --section <sec>` to retrieve only the missing relationship or evidence needed for the next decision.

---

## 2. API Key & Offline Mode

1. Check local key & policy status without network calls:
   ```bash
   {{JEV_CMD}} key status
   ```
   **STRICTLY FORBIDDEN:** Never `read`, `cat`, `echo`, or print `~/.config/jev/api_key`.
2. If the key is missing (exit `2`), outbound policy blocks JEV, or JEV returned `KEY_UNAVAILABLE` (exit `10`), pass `--no-jev` (or global `--offline`) so `{{JEV_CMD}} locate` builds/queries the local native CSR graph and memory advisories with zero network calls.

---

## 3. Exact Native CLI Commands

```bash
# Compact behavioral & structural lookup (default --detail compact, memory enabled)
{{JEV_CMD}} locate \
  --repo . \
  --goal "Keychain credential lock acquisition, recovery state machine, and refresh backoff" \
  --terms "keychain,lock,recover,refresh,backoff"

# Reduced structured ranked-path discovery envelope (path-only v1: no line ranges; full artifact still cached; use --json for compact envelope, plain-text Brief may be larger than Compact text)
{{JEV_CMD}} locate --repo . --goal "<observable behavior>" --terms "<csv>" --detail brief --json

# Include 1-hop impact details immediately when planning edits
{{JEV_CMD}} locate --repo . --goal "<observable behavior>" --terms "<csv>" --detail impact

# Expand a cached result (24h TTL; zero network, zero graph rebuild)
{{JEV_CMD}} locate expand <result_id> --repo . --section impact
```

Verified native `jev locate` flags (full reference in [references/locate-architecture.md](./references/locate-architecture.md)):
- `--repo <PATH>` (default `.`), `--goal <TEXT>` (required), `--terms <CSV>` (comma-separated)
- `--scope <PREFIX>`, `--top <1..=64>` (default `6`), `--wide-limit <1..=200>` (default `40`), `--deep-limit <1..=64>` (default `10`), `--threshold <0.0..=1.0>` (default `0.32`)
- `--detail <brief|compact|impact|full>` (default `compact`), `--json`
- `--no-jev`, `--offline` (global), `--allow-build`, `--no-build`, `--include-memory`, `--no-memory`, `--no-cache-result`
- `locate expand <RESULT_ID> --repo <PATH> --section <impact|callers|deps|tests|peers|memory|full> [--json] [--allow-stale]`

---

## 4. Acting on Results (Verify Live Source Before Editing)

1. **Read sufficient current source and surrounding dependencies to verify an intended edit:** Never edit code from `locate` summaries or excerpts alone. Read the relevant implementation and surrounding call/type boundaries needed for safe editing (full-file reads are not mandatory for every edit when localized context suffices).
2. **Inspect Impact & Tests:** Use `--detail impact` or `{{JEV_CMD}} locate expand <id> --section impact|callers|deps|tests` when planning signature or contract changes.
3. **Follow Dynamic Hops Directly:** If reading a candidate reveals a literal env var, JSON key, or route string invisible to static AST edges, switch to **`DIRECT`** (`grep`) for that literal.
4. **Respect Surfaced Memory Advisories:** If a recalled shard reports `[CODE_MODIFIED_SINCE_SAVED]` or `[PARTIAL_ANCHOR_REMOVED]`, re-verify the live implementation before relying on it.
