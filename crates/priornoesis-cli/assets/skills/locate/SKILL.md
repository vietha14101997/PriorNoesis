---
name: locate
description: >-
  Native AST/CSR & JEV System One code and impact locator (`priornoesis locate`). Use when structural
  discovery or semantic navigation would materially improve the next action. Skip when current
  context is sufficient, use direct grep/glob/read when exact paths/symbols/literals are known or
  exhaustive search is required, and use `priornoesis locate expand` when additional context is needed after Locate.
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

1. **`SKIP`:** Current context is sufficient (you have already inspected the relevant code or settled a deterministic question). Do not run `grep` or `priornoesis locate`.
2. **`DIRECT`:** The exact file path, symbol name, literal error/log string, config/env key, or route literal is known, OR an exhaustive line-by-line search across the repository is required (e.g., symbol rename). Use `grep` / `glob` / `read` directly.
3. **`LOCATE`:** Structural discovery, cross-module behavioral search, architectural ownership, or blast-radius/impact navigation would materially improve the next action (or initial direct lookup missed or returned noisy unrelated hits). Run `{{JEV_CMD}} locate` once (`--detail compact` is default; choose `--detail brief --json` for the reduced structured ranked-path discovery envelope when selecting files to read directly—plain-text `--detail brief` is also supported and may be larger than `--detail compact` text because it preserves additional qualifications; choose `--detail impact` for relationship/change-impact analysis, or `--detail full` when rich accounting/diagnostics are needed).
4. **`EXPAND`:** Additional local context (`impact`, `callers`, `deps`, `tests`, `peers`, `memory`, `full`) is necessary *after* a `priornoesis locate` run returned a `result_id`. Run `{{JEV_CMD}} locate expand <result_id> --section <sec>` to retrieve only the missing relationship or evidence needed for the next decision.

---

## 2. Formulating Decision-Centric Locate Queries

When **`LOCATE`** is needed for structural discovery, keep task intent, the retrieval request, and subsequent direct verification conceptually separate—do not serialize them into a new structured schema:

1. **State an observable behavior or specific evidence requirement in `--goal`:** Include the pending source-verification decision when it materially helps distinguish candidate roles—for example, finding the implementation enforcing a constraint, finding the test covering a failure condition, or finding callers relevant to an intended change.
2. **Keep `--terms` small and grounded in repository vocabulary:** Pass a few high-signal domain or subsystem terms. Do not treat longer natural-language goals or more terms as automatically better.

---

## 3. API Key, Offline Mode & Outbound Boundaries

1. Check local key & policy status without network calls:
   ```bash
   {{JEV_CMD}} key status
   ```
   **STRICTLY FORBIDDEN:** Never `read`, `cat`, `echo`, or print `~/.config/jev/api_key`.
2. **Protect free-text `--goal` inputs:** Do not put secrets, private source excerpts, sensitive user content, or absolute local paths into `--goal`. Metadata-only validation is not universal DLP.
3. **Respect network policy and caller authority:** If the key is missing (exit `2`), outbound policy blocks JEV, caller authority requires local execution, or JEV returned `KEY_UNAVAILABLE` (exit `10`), pass `--no-jev` (or global `--offline`) so `{{JEV_CMD}} locate` builds/queries the local native CSR graph and memory advisories with zero network calls. Do not enable online judgment merely because the provider is inexpensive.

---

## 4. Exact Native CLI Commands & Minimal Examples

```bash
# DIRECT (do NOT call locate): exact identifier/path already known
# e.g., when verifying symbol `verify_token_expiry` directly, use grep/read instead of locate.

# LOCATE — Implementation discovery (pending decision: locate constraint-enforcing implementation)
{{JEV_CMD}} locate \
  --repo . \
  --goal "Find the implementation enforcing keychain credential lock acquisition and refresh backoff before changing renewal behavior" \
  --terms "keychain,lock,refresh,backoff"

# LOCATE — Test coverage (different pending decision on related code: locate failure-condition tests)
{{JEV_CMD}} locate \
  --repo . \
  --goal "Find automated tests covering keychain lock contention and refresh retry failures before editing retry handling" \
  --terms "keychain,lock,retry,test"

# Reduced structured ranked-path discovery envelope (path-only v1: no line ranges; full artifact still cached; use --json for compact envelope, plain-text Brief may be larger than Compact text)
{{JEV_CMD}} locate --repo . --goal "<observable behavior and pending verification decision>" --terms "<csv>" --detail brief --json

# Include 1-hop impact details immediately when planning edits
{{JEV_CMD}} locate --repo . --goal "<observable behavior and pending verification decision>" --terms "<csv>" --detail impact

# Expand a cached result (24h TTL; zero network, zero graph rebuild)
{{JEV_CMD}} locate expand <result_id> --repo . --section impact
```

Verified native `priornoesis locate` flags (full reference in [references/locate-architecture.md](./references/locate-architecture.md)):
- `--repo <PATH>` (default `.`), `--goal <TEXT>` (required), `--terms <CSV>` (comma-separated)
- `--scope <PREFIX>`, `--top <1..=64>` (default `6`), `--wide-limit <1..=200>` (default `40`), `--deep-limit <1..=64>` (default `10`), `--threshold <0.0..=1.0>` (default `0.32`)
- `--detail <brief|compact|impact|full>` (default `compact`), `--json`
- `--no-jev`, `--offline` (global), `--allow-build`, `--no-build`, `--include-memory`, `--no-memory`, `--no-cache-result`
- `locate expand <RESULT_ID> --repo <PATH> --section <impact|callers|deps|tests|peers|memory|full> [--json] [--allow-stale]`

---

## 5. Acting on Results (Verify Live Source Before Claiming or Editing)

1. **Ranks and judgment scores are not proof of actual source behavior:** Read sufficient live source and surrounding call/type boundaries directly before making consequential implementation claims or edits (full-file reads are not mandatory when localized context suffices).
2. **Absence is not established by retrieval or scores:** Missing candidates, incomplete or truncated retrieval, and low judgment scores do not establish source absence. Use **`DIRECT`** inspection or targeted follow-up (`locate expand`, narrowed `--scope`) only when the unresolved information can change the decision; do not blindly increase `--top`, `--wide-limit`, or `--deep-limit`.
3. **Inspect Impact & Tests:** Use `--detail impact` or `{{JEV_CMD}} locate expand <id> --section impact|callers|deps|tests` when planning signature or contract changes.
4. **Follow Dynamic Hops Directly:** If reading a candidate reveals a literal env var, JSON key, or route string invisible to static AST edges, switch to **`DIRECT`** (`grep`) for that literal.
5. **Respect Surfaced Memory Advisories:** If a recalled shard reports `[CODE_MODIFIED_SINCE_SAVED]` or `[PARTIAL_ANCHOR_REMOVED]`, re-verify the live implementation before relying on it.
