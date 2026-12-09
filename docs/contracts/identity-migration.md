# Contract: PriorNoesis product identity and JEV Suite upgrade compatibility

Applies from `2.0.0-alpha.1`. PriorNoesis is the product formerly released as JEV Suite (≤ `2.0.0-alpha.0`). Branding changed; persistent identity did not.

## 1. Identity mapping

| Surface | JEV Suite (≤ 2.0.0-alpha.0) | PriorNoesis (2.0.0-alpha.1) |
|---|---|---|
| Product | JEV Suite | PriorNoesis |
| Online binary / installer identity | `jev` | `priornoesis` |
| Offline binary / installer identity | `jev-offline` | `priornoesis-offline` |
| Rust crates | `jev-{core,storage,symbol,judgment,client,graph,locate,memory,anchor,hooks,cli}` | `priornoesis-{…}` (same set) |
| Environment namespace | `JEV_*` | `PRIORNOESIS_*` (legacy `JEV_*` accepted) |
| Prepare kill switch | `JEV_DISABLE_PREPARE=1` | `PRIORNOESIS_DISABLE_PREPARE=1` (legacy accepted) |
| Guidance heredoc delimiter | `JEV_REQUEST_EOF` | `PRIORNOESIS_REQUEST_EOF` |
| Legacy-integration retirement module | `install/graphify.rs` | `install/legacy_retirement.rs` (behavior and flags unchanged) |
| Comparator reference fixtures | `tests/golden_fixtures/graphify_0_9_112/*.graph.json`, `tests/golden_fixtures/phase2{a6,b}/*/graphify_0_9_112.graph.json` | `tests/golden_fixtures/historical_reference_v1/*.graph.json`, `…/reference.graph.json` (byte-identical graphifyy 0.9.112 outputs; historical paths remain at tag `v2.0.0-alpha.0`) |

## 2. Unchanged persistent identifiers (do not rename)

Storage roots and names: `~/.config/jev/` (config, `api_key`, `policy.json`); platform data/cache dirs under the `ai.typesafe.jev-suite` project identity (`jev-suite` fallbacks); `state.sqlite` and `cache.sqlite` with schemas state v5 / cache v4; graph cache format (builder semantics 9, JEVIDX 2). Locate result hash domain `jev_locate_result_v2`; Memory `dsig-v1` receipts, compact epochs, fingerprints, repository/store keys; session semantics and native host variables. Installer ownership: install manifests in the data dir, managed directory marker `.jev_suite_managed` / `jev-suite-v2`, managed rule markers `<!-- jev-locate-routing:start/end -->`, the Antigravity hook group key `jev_anchor`, backups and restore manifests. The skill name `jev` denotes the JEV judgment model capability and is kept. Historical external identifiers used for legacy detection, such as the Python v1 script `jev_client.py`, are kept verbatim.

## 3. Environment precedence

For every variable read by the product, a non-empty `PRIORNOESIS_<X>` takes precedence over `JEV_<X>`. For the identity variables `CONFIG_DIR`, `DATA_DIR`, `CACHE_DIR`, `API_KEY_FILE`, `POLICY_FILE`, `BIN_DIR`, `SESSION_ID` and `PLATFORM`, supplying both names with different trimmed values is a conflict: the CLI exits `12` with `ENV_NAMESPACE_CONFLICT` before resolving any storage, and `priornoesis hook` emits `{}` (exit 0) without touching storage. Equal values, or only one name, are accepted. No second store is ever created or combined.

## 4. Upgrading an existing installation

`priornoesis install` reads the existing install manifest in the unchanged data dir. A recorded binary identity `jev` is accepted as the predecessor of `priornoesis` (and `jev-offline` of `priornoesis-offline`); the other flavor, current or legacy, remains a cross-flavor conflict (`BINARY_IDENTITY_MISMATCH`). Ownership then transfers through the existing mechanisms:
- hooks: manifest-owned entries recorded with the old `… jev hook --platform …` command are removed and replaced by the new command, so no hook is duplicated; modified or unverified hooks are preserved and reported;
- managed rule blocks and skills: same markers and directories, replaced only when unmodified; user-modified blocks are preserved;
- binary: the new binary is copied to `<bin-dir>/priornoesis` and becomes the manifest record. The legacy `<bin-dir>/jev` file is not deleted or modified. Managed assets that the installer replaced reference `priornoesis`; assets it preserved because you modified them (skills, managed rule blocks, hooks, workflows) are left untouched and may still reference the legacy `jev` executable or `jev` commands. Before removing the legacy executable, inspect such preserved assets (the install JSON lists them as skipped/preserved) and update or remove their legacy references yourself. The installer never rewrites protected user content.

Reversibility: installer backups and restore remain available as before. JEV Suite binaries reject a manifest whose identity is `priornoesis` (`BINARY_IDENTITY_MISMATCH`), so a downgrade fails closed rather than silently re-owning assets; uninstall PriorNoesis first. Memory, Anchor and graph data are never touched by install or uninstall.
