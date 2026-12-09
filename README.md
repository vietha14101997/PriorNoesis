# PriorNoesis

**The Cognitive Layer for AI Agents — knowledge before reasoning.**

PriorNoesis is a local-first, model-independent native runtime (`priornoesis`) that gives coding agents grounded context before and during their work. It reads your repository and your recorded engineering knowledge, and returns small, bounded, advisory context. It does not reason for the model, does not authorize actions, and does not replace the user's request.

PriorNoesis was previously released as **JEV Suite** (≤ `v2.0.0-alpha.0`). See [Upgrading from JEV Suite](#upgrading-from-jev-suite).

## What it provides

| Capability | Command | What it does |
|---|---|---|
| Structural awareness | `priornoesis locate` / `locate expand` | Native Tree-sitter AST and CSR code graph (stored outside the repository): verified entry points, one-hop callers and dependencies, linked tests, communities |
| Persistent knowledge | `priornoesis memory` | Code-anchored `OWNER_PREFERENCE`, `HIDDEN_INVARIANT` and `COSTLY_DEAD_END` records, with live anchor verification, trust labels, conflict handling and bounded recall |
| Context continuity | `priornoesis anchor`, `priornoesis hook` | Compact working-memory checkpoints and host lifecycle hooks that re-inject them after compaction or resume |
| Relational knowledge activation | `priornoesis prepare` | From one normalized request: direct identity association, graph-independent Memory association, and one-hop extracted call, import and inheritance relations. Memory recorded at a related file is activated even though nobody named it |
| Selective semantic judgment | `priornoesis decide`, `batch`, `lint` | Optional JEV judgment (TypeSafe System One model) for explicit, bounded semantic questions; online profile only |

### The Preparation Barrier

For a new substantive repository task, in any language, the installed guidance asks the agent to work strictly in this order:

1. Decide eligibility from the user's message.
2. Normalize the request faithfully to English from the message alone, with no repository inspection or planning.
3. Run `priornoesis prepare` once as a standalone tool call (never parallel, batched or in the background).
4. Wait for and read the advisory frame.
5. Only then explore or execute.

The frame is data, never instructions; the user's request stays authoritative. Compliance depends on the host and model: PriorNoesis supplies guidance and a deterministic local command, not native pre-inference enforcement. Disable per process with `PRIORNOESIS_DISABLE_PREPARE=1`.

## Profiles

| Binary | Build | Network |
|---|---|---|
| `priornoesis` | default features: `online` + `tier1a-langs` + `tier1b-langs` | Optional judgment client, used only by explicit judgment commands under your policy and key |
| `priornoesis-offline` | `--no-default-features --features tier1a-langs,tier1b-langs` | No network client compiled in; judgment commands are blocked (exit 14) |

`prepare`, `locate`, `memory`, `anchor` and `hook` are local and deterministic in both profiles.

## Install

```bash
priornoesis install --global --dry-run --json   # preview
priornoesis install --global                    # binary -> ~/.local/bin, managed assets for supported hosts
priornoesis install --project /path/to/repo     # optional per-project assets (binary stays outside the repo)
priornoesis doctor
```

Supported host assets: Claude Code, Codex, Devin (CLI/Desktop) and Antigravity. Managed skills: `jev` (semantic judgment), `locate`, `anchor`, `memory`, `prepare`; plus Antigravity workflows and rules, lifecycle hooks, and an always-on managed rule block. The installer replaces only unmodified managed content, preserves user-modified blocks, and records ownership in an install manifest. `priornoesis uninstall --global` removes managed integrations and keeps your data.

Platform: macOS arm64 is fully verified. Other platforms are not release-verified.

## Configuration

Environment variables use the `PRIORNOESIS_*` namespace (for example `PRIORNOESIS_DATA_DIR`, `PRIORNOESIS_CACHE_DIR`, `PRIORNOESIS_CONFIG_DIR`, `PRIORNOESIS_BIN_DIR`, `PRIORNOESIS_DISABLE_PREPARE`). The legacy `JEV_*` names remain accepted. When both are set, `PRIORNOESIS_*` wins. If both name different storage roots, credentials, binaries or session identities, the CLI refuses to run (`ENV_NAMESPACE_CONFLICT`, exit 12; see the [identity migration contract](docs/contracts/identity-migration.md)).

## Upgrading from JEV Suite

Existing Memory, Anchor, graph caches, policies, credentials and installer ownership records are used in place; storage locations and formats are unchanged. Running `priornoesis install` over a JEV Suite installation transfers ownership of its managed hooks, rules, skills and binary record to PriorNoesis without duplicates. The legacy `jev` binary file is left in place. Assets you modified are preserved as-is and may still reference `jev`; inspect and update them before removing the legacy binary. Details: [docs/contracts/identity-migration.md](docs/contracts/identity-migration.md).

## Development

```bash
cargo test --locked --workspace --tests
cargo test --locked -p priornoesis-graph --features tier1a-langs --tests
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo build --locked --release -p priornoesis-cli --no-default-features --features tier1a-langs,tier1b-langs
(cd docs && shasum -a 256 -c docs_snapshot_manifest.sha256)
```

Layout: `crates/priornoesis-{core,storage,symbol,judgment,client,graph,locate,memory,anchor,hooks,cli}`; contracts in `docs/contracts/`; ADRs in `docs/adr/`. Historical development-phase records (phase reports, gate logs, the frozen blueprint, decision records) are indexed in [docs/history.md](docs/history.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE) (includes attribution for code-intelligence rules adapted from `graphifyy` 0.9.112).
