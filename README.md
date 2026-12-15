# PriorNoesis

**The cognitive layer for AI coding agents**

*Knowledge before reasoning. Evidence before action.*

[![Release](https://img.shields.io/badge/release-v2.0.0--alpha.3.1-blue)](https://github.com/vietha14101997/PriorNoesis/releases/tag/v2.0.0-alpha.3.1)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-macOS%20arm64-lightgrey)](docs/install.md)
[![Runtime](https://img.shields.io/badge/runtime-native%20Rust-orange)](Cargo.toml)

PriorNoesis is a standalone, local-first toolkit that helps an AI agent work with a codebase, preserve important engineering knowledge, continue interrupted work, and make better-grounded decisions. It combines native repository analysis, durable memory, session-scoped working context and optional structured semantic judgments in one Rust runtime.

It is **not another coding model, autonomous agent, or agent orchestration service**. The Main LLM remains responsible for understanding the task, reading live evidence, making decisions and executing authorized actions. PriorNoesis provides bounded context and judgments at points where those can help.

## Why use PriorNoesis?

| Common problem | Capability |
| --- | --- |
| An agent starts a new task with little relevant context | **Prepare** associates the request with existing code and recorded knowledge before exploration. |
| The agent knows the desired behavior but not where it is implemented | **Locate** ranks structural entry points, relationships and tests. |
| Important invariants or failed approaches are rediscovered repeatedly | **Memory** stores small, code-anchored engineering knowledge records. |
| Context compaction or a resumed session loses unfinished work | **Anchor** preserves a compact, scoped checkpoint. |
| Several plausible actions compete, or passing tests hide an untested assumption | **JEV** guides decision checkpoints and optional structured semantic consultation. |

The aim is to reduce avoidable exploration, repeated discovery and unsupported assumptions. The benefit depends on the repository, task, host and model. No fixed token savings, answer-quality improvement, or guaranteed discovery rate is claimed.

## Quick start

The current release is **[v2.0.0-alpha.3.1](https://github.com/vietha14101997/PriorNoesis/releases/tag/v2.0.0-alpha.3.1)**, a maintenance prerelease with the revised JEV decision procedure.

On an Apple Silicon Mac, review [the installer](install.sh) and [installation guide](docs/install.md), then install:

```bash
curl -fsSL https://raw.githubusercontent.com/vietha14101997/PriorNoesis/v2.0.0-alpha.3.1/install.sh | bash
```

No sudo, Python environment, standalone Graphify installation, external graph service or API key is required for native functionality. The bootstrap downloads the version-pinned package, checks its archive and executable hashes, and delegates installation to the native installer.

```bash
priornoesis --version
priornoesis doctor
priornoesis mode status
```

Start a new agent session in your repository. Managed integrations are available for **Claude Code, Codex, Devin CLI/Desktop and Antigravity**. Skills, rules, workflows and lifecycle hooks vary by host. Host support does not mean every model or host version will follow guidance perfectly.

A fresh installation without configured credentials defaults to Offline mode. You can also download either release archive and install manually. See [installation instructions](docs/install.md).

## One runtime, five cognitive skills

```mermaid
flowchart TD
    U[User task] --> A[Main LLM in agent host]
    A -->|Eligible task opening| P[Prepare]
    G[(Native graph index)] --> P
    M[(Durable Memory)] --> P
    W[(Scoped Anchor context)] --> P
    P -->|Advisory frame or no frame| A
    A -->|Structural discovery needed| L[Locate]
    G --> L
    M --> L
    L -->|Ranked evidence and result ID| A
    A -->|Read, test, edit under authority| R[Repository]
    A -->|Decision checkpoints| J[JEV skill]
    J -. Authorized semantic request .-> S[TypeSafe or OpenRouter]
    S -. Structured judgment .-> J
    J --> A
    H[Supported host lifecycle hooks] --> W
    H -->|Eligible knowledge recall| M
    W -->|Checkpoint and restoration| A
    A -->|Explicit knowledge admission| M
```

This diagram shows information flow, not a mandatory sequence of tool calls. The agent should use the lowest-cost source of reliable evidence for each decision.

### 1. Prepare — attention before exploration

At the start of a new substantive repository task, the installed Preparation Barrier guides the agent to faithfully normalize the request to English and run Prepare once, before substantive repository exploration. Identifiers, paths, constraints and uncertainty must be preserved.

```bash
priornoesis prepare --repo . <<'REQUEST'
Investigate how failed retries affect the job scheduler.
REQUEST
```

Prepare extracts explicit paths, identifiers and lexical terms; associates existing scoped working context and Memory anchors; and queries usable graph evidence. Named or qualifying lexical symbols can seed bounded, one-hop extracted relationships. Independently eligible recorded knowledge may be included.

The output is an advisory frame of at most **4,096 UTF-8 bytes**, containing some combination of recorded knowledge, entry points, relationships and related cues. A route diagnostic records degraded or unavailable inputs. When evidence is insufficient, Prepare returns **no frame**; this is not a finding that relevant code or knowledge does not exist.

In Alpha 3.1, Prepare is deterministic and **does not contact JEV or any remote model**. It never cold-builds a missing graph, but may conditionally refresh an existing graph. It can also record qualifying Memory delivery receipts. It is local, not necessarily filesystem-read-only. Use it only within authorized scope; `PRIORNOESIS_DISABLE_PREPARE=1` disables execution before retrieval.

Skip acknowledgements, same-task continuation, already-prepared tasks, and questions that need no repository context. Do not retry an empty or failed preparation. The original request and live evidence remain authoritative.

[Prepare contract](docs/contracts/prepare.md) · [Prepare skill](crates/priornoesis-cli/assets/skills/prepare/SKILL.md)

### 2. Locate — structural navigation and impact analysis

Use Locate when structural discovery would materially improve the next inspection. If you already know the exact path, symbol or literal, direct read/grep is often better.

```bash
priornoesis locate --repo . \
  --goal "Find the implementation enforcing retry budget before changing it" \
  --terms "retry,budget"
```

Locate verifies the external index against the worktree and, when permitted, builds or updates it. Native candidate discovery uses lexical posting lists, deterministic ranking and structural evidence. Optional JEV reranking is subject to effective policy; if unavailable, the accepted native order is retained without fabricated semantic scores.

The pipeline can expose ranked files, symbols, extracted callers and dependencies, linked tests, community peers, capability limitations and applicable Memory advisories. Results use progressive disclosure:

| Output | When to use |
| --- | --- |
| `--detail compact` (default) | Read a bounded overview before selecting files. |
| `--detail brief --json` | Select candidate paths from a reduced structured envelope; no line ranges are promised. |
| `--detail impact` | Examine relationships and likely change-impact context. |
| `--detail full` | Inspect detailed accounting and diagnostics. |
| `locate expand <result_id> --section <section>` | Retrieve a missing section of a cached result. |

```bash
priornoesis locate expand <result_id> --repo . --section callers
```

Replace the placeholder with the returned result ID. Expansion is local, uses cached artifacts (24-hour TTL), does not rebuild the graph and checks freshness before disclosure. Memory-bearing expansion has additional namespace revision and snapshot-fingerprint checks; stale Memory is not made current by `--allow-stale`.

The index describes extracted structure, not complete runtime behavior. Dynamic dispatch, reflection, generated code, parse failures and unresolved references can limit coverage. Inspect live source and relevant tests before acting; absence from a shortlist is not proof of absence.

Use global `--offline` or Locate's `--no-jev` for deterministic local navigation, and `--no-build` when graph publication is not permitted.

[Locate contract](docs/contracts/locate.md) · [Locate skill](crates/priornoesis-cli/assets/skills/locate/SKILL.md)

### 3. Memory — durable engineering knowledge

Memory is not a transcript archive or a general-purpose chatbot memory. It stores small, non-obvious engineering statements in external SQLite state, scoped to repository identity and, when applicable, revision and code anchors.

| Record kind | Meaning |
| --- | --- |
| `OWNER_PREFERENCE` | An explicitly stated, durable owner constraint or preference. |
| `HIDDEN_INVARIANT` | A non-obvious constraint tied to a file or symbol. |
| `COSTLY_DEAD_END` | A plausible approach shown to fail, tied to its relevant code. |

```bash
priornoesis memory status --repo .
priornoesis memory list --repo .
```

Explicit admission checks content, scope and anchors. A commit touching a file does not prove the statement is technically correct; current ordinary writes remain tentative. Retrieval checks live symbol fingerprints, applicability, trust, conflicts and decay. Conflicting or changed records are not silently treated as established facts.

Memory is available through explicit recall, eligible Locate/Prepare results and supported host lifecycle recall. Session/epoch-bound delivery receipts suppress redundant automatic delivery; they do not make a statement true.

`remember` records an explicitly selected item. `distill` extracts candidates from an explicit capsule using semantic selection and withholds admission when the required judgment is unavailable. `export`/`import` support portable knowledge exchange, not full database restoration. `forget` retires a record; `purge` requires an explicit destructive scope. Secure deletion options cannot guarantee forensic erasure from SSDs or backups.

[Memory contract](docs/contracts/memory.md) · [Memory skill](crates/priornoesis-cli/assets/skills/memory/SKILL.md)

### 4. Anchor — scoped working-memory continuity

Anchor preserves unfinished working context rather than all conversation history. Its capsule has a goal and five bounded slots:

- User constraints.
- Pinned file/symbol locations.
- Ruled-out approaches.
- Completed outcomes.
- Next atomic steps.

The rendered capsule is limited to **2,200 characters** (roughly 550 tokens, an estimate). Save it at a meaningful phase boundary when unresolved work remains; context pressure alone is not a reason to save.

```bash
priornoesis anchor status --repo .
priornoesis anchor show --repo .
```

Manual checkpoints are durable. Supported lifecycle hooks can reinject historical context after compaction or resume. A best-effort auto-shadow may provide a labeled fallback when no qualifying manual checkpoint exists. The adaptive meter uses host usage, configured context-window information or transcript-based estimates as available; unknown capacity is not invented.

Checkpoints are scoped by repository/worktree, branch and session identity, with explicit targeted handoff where appropriate. A handoff is bound to a source revision and nonce. Historical instructions do not grant new permission. Clear finished working state independently of Memory admission.

[Anchor contract](docs/contracts/anchor.md) · [Anchor skill](crates/priornoesis-cli/assets/skills/anchor/SKILL.md)

### 5. JEV — structured semantic judgment at decision checkpoints

JEV complements local evidence. It is not a general text-generation answer, a proof engine or an authority that can approve actions.

The revised Alpha 3.1 skill asks the Main LLM to run a checkpoint procedure:

| Event | Trigger |
| --- | --- |
| PLAN | After initial inspection, before choosing a nontrivial approach. |
| FORK | Credible next actions compete. |
| COMMIT | A consequential action, assumption or claim is about to be accepted. |
| SURPRISE | An observation contradicts expectations. |
| STALL | A meaningful attempt failed and the next informative check is unclear. |
| CLOSE | Before consequential completion or handoff. |

Check what the evidence actually establishes, identify an important uncovered premise or alternative, and choose **DIRECT**, **RESOLVED**, **ASK** or **BLOCKED**. Use a discriminating direct check when it suffices. If an authorized judgment can change the next action, construct a minimal state and question, lint, consult, interpret and verify. There is no invocation quota; zero calls is valid.

JEV supports four structured question primitives:

| Primitive | Purpose |
| --- | --- |
| `noul` | Assess one specific yes/no predicate. |
| `choice` | Compare bounded alternatives under one criterion. |
| `score` | Assess an explicitly defined ordered degree. |
| `box` | Locate a region in an authorized image with verified provider image binding. |

A request contains `state` and `questions`. Questions are independent; put shared facts and alternatives in the state. For a choice, use a fit predicate as well, and distinguish relative preference from applicability. Shares, scores and confidence fields are not calibrated proof.

For example, save the following synthetic payload as `ask-1.json`:

```json
{
  "state": {
    "facts": ["Large exports stall", "Small exports use the same reader", "One stalled sample showed high CPU"],
    "limit": "One stage can be timed per replay",
    "options": {
      "read_wait": "Time spent waiting for the next input block",
      "convert_time": "Time spent converting each loaded block"
    }
  },
  "questions": {
    "probe_fits": {
      "type": "noul",
      "instructions": "Can any listed timing probe help separate read delay from conversion cost on a stalled replay?"
    },
    "first_probe": {
      "type": "choice",
      "instructions": "Which probe would best distinguish the two causes on one stalled replay?",
      "criteria": {
        "read_wait": "Time spent waiting for the next input block",
        "convert_time": "Time spent converting each loaded block"
      }
    }
  }
}
```

Strict lint is local. Only when the user has authorized this provider, data and purpose, effective policy permits it, and the exact request passes strict lint with zero errors and warnings, dispatch:

```bash
priornoesis --offline lint --input ask-1.json --strict &&
  priornoesis decide --repo . --data-class general_payload --input ask-1.json
```

Inspect the full JSON, refusal and validation status. A valid judgment may guide the next probe; the observed timing decides what is true. The shell guard is deliberate: do not assume every direct runtime dispatch enforces strict lint automatically. Batch requests also require per-request lint and authorization.

[JEV skill](crates/priornoesis-cli/assets/skills/jev/SKILL.md) · [API and primitives](crates/priornoesis-cli/assets/skills/jev/references/api-and-primitives.md) · [Judgment API contract](docs/contracts/judgment-api.md)

## Native architecture

PriorNoesis is written in Rust and runs as standalone CLI processes, with no required background daemon.

| Component | Responsibility |
| --- | --- |
| Tree-sitter extractors and resolution | Parse supported source languages into structural entities and typed relationships. Preserve unresolved references and capability limits. |
| External graph index | Compact CSR (compressed sparse row) adjacency, inverted lexical postings, communities and immutable generation snapshots. |
| Incremental graph builder | Reuse compatible intermediate representations, invalidate affected dependencies and publish a validated generation atomically. |
| GraphIndexView | Bounded access to verified graph evidence, including supported dirty-file overlays. |
| Split SQLite storage | Separate durable engineering knowledge from rebuildable and best-effort session/cache state. |
| Judgment client | Policy-gated structured API, request/response validation, answer caching, bounded retry and budget accounting. |
| Host adapters and installer | Translate lifecycle events, bind scopes and maintain owned skills, rules, workflows and hooks. |

Graph snapshots are published outside the repository, using a per-worktree writer lock and an atomic manifest. Readers use validated generations; freshness and identity checks prevent outdated structure from being presented as current. Incremental invalidation is conservative where resolution cannot be established. This architecture does not guarantee that arbitrary repositories fit a fixed latency or memory budget.

Both release packages include **11 language extractors**: Python, JavaScript, TypeScript, Rust, Go, Java, C#, C, C++, Bash, Kotlin and Swift. Analysis tiers and per-file parsing/resolution capability differ. A default developer build omits the feature-gated Kotlin and Swift extractors unless enabled.

[Graph format](docs/contracts/graph-format.md) · [Architecture decisions](docs/adr/) · [Storage contract](docs/contracts/storage.md)

### Where data lives

On macOS, default resolved locations retain the earlier JEV Suite persistent identity:

| Layer | Default | Contents |
| --- | --- | --- |
| Configuration | `~/.config/jev/` | Private API key, policy, runtime-mode preference. |
| Durable state | `~/Library/Application Support/ai.typesafe.jev-suite/` | `state.sqlite`, knowledge, manual checkpoints, installation records and backups. |
| Cache/session state | `~/Library/Caches/ai.typesafe.jev-suite/` | `cache.sqlite`, external graph snapshots, incremental IR cache, result artifacts, receipts and ephemeral session state. |

Check actual resolved paths with `priornoesis doctor`. Cache loss does not erase durable Memory or manual Anchor records, but can remove indexes, cached results, delivery history and best-effort session continuity. The runtime accepts modern `PRIORNOESIS_*` variables and legacy `JEV_*` aliases; conflicting identity bindings fail closed. Do not delete stores or manually edit installation manifests as routine maintenance.

## Local-first operation and network authority

| Capability | Native offline behavior | Optional online behavior |
| --- | --- | --- |
| Prepare | Local association and advisory frame | Same local behavior in Alpha 3.1 |
| Locate | Native discovery, ranking and structural analysis | Policy-gated reranking |
| Memory | Explicit admission, verification, recall and management | Semantic checks or capsule distillation when authorized |
| Anchor | Local checkpoints and restoration | Optional quality audit on full save |
| JEV | Strict lint and status checks | Explicit `decide`, `batch` and credential `verify` |

Two release flavors are available:

- **Standard (`priornoesis`):** network-capable, supports configured Offline and Online modes.
- **Zero-network (`priornoesis-offline`):** compiled without the network client; cannot switch to Online.

```bash
priornoesis mode offline
priornoesis mode status
priornoesis policy show --repo . --data-class general_payload
```

For authorized online use, configure a TypeSafe or OpenRouter key through the installer's hidden-input setup or `key set --stdin`, set the necessary machine/repository policy and select `mode online`. Never paste keys into an agent prompt or command-line argument.

Online mode is only a preference. Compile-time capability, invocation flags, runtime mode, machine ceiling, repository policy, data class, credentials and circuit breaker can restrict effective access. Status commands do not probe provider availability. A cache hit can avoid transport but does not bypass policy.

Native functionality continues when remote judgment is unavailable. Explicit judgment fails rather than inventing an answer. Semantic refusal and missing results are not evidence of correctness. Metadata validation and secret scrubbing do not replace data classification or user authorization.

Configured Offline mode blocks provider requests and automatic update notices, but explicitly requested software updates may still download public release assets. The zero-network build provides compile-time network isolation and is updated manually.

[Runtime mode and network policy](docs/contracts/runtime-mode.md)

## Installation and operational commands

| Action | Command |
| --- | --- |
| Diagnose build and effective storage paths | `priornoesis doctor` |
| Inspect configured/effective mode | `priornoesis mode status` |
| Inspect key status without exposing the key | `priornoesis key status --json` |
| Inspect command flags | `priornoesis --help` or `priornoesis <command> --help` |
| Check for an eligible prerelease update | `priornoesis update --check` |
| Verify and preview an update | `priornoesis update --dry-run` |
| Apply an update after confirmation | `priornoesis update` |
| Enable optional update notices | `priornoesis update --notify on` |
| Preview a global install | `priornoesis install --global --dry-run --json` |
| Install or upgrade project scope | `priornoesis install --project <DIR>` |
| Remove managed global integrations | `priornoesis uninstall --global` |
| Also remove the owned executable when safe | `priornoesis uninstall --global --remove-bin` |

The native installer tracks ownership, preserves user-modified content and backs up managed changes. Project scopes are updated separately. Existing JEV Suite installations can upgrade through the supported path; legacy binaries may remain until references are resolved. Uninstall preserves knowledge, configuration and state for later reinstall.

## Current release boundaries

Alpha 3.1 is an open-source prerelease verified on **macOS arm64**. Binaries are ad-hoc signed, not Developer ID signed or notarized. Checksums establish byte integrity, not publisher authentication. Other platforms are not release-verified.

The release includes the accepted procedural JEV skill and aligned managed guidance. It does **not** include automatic JEV calls inside Prepare, a new semantic Prepare retrieval engine, or an Alpha 4 architecture redesign. Prepare can return No Frame even with a fresh graph. Its conditional refresh and local storage behavior mean it should not be treated as a pure read-only query. The installed Preparation Barrier is guidance, not a universal host-enforced security boundary.

Static analysis is incomplete by nature; knowledge records can age or conflict; session restoration depends on supported host lifecycle and valid identity; judgments may be incorrect. The product helps the Main LLM investigate and decide, but does not guarantee correct code, comprehensive tests, perfect recall, or model compliance.

## Documentation

- [Installation, upgrade and uninstall](docs/install.md)
- [Prepare](docs/contracts/prepare.md) · [Locate](docs/contracts/locate.md) · [Memory](docs/contracts/memory.md) · [Anchor](docs/contracts/anchor.md)
- [Judgment API](docs/contracts/judgment-api.md) · [Runtime mode](docs/contracts/runtime-mode.md)
- [Graph format](docs/contracts/graph-format.md) · [Storage](docs/contracts/storage.md) · [Installer ownership](docs/contracts/installer.md)
- [Host lifecycle contracts](docs/contracts/hooks/) · [Architecture decisions](docs/adr/)
- [JEV Suite identity migration](docs/contracts/identity-migration.md)
- [Releases](https://github.com/vietha14101997/PriorNoesis/releases) · [Report an issue](https://github.com/vietha14101997/PriorNoesis/issues)

Some historical contracts retain earlier JEV naming or command descriptions. Use the current executable's help and installed skills for operational syntax.

## License

Apache License 2.0 — see [LICENSE](LICENSE). [NOTICE](NOTICE) preserves attribution for code-intelligence rules adapted from `graphifyy` 0.9.112.

PriorNoesis was formerly JEV Suite. The name changed; persistent identity was preserved for compatible upgrades. The installed skill name `jev` denotes the judgment capability, not a separate legacy runtime.

---

**Knowledge before reasoning. Evidence before action.**
