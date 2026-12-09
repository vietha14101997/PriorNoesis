# PriorNoesis

**The Cognitive Layer for AI Agents**

*Knowledge before reasoning.*

[![Release](https://img.shields.io/badge/release-v2.0.0--alpha.2-blue)](https://github.com/vietha14101997/PriorNoesis/releases/tag/v2.0.0-alpha.2)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-macOS%20arm64-lightgrey)](docs/install.md)
[![Runtime](https://img.shields.io/badge/runtime-native%20Rust-orange)](Cargo.toml)

AI coding agents can read code, but they do not automatically know which part of a repository matters, which constraints must be preserved, what previous attempts failed, or where work stopped in an earlier session.

**PriorNoesis gives the agent relevant, grounded knowledge before it starts exploring or acting.** It is a local-first cognitive layer that combines repository structure, persistent engineering knowledge and working-memory continuity into small, bounded context.

It does not replace the model. It gives the model a better starting point.

## Get started

On an Apple Silicon Mac:

```bash
curl -fsSL https://raw.githubusercontent.com/vietha14101997/PriorNoesis/main/install.sh | bash
```

No API key, Python environment or external graph service is required for native capabilities. A fresh installation without a key defaults to Offline mode. The installer sets up managed integrations for **Claude Code, Codex, Devin (CLI/Desktop) and Antigravity**.

```bash
priornoesis --version
priornoesis mode status
```

Open a new agent session and work normally. The installed guidance tells the agent when to prepare context, when to use structural navigation, and when direct search is sufficient.

[Installation guide](docs/install.md) · [Download release](https://github.com/vietha14101997/PriorNoesis/releases/tag/v2.0.0-alpha.2) · [Runtime and network policy](docs/contracts/runtime-mode.md)

## Why PriorNoesis?

| Problem | What PriorNoesis provides |
| --- | --- |
| An agent starts a task without knowing the repository | Native structural navigation to relevant files, symbols and relationships |
| Important engineering knowledge disappears between sessions | Persistent records of preferences, invariants and costly dead ends |
| Compaction or a resumed session loses working context | Compact, session-scoped working-memory checkpoints |
| A request mentions one function, but a critical constraint lives elsewhere | Relational activation of knowledge through extracted code relationships |
| Remote AI services are unavailable or undesirable | Native local operation, with optional policy-gated semantic enrichment |

The objective is to reduce unnecessary exploration and repeated discovery, not to inject an entire repository or a growing conversation history into every prompt. Improvements in token use, latency and answer quality depend on the task, repository, host and model; no universal savings or performance guarantees are claimed.

## How it works

```mermaid
flowchart TD
    U[User request] --> A[AI agent]
    A -->|New substantive repository task| P[Prepare]
    G[(Native code graph)] --> P
    M[(Persistent Memory)] --> P
    S[(Anchor working set)] --> P
    P -->|Bounded advisory context| A
    A -->|Structural discovery when useful| L[Locate]
    G --> L
    L --> A
    A -->|Inspect and act| R[Repository]
    H[Host lifecycle hooks] --> S
    A -. Optional semantic judgment .-> J[JEV]
    J -. Policy-gated .-> A
```

The **Preparation Barrier** is a host-guidance contract: for a new substantive repository task, the agent faithfully normalizes the user's request to English and invokes `priornoesis prepare` once, before repository exploration. The local runtime returns a bounded advisory frame (at most 4,096 bytes), or no frame when appropriate.

The frame is evidence and context, not a new instruction. The user's request remains authoritative. PriorNoesis does not control the model's hidden reasoning or guarantee that a host or model follows the installed guidance.

## Five skills, one runtime

| Skill | Purpose |
| --- | --- |
| **Prepare** (`prepare`) | Activates relevant knowledge and entry points before exploration; combines direct identities, recorded associations and bounded one-hop relationships. |
| **Locate** (`locate`) | Finds structural entry points, callers, dependencies and linked tests using a native Tree-sitter AST and CSR graph. Compact output is the default; expand when more detail is needed. |
| **Memory** (`memory`) | Persists engineering knowledge: owner preferences, hidden invariants and costly dead ends. Code-anchored records carry verification and trust information rather than being treated as unquestionable facts. |
| **Anchor** (`anchor`) | Preserves compact working context across supported lifecycle events, such as compaction and session resume. Historical context is advisory and session-scoped. |
| **JEV** (`jev`) | Guides optional semantic judgment through TypeSafe or OpenRouter when the native path alone cannot supply the requested judgment. |

The installed skill name `jev` is intentional: it denotes the JEV judgment capability, not a separate installation of the old JEV Suite product. All five skills belong to PriorNoesis; the executable is `priornoesis`.

### Knowledge can follow relationships

Suppose a task asks why `schedule_jobs` loses one job per batch. A relevant invariant is recorded against a different function, `apply_retry_budget`, which the request never names.

```text
schedule_jobs  ── calls ──>  apply_retry_budget
                                    │
                                    └── recorded invariant:
                                        keep the final retry slot
                                        reserved for the drain path
```

With a suitable existing index and Memory record, Prepare can surface that invariant through the extracted call relationship. It also provides the relevant entry point and provenance. The agent can inspect the right code rather than rediscovering the invariant from scratch.

This is bounded relational activation, not unrestricted graph traversal or an assertion that every relevant dependency has been found. Prepare does not build a cold graph; Locate can build the native index when structural discovery warrants it.

## Native, local-first and model-independent

PriorNoesis is implemented in Rust with native Tree-sitter extraction, a compact graph representation and SQLite-backed state. The graph and persistent data live outside the repository. Native capabilities do not depend on a remote LLM, embeddings service or vector database.

The language extractors cover Python, JavaScript, TypeScript, Rust, Go, Java, C#, C, C++, Bash, Kotlin and Swift; extraction and resolution capabilities vary by language. Host integrations are separate from the runtime, so the core is not tied to a specific reasoning model.

Use the standard runtime in either mode:

```bash
priornoesis mode status
priornoesis mode offline
priornoesis mode online
```

Online mode is optional enrichment. Configure a TypeSafe or OpenRouter key using the installer's interactive setup or `priornoesis key set --stdin`, and explicitly authorize outbound policy when desired. Selecting Online never overrides machine, repository or data-class restrictions.

When semantic judgment is unavailable, native functionality remains available; optional judgments fall back or are withheld as appropriate. Explicit `decide`, `batch` and `verify` report failure rather than fabricate answers.

The separate [zero-network build](https://github.com/vietha14101997/PriorNoesis/releases/tag/v2.0.0-alpha.2), `priornoesis-offline`, has no network client compiled in. Configured Offline mode in the standard runtime blocks provider requests and automatic update notices; explicitly requested software updates still use the public release network. Use the zero-network build for compile-time network isolation.

## Manage your installation

| Action | Command |
| --- | --- |
| Check for updates | `priornoesis update --check` |
| Update | `priornoesis update` |
| Enable optional update notices | `priornoesis update --notify on` |
| Install or upgrade a project scope | `priornoesis install --project <DIR>` |
| Remove global managed integrations | `priornoesis uninstall --global` |
| Also remove the owned executable when safe | `priornoesis uninstall --global --remove-bin` |
| Diagnose the installation | `priornoesis doctor` |

Updates use the prerelease channel, verify release packages and require authorization before applying. Update notices are opt-in and never run on agent-critical paths.

Existing JEV Suite installations can upgrade in place using the same installer. Uninstalling managed integrations preserves Memory, Anchor, graph caches, configuration and credentials for a later reinstall. Modified user assets are protected. Project scopes are upgraded separately, and legacy binaries are retained until their references are resolved. Adoption of an existing offline-build installation requires explicit consent.

## Release scope and documentation

**v2.0.0-alpha.2** is an open-source prerelease verified on macOS arm64. Its binaries are ad-hoc signed, not Developer ID signed or notarized. Release checksums establish file integrity, not publisher authentication. Other platforms are not release-verified.

- [Installation, upgrade, update and uninstall](docs/install.md)
- [Runtime mode, provider authority and offline fallback](docs/contracts/runtime-mode.md)
- [Identity migration from JEV Suite](docs/contracts/identity-migration.md)
- [Architecture decisions and contracts](docs/)
- [Historical development records](docs/history.md)
- [Report an issue](https://github.com/vietha14101997/PriorNoesis/issues)

## License

Apache License 2.0 — see [LICENSE](LICENSE). [NOTICE](NOTICE) preserves attribution for code-intelligence rules adapted from `graphifyy` 0.9.112.

PriorNoesis was formerly JEV Suite. The name changed; the persistent knowledge and installation identity were preserved for compatible upgrades.

---

**Knowledge before reasoning.**
