# Phase 2A.3 — Graph IR & Cross-File Resolution Verification Report

- **Verified Code Commit (`HEAD`):** `e26a7208cfffc6159b5dda488beaddecbe72a65f`
- **Verified Tree SHA (`HEAD^{tree}`):** `3f5100fb73ea652ee9641ed22d4af7609103052f`
- **Phase 2A.1 Acceptance Tag:** `v2.0-phase2a1-accepted` → `9c06a2ff3e6e8c3a7bd21243793dabc32bb1471f`
- **Phase 2A.2 Acceptance Tag:** `v2.0-phase2a2-accepted` → `611048678f966fdbcd0aeffba066e88b0a6091db`
- **Toolchain:** `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0`, `clippy 0.1.100`, `tree-sitter 0.25.10`, `tree-sitter-python 0.25.0`
- **Full Gate Log:** [`phase2a3_gate_log.txt`](phase2a3_gate_log.txt) (produced by `bash scripts/run_phase2a3_gate.sh` with `JEV_REQUIRE_EXTERNAL_FIXTURES=1`)
- **Graph IR Benchmark JSON:** [`../../benchmarks/phase2a3_graph_ir_results.json`](../../benchmarks/phase2a3_graph_ir_results.json)

---

## 1. Architecture & Scope Discipline

- **Canonical Graph IR (`crates/jev-graph/src/ir.rs`):**
  - Feature-agnostic IR structures (`GraphIr`, `IrNode`, `IrEdge`, `EdgeProvenance`, `EdgeProvenanceKind`, `UnresolvedReference`, `FileIrSummary`, `ReverseDependencyIndex`, `IncrementalUpdateReport`, `InvalidationReason`, `IrInvariantError`) backed strictly by `BTreeMap`/`BTreeSet` for deterministic ordering and byte-for-byte reproducible serialization.
  - Compiles cleanly both with `lang-python` enabled and with `cargo check -p jev-graph --no-default-features`.
  - Enforces structural + epistemic invariants via `GraphIr::validate_invariants()`: no dangling edges, `edge.confidence == edge.provenance.kind.expected_confidence()`, no `Confidence::Extracted` edge targeting `IrIdentityStability::SnapshotOrdinalOnly`, exact `forward_deps` ↔ `reverse_deps` transpose, and exact per-file `capability.unresolved_references` count.
- **Python Cross-File Resolver & Incremental Builder (`crates/jev-graph/src/python_ir.rs`):**
  - `PythonGraphBuilder` (`build_full_from_map`, `build_full_from_dir`, `apply_changes`, `sync_dir`) performs per-file syntax site extraction + `body_fp` / `resolution_fp` hashing, workspace `ModuleIndex` resolution (`.py` preferred over `.pyi`, `__init__.py` package resolution, `src/` fallback), and order-independent cross-file resolution.
  - **Out-of-scope items strictly excluded:** No `rkyv`, no `mmap`, no `snapshots/gen-*.jev` / `manifest.json` / `build.lock`, no Leiden clustering, no TS/JS/Rust graph extractors, and no `jev-locate` runtime rewiring.

---

## 2. Epistemic Honesty, Provenance & Fail-Closed Matrix

| Category | Provenance / Reason | Confidence | Enforcement & Verification |
|---|---|---|---|
| **Direct Syntactic / Lexical / Explicit Import** | `ExplicitImportModule`, `ExplicitFromImportSymbol`, `RelativeImportModule`, `RelativeFromImportSymbol`, `LexicalDirectCall`, `ImportedDirectCall`, `ModuleQualifiedCall`, `SelfDirectMethodCall`, `ExplicitClassBase`, `LexicalSymbolReference`, `ImportedSymbolReference`, `DecoratorReference`, `TypeAnnotationReference` | `Confidence::Extracted` | `p2a3_python_auth_golden_ground_truth_and_provenance`, `p2a3_imports_relative_aliases_reexports_wildcards_and_cycles` |
| **Static Inference** | `ReExportChainImport`, `WildcardImportResolution`, `ConstructorBindingMethodDispatch`, `TypeAnnotationMethodDispatch`, `ReturnTypeMethodDispatch`, `InferredReturnCalleeMethodDispatch`, `InheritedMethodDispatch`, `SuperMethodDispatch`, `LocalCallableAlias` (`RelationKind::IndirectCall`), `OverloadImplementationDispatch` | `Confidence::Inferred` | `p2a3_epistemic_honesty_invariants_and_dynamic_fail_closed`, `p2a3_inheritance_mro_super_self_and_overloads` |
| **Unresolved / Dynamic / Non-Durable** | `ExternalOrMissingModule`, `SymbolNotFoundInModule`, `UnboundName`, `DynamicReceiver`, `DynamicCallee`, `AmbiguousTarget`, `SnapshotOrdinalOnlyTarget`, `ParseErrorInSite`, `WildcardSourceUnavailable`, `ReExportCycle` | **No edge emitted** (`unresolved_references`) | `p2a3_epistemic_honesty_invariants_and_dynamic_fail_closed`, `p2a3_imports_relative_aliases_reexports_wildcards_and_cycles` |

---

## 3. `P1-IR-01` Conservative Invalidation & Incremental Equivalence

- **Executable Builder Invariant (`verify_p1_ir_01_postcondition` in `crates/jev-graph/src/python_ir.rs`):**
  - Whenever a file carries `IrResolutionCompleteness::ConservativeApproximate` and either `body_fp` or `resolution_fp` changes, `evaluate_reverse_invalidation` records `InvalidationReason::ConservativeApproximateMetadata` and forces full transitive reverse-dependency invalidation.
  - `apply_changes` asserts after re-resolution that every surviving transitive reverse dependent of any `ConservativeApproximate` file with changed `body_fp` was re-resolved, returning `Err(IrInvariantError::ConservativeInvalidationViolated { .. })` otherwise, then runs `self.graph.validate_invariants()?`.
- **Mutation & Equivalence Tests (`crates/jev-graph/tests/graph_ir_cross_file.rs`):**
  - `p2a3_p1_ir_01_conservative_invalidation_and_mutation_tests`: verifies unannotated local-var return mutation (`ImplA` → `ImplB`), module-level alias mutation (`ACTIVE = ImplA` → `ACTIVE = ImplB`), and pure ordinary comment edit reuse (`unchanged_reused_files`), asserting `inc.graph() == full.graph()`.
  - `p2a3_incremental_vs_full_rebuild_equivalence_full_lifecycle`: 6-step mutation lifecycle (3-hop return-type change, adding previously missing module waking `unresolved_module_waiters`, mid-edit syntax error, syntax repair, unique → `SnapshotOrdinalOnly` transition, module rename/delete) with `inc.graph() == full.graph()` and `validate_invariants().is_ok()` after every step.
  - `p2a3_real_corpus_jev_suite_installer_scripts_and_incremental_equivalence`: full build + incremental edit equivalence on `../jev-suite-installer/scripts`.

---

## 4. Verification Gate Results (`scripts/run_phase2a3_gate.sh`)

| Gate | Command / Check | Result |
|---|---|---|
| `[1/9]` Acceptance Tags | `v2.0-phase2a1-accepted` (`9c06a2f`) & `v2.0-phase2a2-accepted` (`6110486`) | **TAGS_VERIFIED** |
| `[2/9]` Workspace Tests | `JEV_REQUIRE_EXTERNAL_FIXTURES=1 cargo test --workspace --tests` | **PASS** (77/77 tests passed, 0 failed, 0 skipped; 8/8 in `graph_ir_cross_file`) |
| `[3/9]` Strict Clippy & No-Default | `cargo clippy --workspace --all-targets -- -D warnings` + `cargo check -p jev-graph --no-default-features` | **PASS** (0 errors) |
| `[4/9]` ADR-004 Boundary | `cargo tree` on `jev-symbol`, `jev-memory`, `jev-anchor`, `jev-hooks` | **ADR004_BOUNDARIES_CLEAN** |
| `[5/9]` Online & Offline Builds | `cargo build --release -p jev-cli` (+ `--no-default-features --features tier1a-langs,tier1b-langs`) | **PASS** |
| `[6/9]` Zero-Network Audit | `cargo tree` forbidden-crate grep on `jev-offline` | **OFFLINE_TREE_CLEAN** |
| `[7/9]` License Audit | `cargo deny check licenses` | **PASS** (`licenses ok`) |
| `[8/9]` Checksums | `shasum -a 256 -c` on `docs/` and `../jev-suite-installer/` | **PASS** |
| `[9/9]` Graph IR Benchmark | `cargo run --release -p jev-graph --example bench_graph_ir` | **PASS** (see §5) |

---

## 5. Graph IR Benchmark (`release`, Apple M1 Pro)

| Corpus / Workload | Files | Nodes | Edges | Runs | Median | p95 | Equivalence / Notes |
|---|---:|---:|---:|---:|---:|---:|---|
| `python_auth` (golden ground truth) | 3 | 10 | 11 (`6` calls) | 1 | — | — | `unresolved_references = 0` |
| `jev-suite-installer/scripts` (full build) | 4 | 252 | 621 (`618` extracted, `3` inferred) | 5 | `289.619 ms` | **`299.440 ms`** | `unresolved_references = 2252` (stdlib/external) |
| Synthetic 50-module repo (full build) | 50 | — | — | 10 | `4.050 ms` | **`4.321 ms`** | `incremental_equals_full_verified = true` |
| Synthetic 50-module repo (leaf incremental) | 50 | — | — | 10 | `0.421 ms` | **`0.469 ms`** | Re-parses & re-resolves only `mod_48.py` |
| Synthetic 50-module repo (core conservative) | 50 | — | — | 10 | `0.786 ms` | **`0.939 ms`** | Full 49-importer transitive invalidation (`P1-IR-01`) |
