# Phase 2A.1 — Verification Gate Evidence Report (Python Native AST Engine)

- **Verified Code Commit (`HEAD`):** `f8484cd2d11e69d32b96ca6533e9f4bd967d7d24`
- **Verified Tree SHA (`HEAD^{tree}`):** `eb3d84066c58931337a7346bacbb1e89ae3afc84`
- **Toolchain:** `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0`, `clippy 0.1.100`, `tree-sitter 0.25.10`, `tree-sitter-python 0.25.0`
- **Full Gate Log:** [`phase2a1_gate_log.txt`](phase2a1_gate_log.txt) (produced by `bash scripts/run_phase2a1_gate.sh`)

---

## 1. Scope Implemented (`jev-graph`, `lang-python`)

1. **Canonical AST-v2 Serializer (`crates/jev-graph/src/ast_v2.rs`):**
   - Pre-order walk over Tree-sitter AST with explicit length-prefixed frames (`HDR`, `N(`, `F`, `L`, `P`, `D`, `)N`).
   - Preserves `node_kind`, parent–child nesting, `field_name`, order, identifiers/operators/literals, decorators, and allowlisted `# type:` pragmas; strips ordinary comments, whitespace/formatting, and leading class/function docstrings.
   - Parse-error invariant (ADR-004): `has_parse_error_in_subtree_or_scope` returns `VerificationUnavailable` if the symbol subtree or any enclosing non-module scope contains `ERROR`/`MISSING`, without poisoning unrelated clean top-level siblings.
   - `ast_v2_metadata_compatible` enforces matching `lang`, `normalizer_ver`, and `grammar_epoch` (`ast-v2:python:1:1:<32hex>`).
2. **Python Extractor, LEGB Scope & `PythonAstResolver` (`crates/jev-graph/src/python.rs`):**
   - Extracts classes, functions, methods, async functions, nested definitions, decorators, parameters, return annotations, base classes, docstrings, imports, local bindings (`inferred_call` / `type_hint`), `resolution_fp`, and `FileCapability`.
   - True Python LEGB scope lookup (`resolve_local_name` skips enclosing `ScopeKind::Class` scopes).
   - Disambiguates duplicate/overloaded definitions (`@property` + `@x.setter`, `@overload`) with deterministic `sig_hash`; unqualified ambiguous lookups return `AmbiguousTarget` / `ResolveError::Ambiguous`.
   - Implements `jev_symbol::SymbolResolver` (`PythonAstResolver`) bound to explicit `code_root`.
3. **Suite Tests (`crates/jev-graph/tests/python_ast_v2.rs`):**
   - 8/8 tests covering `python_auth` golden fixture, `py_indent_shift_{a,b}.py`, `py_return_type_swap_{a,b}.py`, `syntax_error_mid_edit.py`, comment/formatting/docstring invariance vs pragma/decorator/async/framing sensitivity, LEGB + overloads + ambiguity, epoch/family mismatch, and deterministic parsing of all frozen v1.3.3 Python scripts.

---

## 2. Verification Gate Results (`scripts/run_phase2a1_gate.sh`)

| Gate | Command | Result |
|---|---|---|
| `[1/7]` Workspace & Python AST-v2 Tests | `cargo test --workspace --tests` | **PASS** (50/50 tests passed, 0 failed) |
| `[2/7]` Strict Clippy | `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** (0 errors) |
| `[3/7]` ADR-004 Boundary Check | `cargo tree -p jev-symbol \| grep tree-sitter` | **JEV_SYMBOL_TREE_SITTER_FREE** (0 matches) |
| `[4/7]` Online & Offline Release Builds | `cargo build --release -p jev-cli` (+ `--no-default-features --features tier1a-langs,tier1b-langs`) | **PASS** |
| `[5/7]` Zero-Network Dependency Audit | `cargo tree` forbidden-crate grep on `jev-offline` | **OFFLINE_TREE_CLEAN** (0 matches) |
| `[6/7]` License Audit | `cargo deny check licenses` | **PASS** (`licenses ok`) |
| `[7/7]` Docs & Frozen Baseline Checksums | `shasum -a 256 -c` | **PASS** (27/27 docs + 32/32 baseline OK) |
