# Phase 2A.1 Hardening — Verification Gate Evidence Report (Python Native AST Engine)

- **Verified Code Commit (`HEAD`):** `9c06a2ff3e6e8c3a7bd21243793dabc32bb1471f`
- **Verified Tree SHA (`HEAD^{tree}`):** `e7a10aee78c9f2aa50c34ce6c6a02ab7a67e70c1`
- **Toolchain:** `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0`, `clippy 0.1.100`, `tree-sitter 0.25.10`, `tree-sitter-python 0.25.0`
- **Full Gate Log:** [`phase2a1_gate_log.txt`](phase2a1_gate_log.txt) (produced by `bash scripts/run_phase2a1_gate.sh` with `JEV_REQUIRE_EXTERNAL_FIXTURES=1`)
- **Differential Report:** [`phase2a1_differential_report.md`](phase2a1_differential_report.md)
- **Native Benchmark JSON:** [`../../benchmarks/phase2a1_python_ast_results.json`](../../benchmarks/phase2a1_python_ast_results.json)

---

## 1. Phase 2A.1 Hardening Finding Closure

| Finding ID | Severity | Hardening Change | Regression / Evidence |
|---|---|---|---|
| `P0-AST-01` | P0 | Strict docstring allowlist (`""`, `"r"`, `"R"`, `"u"`, `"U"`, no `interpolation`, conservative `parenthesized_expression`, and matching `extract_block_docstring` / `strip_string_quotes` in `python.rs`) | `p0_ast_01_docstring_strict_allowlist_and_fstring_side_effects` |
| `P0-AST-01-R1` | P0 | Unified `AstTokenClass` (`FormattingTrivia`, `AtomicLiteralPayload`, `InterleavedLiteralContainer`, `SyntacticNode`) shared by `serialize_node` and `hash_canonical_ast_tokens`; preserves whitespace-only literals (`" "`, `"  "`, `b" "`, `r" "`, multiline, f-string fragments, `format_specifier`, escape-bearing strings) while keeping `line_continuation` invariant | `p0_ast_01_r1_whitespace_only_literals_and_formatting_policy` |
| `P0-SYM-01` | P0 | `Extractor::binding_symbol_links` syncs post-disambiguation `SymbolKey` onto every linked `LocalBinding.symbol_key` | `p0_sym_01_local_bindings_match_post_disambiguation_canonical_keys` |
| `P1-SCOPE-01` | P1 | Static lexical approximation with `NameResolution` (`Resolved`/`Ambiguous`/`Unresolved`), lexical ownership vs availability (`UnboundBeforeDefinition`), `resolve_local_name_at_byte`, `global`/`nonlocal`, destructuring, conditional ambiguity | `p1_scope_01_lexical_ownership_byte_offsets_global_nonlocal_destructuring_ambiguity` |
| `P1-SYM-02` | P1 | Structured `PythonParam` (`/`, `*`, `*args`, `**kwargs`, defaults) + literal-safe AST token hashing (`hash_canonical_ast_tokens`) in `sig_hash` & `resolution_fp` | `p1_sym_02_overload_sig_hash_reorder_stability_and_literal_whitespace` |
| `P1-IR-01` | P1 (DEFERRED) | Added `ResolutionMetadataCompleteness::ConservativeApproximate` marker on `PythonSymbol` for Phase 2A.3 conservative invalidation | `p1_ir_01_conservative_resolution_metadata_marker` |
| `VG-2A1-01` | Gate | JSON-driven symbol differential tests (`ground_truth.json`, `python_auth.graph.json`, `jev_suite_v133_scripts.graph.json`), `JEV_REQUIRE_EXTERNAL_FIXTURES=1` strict gate, release native benchmark | `vg_2a1_01_*` + `benchmarks/phase2a1_python_ast_results.json` |

---

## 2. Verification Gate Results (`scripts/run_phase2a1_gate.sh`)

| Gate | Command | Result |
|---|---|---|
| `[1/8]` Workspace & Python AST-v2 Tests | `JEV_REQUIRE_EXTERNAL_FIXTURES=1 cargo test --workspace --tests` | **PASS** (58/58 tests passed, 0 failed, 0 skipped) |
| `[2/8]` Strict Clippy | `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** (0 errors) |
| `[3/8]` ADR-004 Boundary Check | `cargo tree -p jev-symbol \| grep tree-sitter` | **JEV_SYMBOL_TREE_SITTER_FREE** (0 matches) |
| `[4/8]` Online & Offline Release Builds | `cargo build --release -p jev-cli` (+ `--no-default-features --features tier1a-langs,tier1b-langs`) | **PASS** |
| `[5/8]` Zero-Network Dependency Audit | `cargo tree` forbidden-crate grep on `jev-offline` | **OFFLINE_TREE_CLEAN** (0 matches) |
| `[6/8]` License Audit | `cargo deny check licenses` | **PASS** (`licenses ok`) |
| `[7/8]` Docs & Frozen Baseline Checksums | `shasum -a 256 -c` | **PASS** (27/27 docs + 32/32 baseline OK) |
| `[8/8]` Native Extraction Benchmark & Differential | `cargo run --release -p jev-graph --example bench_python_ast` | **PASS** (100% symbol recall on `python_auth` & `v133` scripts) |

---

## 3. Native Extraction Benchmark Summary (`Apple M1 Pro`, `release`)

| Workload | Files | Bytes | LOC | Symbols | Median | p95 | Throughput (median) |
|---|---:|---:|---:|---:|---:|---:|---|
| `python_auth` | 3 | 593 | 26 | 7 | `0.185 ms` | `0.341 ms` | `140,826 LOC/s`, `37,915 symbols/s` |
| `jev_suite_v133_scripts` | 4 | 396,114 | 9,458 | 248 | `108.076 ms` | `109.098 ms` | `87,513 LOC/s`, `2,295 symbols/s` |
