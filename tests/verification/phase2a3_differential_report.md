# Phase 2A.3 — Differential Edge Parity & Unresolved Breakdown Report

- **Code Commit (`HEAD`):** `ea436a4f8a932d65c95f86b8dd04ac5905ee47dd`
- **Tree SHA (`HEAD^{tree}`):** `9c66e6da52631d8324e5dc36c0e77f9a0e5cef1f`

## Reference Fixtures & SHA-256 Checksums

| Role | Path | SHA-256 |
|---|---|---|
| Human `ground_truth.json` (`python_auth`) | `tests/golden_fixtures/sample_repos/python_auth/ground_truth.json` | `f5329c842e96e75b11524d3e6a9375a370bc35838df698055f945c44ac7d19a0` |
| Graphify 0.9.112 (`python_auth`) | `tests/golden_fixtures/graphify_0_9_112/python_auth.graph.json` | `2928800424ced6b9ba6c63ffe34b1846452286f945db1cd09c450cad25ceed02` |
| Graphify 0.9.112 (`jev-suite-installer/scripts`) | `tests/golden_fixtures/graphify_0_9_112/jev_suite_v133_scripts.graph.json` | `3ae95070b35dccef6b5d88e8a3f2dc42f9d912217e75e5ea315539a96e1d0542` |

## Graph IR-Specific Normalization Adaptations

This report adapts the generic `benchmarks/differential/normalize_and_compare.py` comparator for Phase 2A.3 Graph IR semantics (it is **not** identical to `normalize_and_compare.py`):

1. **Relation mapping:** Graphify `imports` and `imports_from` are unified as `imports_from` to match `RelationKind::ImportsFrom` (whereas `normalize_and_compare.py` keeps raw relation strings separate).
2. **Method & module normalization:** Graphify `.method()` labels are reconstructed to `Class.method` via `method` links, and module nodes are normalized to `<module>` (`source_file::<module>`), whereas `normalize_and_compare.py` uses raw `source_file::label.rstrip("()")`.
3. **AST containment filtering:** Graphify AST structural links (`contains`, `method`, `defines`) are excluded from semantic edge parity tables (whereas `normalize_and_compare.py` retains all link relations).
4. **Zero-denominator & coverage conventions:** Unannotated or zero-denominator cells report `N/A` rather than `1.0000` (whereas `normalize_and_compare.py` scores empty-gold + non-empty-pred recall as `0.0`, `0/0` as `1.0`, and restricts `ground_truth` output to annotated relations). Graphify 0.9.112 is a differential reference, **not** ground truth.

## 1. `python_auth` vs Human `ground_truth.json` (Track 2 — Raw Annotation Agreement)

| Relation | Coverage | Ref | JEV | Matched | Missing | Extra | Precision | Recall | F1 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `calls` | Annotated (non-exhaustive on constructors) | 4 | 6 | 4 | 0 | 2 | 0.6667 | 1.0000 | 0.8000 |
| `imports_from` | Unannotated in Reference | 0 | 4 | 0 | 0 | 4 | 0.0000 | N/A | N/A |
| `inherits` | Unannotated in Reference (empty-set agreement) | 0 | 0 | 0 | 0 | 0 | N/A | N/A | N/A |
| `references` | Unannotated in Reference | 0 | 1 | 0 | 0 | 1 | 0.0000 | N/A | N/A |

- **Reviewed Semantic Assessment (distinct from raw annotation agreement):** `ground_truth.json` annotates 4 `calls` edges (missing=0, extra=2: [`handlers.py::create_handler -> handlers.py::JsonHandler`, `tests/test_auth.py::test_authenticate_valid -> auth.py::AuthService`]). The extra `calls` edges are constructor instantiation calls emitted from source (and also present in Graphify 0.9.112); `imports_from` and `references` are unannotated in `ground_truth.json`, so their raw Precision/F1 reflects unannotated reference coverage rather than false positives.

## 2. `python_auth` vs Graphify 0.9.112 (Track 1)

| Relation | Coverage | Graphify | JEV | Matched | Missing | Extra | Precision | Recall | F1 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `calls` | Supported (Phase 2A.3) | 5 | 6 | 5 | 0 | 1 | 0.8333 | 1.0000 | 0.9091 |
| `imports_from` | Supported (Phase 2A.3) | 4 | 4 | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `references` | Supported (Phase 2A.3) | 0 | 1 | 0 | 0 | 1 | 0.0000 | N/A | N/A |

- **Reviewed Semantic Assessment:** JEV vs Graphify `calls` extra edges: [`handlers.py::validate_token -> handlers.py::JsonHandler.process`].

## 3. `jev-suite-installer/scripts` vs Graphify 0.9.112 (Track 1)

| Relation | Coverage | Graphify | JEV | Matched | Missing | Extra | Precision | Recall | F1 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `calls` | Supported (Phase 2A.3) | 433 | 444 | 426 | 7 | 18 | 0.9595 | 0.9838 | 0.9715 |
| `indirect_call` | Unsupported / Deferred (Phase 2A.3) | 24 | 0 | 0 | 24 | 0 | N/A | 0.0000 | N/A |
| `inherits` | Supported (Phase 2A.3) | 6 | 6 | 6 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `rationale_for` | Unsupported / Deferred (Phase 2A.3) | 92 | 0 | 0 | 92 | 0 | N/A | 0.0000 | N/A |
| `references` | Supported (Phase 2A.3) | 6 | 14 | 6 | 0 | 8 | 0.4286 | 1.0000 | 0.6000 |

## 4. `UnresolvedReference` Breakdown (`UnresolvedRefKind × UnresolvedRefReason`)

- **`python_auth` total:** `0` (reconciled)
- **`jev-suite-installer/scripts` total:** `2253` (reconciled)

| UnresolvedRefKind | UnresolvedRefReason | Count |
|---|---|---:|
| `Call` | `AmbiguousTarget` | 95 |
| `Call` | `DynamicCallee` | 463 |
| `Call` | `DynamicReceiver` | 1520 |
| `Call` | `UnboundName` | 102 |
| `Import` | `ExternalOrMissingModule` | 72 |
| `Inheritance` | `UnboundName` | 1 |
