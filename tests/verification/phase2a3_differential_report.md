# Phase 2A.3 — Differential Edge Parity & Unresolved Breakdown Report

- **Code Commit (`HEAD`):** `feaecb29d38950790ad4b5367266c8e8bed8c41f`
- **Tree SHA (`HEAD^{tree}`):** `00a05ab8578b03433bf76f773dd3cbceda5da4bc`
- **Normalization & Matching Policy:** Matches `benchmarks/differential/normalize_and_compare.py` (`(src_file::src_qualified_name, dst_file::dst_qualified_name)` per `RelationKind`; Graphify `imports` + `imports_from` unified as `imports_from`; Graphify `.method()` reconstructed via `method` link to `Class.method`; module nodes normalized as `<module>`; AST containment links `contains`/`method`/`defines` excluded; Graphify is a differential reference, NOT ground truth).

## 1. `python_auth` vs Human `ground_truth.json` (Track 2)

| Relation | Ref | JEV | Matched | Missing | Extra | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `calls` | 4 | 6 | 4 | 0 | 2 | 0.6667 | 1.0000 | 0.8000 |
| `imports_from` | 0 | 4 | 0 | 0 | 4 | 0.0000 | 1.0000 | 0.0000 |
| `inherits` | 0 | 0 | 0 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `references` | 0 | 1 | 0 | 0 | 1 | 0.0000 | 1.0000 | 0.0000 |

- **Classification of 2 extra `calls` edges in `python_auth`:** `handlers.py::create_handler -> handlers.py::JsonHandler` and `tests/test_auth.py::test_authenticate_valid -> auth.py::AuthService` are valid constructor instantiation calls present in source (and also emitted by Graphify 0.9.112); `ground_truth.json` is non-exhaustive on constructor calls.

## 2. `python_auth` vs Graphify 0.9.112 (Track 1)

| Relation | Graphify | JEV | Matched | Missing | Extra | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `calls` | 5 | 6 | 5 | 0 | 1 | 0.8333 | 1.0000 | 0.9091 |
| `imports_from` | 4 | 4 | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `references` | 0 | 1 | 0 | 0 | 1 | 0.0000 | 1.0000 | 0.0000 |

- Note: JEV's extra `calls` edge `handlers.py::validate_token -> handlers.py::JsonHandler.process` is a verified `ground_truth.json` edge (`ReturnTypeMethodDispatch`, `Confidence::Inferred`) missed by Graphify 0.9.112.

## 3. `jev-suite-installer/scripts` vs Graphify 0.9.112 (Track 1)

| Relation | Graphify | JEV | Matched | Missing | Extra | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `calls` | 433 | 444 | 426 | 7 | 18 | 0.9595 | 0.9838 | 0.9715 |
| `indirect_call` | 24 | 0 | 0 | 24 | 0 | 0.0000 | 0.0000 | 0.0000 |
| `inherits` | 6 | 6 | 6 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `rationale_for` | 92 | 0 | 0 | 92 | 0 | 0.0000 | 0.0000 | 0.0000 |
| `references` | 6 | 14 | 6 | 0 | 8 | 0.4286 | 1.0000 | 0.6000 |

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
