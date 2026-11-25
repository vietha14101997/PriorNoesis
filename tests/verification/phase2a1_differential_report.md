# Phase 2A.1 Symbol-Level Differential Parity Report

- **git_head_sha:** `9c06a2ff3e6e8c3a7bd21243793dabc32bb1471f`
- **git_tree_sha:** `e7a10aee78c9f2aa50c34ce6c6a02ab7a67e70c1`
- **Scope:** Single-file Python AST & symbol extraction (`jev-graph::python`). Cross-file edges (`calls`, `imports_from`, `inherits`) belong to Phase 2A.3 / Phase 2A.6.

## Summary

| Corpus | Reference | Expected Symbols | Matched | Native Extra | Recall |
|---|---|---:|---:|---:|---:|
| `python_auth` (`handlers.py`, `auth.py`, `tests/test_auth.py`) | `ground_truth.json` | 7 | 7 | 0 | 100.0% |
| `python_auth` (callable/class nodes) | `graphify_0_9_112/python_auth.graph.json` | 7 | 7 | 0 | 100.0% |
| `jev-suite-installer/scripts/*.py` | `graphify_0_9_112/jev_suite_v133_scripts.graph.json` | 248 | 248 | 0 (9 nested functions) | 100.0% |
