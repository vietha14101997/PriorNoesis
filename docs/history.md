# Historical development records (not product documentation)

These files document the JEV Suite development phases that led to PriorNoesis. They are kept verbatim for provenance and are referenced by historical gates and regression tests. Product names, commands and crate names inside them are historical (`jev`, `jev-*`, JEV Suite).

| Record | Location |
|---|---|
| Frozen v2.0 architecture blueprint | `docs/jev-suite-native-rust-runtime-blueprint.md` |
| Phase-0 baseline report | `docs/phase-0-baseline-report.md` |
| Owner decision, Phase 2B progression | `docs/owner_decision_phase2b_progression_2026-11-28.md` |
| Cognitive Harness architecture consensus | `docs/JEV_Cognitive_Harness_Architecture_Consensus_2026-11-27.md` |
| Phase gate logs and verification reports | `tests/verification/` |
| Phase gate scripts (not run by CI) | `scripts/run_phase*_gate.sh` |
| Comparator fixtures (`graphifyy` 0.9.112 outputs, byte-identical, used by active regression tests) | `tests/golden_fixtures/historical_reference_v1/*.graph.json`, `tests/golden_fixtures/phase2{a6,b}/*/reference.graph.json` (named `graphify_0_9_112*` at tag `v2.0.0-alpha.0`; historical gate scripts and reports cite the old paths) |

Active contracts are in `docs/contracts/`; ADRs in `docs/adr/`.
