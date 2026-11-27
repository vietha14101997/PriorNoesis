# JEV Suite v2.0 — Native Rust Cognitive Runtime

Implementation repository for JEV Suite v2.0 (`jev` / `jev-offline`).

## Repository Layout & References

- **Architecture Blueprint (Frozen `v2.0-final`):** `docs/jev-suite-native-rust-runtime-blueprint.md`
- **Architecture Decision Records (ADR-001..008):** `docs/adr/`
- **Technical Contracts & Host Specs:** `docs/contracts/`
- **Docs Snapshot Checksum Manifest:** `docs/docs_snapshot_manifest.sha256`
- **Phase 2A.6 Acceptance Report & Results:** `tests/verification/phase2a6_verification_report.md`, `benchmarks/phase2a6_results.json`
- **Frozen v1.3.3 Python Baseline:** `../jev-suite-installer/` (verified via `tests/baseline_v1_3_3_manifest.sha256`)

## Routine Developer Verification

Run routine correctness, active Tier 1A language, isolated-feature, offline build, and policy checks (add `--offline` once dependencies are cached locally; `jev-offline` carries zero network crates at runtime):

```bash
cargo test --workspace --tests
cargo test -p jev-graph --features tier1a-langs --tests
cargo test -p jev-storage

# Isolated-feature library checks (jev-graph)
cargo test -p jev-graph --lib --no-default-features
cargo test -p jev-graph --lib --no-default-features --features lang-python
cargo test -p jev-graph --lib --no-default-features --features lang-typescript
cargo test -p jev-graph --lib --no-default-features --features lang-javascript
cargo test -p jev-graph --lib --no-default-features --features lang-rust

# Strict Clippy (workspace, Tier 1A, and isolated features)
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p jev-graph --all-targets --features tier1a-langs -- -D warnings
cargo clippy -p jev-graph --lib --no-default-features -- -D warnings
cargo clippy -p jev-graph --lib --no-default-features --features lang-python -- -D warnings

# Offline binary build & license/ban/source check
cargo build --release -p jev-cli --no-default-features --features tier1a-langs,tier1b-langs
cargo deny check licenses bans sources

# Bounded W7 parity comparator self-test & docs snapshot checksums
python3 benchmarks/differential/evaluate_tier1a_parity.py --self-test
(cd docs && (sha256sum -c docs_snapshot_manifest.sha256 || shasum -a 256 -c docs_snapshot_manifest.sha256))
```

## CI Correctness & Feature-Isolation Checks

`.github/workflows/ci.yml` runs workspace tests, active Tier 1A `jev-graph` tests, isolated-feature library tests and Clippy gates, `jev-offline` release builds, ADR-004 and zero-network dependency audits, `cargo deny check licenses bans sources`, `evaluate_tier1a_parity.py --self-test`, and docs snapshot checksum verification. CI uses `--locked` during crate acquisition/build setup while enforcing the zero-network offline runtime contract on `jev-offline`. Routine CI intentionally does **not** run performance benchmarks, paid network calls, or `scripts/run_phase2a6_gate.sh`.

## Historical Acceptance-Gate Reproduction (Phase 2A.6)

`scripts/run_phase2a6_gate.sh` reproduces the frozen Phase 2A.6 Checkpoint F acceptance gate (tag `v2.0-phase2a6-accepted`, commit `17dfd57e464db30fd52df3fd9c60435b4482fab9`). It requires the sibling `../jev-suite-installer/` baseline checkout and external immutable WS5/MEM-01 evidence archives (`--ws5-zip`, `--mem01-zip`), enforces frozen Checkpoint F revision/scope bindings, and is intentionally omitted from routine CI.
