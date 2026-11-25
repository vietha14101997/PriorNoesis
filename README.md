# JEV Suite v2.0 — Native Rust Cognitive Runtime

Implementation repository for JEV Suite v2.0 (`jev` / `jev-offline`).

## Repository Layout & References

- **Architecture Blueprint (Frozen `v2.0-final`):** `docs/jev-suite-native-rust-runtime-blueprint.md`
- **Architecture Decision Records (ADR-001..008):** `docs/adr/`
- **Technical Contracts & Host Specs:** `docs/contracts/`
- **Docs Snapshot Checksum Manifest:** `docs/docs_snapshot_manifest.sha256`
- **Frozen v1.3.3 Python Baseline:** `../jev-suite-installer/` (verified via `tests/baseline_v1_3_3_manifest.sha256`)

## Quick Verification (Phase 0)

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build -p jev-cli --no-default-features --features tier1a-langs,tier1b-langs
cargo deny check licenses
```
