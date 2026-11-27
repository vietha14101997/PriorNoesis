# Phase 2A.6 Checkpoint F Final Verification Report

## 1. Authoritative Revision Lineage (Three-Way Separation)

| Revision Role | Git Commit SHA / Identifier | Tree / Artifact Binding |
| :--- | :--- | :--- |
| **Source Production Candidate Revision (WS5-Benchmarked, Immutable)** | `f4d41bce23c755d03cedcf1a99bb2b803594c19d` | `tree: 64a0180a11f9b2741fa3860dccf73386dd4bb3aa` |
| **Original Checkpoint F Gate Revision** | `890b8c680f03c93fea723b8ba1bc14ea6026a30d` | `scripts/run_phase2a6_gate.sh` (`sha256: ebfe3c62fcd09f8f4d02879943c64c3b4772b6a6a5c220cae0e698e5a2910b6f`) |
| **Original Checkpoint F Evidence Revision** | `d9612f90412d85f7d326ef0889c085d43b31a3f5` | `checkpoint_f_final_evidence.zip` (`sha256: 9c31527ed2f00d1a91faac2318f18bc20e1a23cb92a5a0b02ac3593cc591a0ef`) |
| **Option A W7 Closure Revision (Comparator + Gate)** | `cdbfd79cebf9a72f9897dbd128d87f1663f689c4` | `evaluate_tier1a_parity.py` (`eb319f36...`), `run_phase2a6_gate.sh` (`55eeb539...`) |
| **Prior Evidence Errata Revision (`F-V03`–`F-V05`)** | `73aa0c0fc20f0a86fa5eb2a9330c73abbc89d002` | `checkpoint_f_w7_closure_and_errata_evidence.zip` (`sha256: b4c66b6ab2c0891f5a4b6b830e5d33d44c1f9853dc91788cb2ce3685839b9e36`) |
| **Final W7 Input-Boundary Closure (`W7-V01` & `W7-V02`)** | `5dfa72ad183c76a0a890558f9f22014ead4f35dc` | `evaluate_tier1a_parity.py` (`cf0f7cbc...`), `run_phase2a6_gate.sh` (`e14c5d53...`) |
| **Final Accepted Release Snapshot (Supplemental Evidence)** | Direct child of `5dfa72ad183c76a0a890558f9f22014ead4f35dc` | Contains completed W7 fixes & final verification evidence; recorded in `checkpoint_f_w7_input_boundary_closure.zip` |
| **Frozen Historical Baseline (`v2.0-phase2a5-accepted`)** | `009bca3c5253bde86a0b62bda35f98b828e3a55c` | `tree: 84b217cabfc73ae8a7a5cd12c599b6c4cbe236c7`; evidence `d0a7b21894c859fa21e8644f51e4a9e4475e1ec8` |
| **`v2.0-phase2a6-accepted` Proposed Tag Target** | Final Accepted Release Snapshot (**NOT CREATED**) | Identifies final checkout with W7 fixes & evidence; annotation cites `f4d41bc` (WS5-benchmarked), `890b8c6` (gate), `d9612f9` (orig evidence), `cdbfd79`/`5dfa72a` (W7 closures), `73aa0c0` (errata), and final evidence SHA |

## 2. Historical Annotated Tag Reconciliation (Read-Only)

| Tag | Annotated Tag Object SHA | Peeled Production Commit SHA | Cited Evidence Commit SHA |
| :--- | :--- | :--- | :--- |
| `v2.0-phase2a1-accepted` | `401474af8b8bfb7840fa60da52ecc0f6dab62517` | `9c06a2ff3e6e8c3a7bd21243793dabc32bb1471f` | `63940c15474b02f06a39d06de0e6ad28d260da34` |
| `v2.0-phase2a2-accepted` | `a67dd64192e0c761edf09ac321a9a62364956380` | `611048678f966fdbcd0aeffba066e88b0a6091db` | `919fae9b1fad2e395eec29b2e11e62ac68e2acfb` |
| `v2.0-phase2a3-accepted` | `b38eee8eab5f32e6f7662eab56f014d36401a3b1` | `92c0855731a88977079642dd24bea952c62c09a5` | `5454f0da933513a4a074a323eded50ce951283fc` |
| `v2.0-phase2a4-accepted` | `020f2bf4f51459b732acfc45d5f028671b3d73e9` | `84d40823c0f371eb79ea1dd521e2165904ff86c0` | `02e479258809435dcf5836e3c01ff9229f4d0cdf` |
| `v2.0-phase2a5-accepted` | `b10ee4a1b6e45cb15f197aea5f7de944fc818dd9` | `009bca3c5253bde86a0b62bda35f98b828e3a55c` | `d0a7b21894c859fa21e8644f51e4a9e4475e1ec8` |

## 3. Checkpoint F 13-Section Gate Execution Summary (`13/13 PASS`, Exit `0`)

- **Gate Run & Execution History (F-V05):** An early gate attempt on `46133a8801ee5d46c4e24997abafca656af949d4` stopped in `[1/13] S01_TAGS_AND_LINEAGE` (`exit 1`) due to a typo in the expected `v2.0-phase2a4-accepted` tag object SHA (`020f2bf4f51459b732acfc45d5f98b828e3d73e9` vs actual `020f2bf4f51459b732acfc45d5f028671b3d73e9`). The original full `tests/verification/phase2a6_gate_log.txt` from that failed `46133a8` attempt was overwritten by the subsequent `890b8c6` run and is unavailable (not reconstructed); surviving step 3060 (`1,074 B` terminal FAIL JSON, `stderr=0 B`) and step 3062 (`tail -n 30`) captures are archived in `checkpoint_f_w7_closure_and_errata_evidence.zip`. After amending Commit 1 to `890b8c680f03c93fea723b8ba1bc14ea6026a30d`, the gate completed one full `13/13 PASS` offline execution (`JEV_REQUIRE_EXTERNAL_FIXTURES=1`).
- **Executed Commands:** 39 commands logged in `gate_command_manifest.jsonl`, all exited `0`.
- **W7 Terminal Output:** `stdout = 438 B`, `stderr = 0 B`, `combined = 438 B` (`<= 4,096 B`), `host_measured_tokens = null`.
- **D2 Mandatory vs Diagnostic Boundary:** Mandatory gates `C01`–`C16`, `C18`, `C24`–`C27` all `PASS`; accepted unsupported-target diagnostics `C17`, `C19`–`C23` remain documented non-mandatory boundary diagnostics from WS4-D2.
- **Protected Phase 1 Soak Test (`phase1_soak_and_latency.rs`):** Executed unchanged inside `C01_WORKSPACE_TESTS` (`cargo test --offline --workspace --tests`) and **PASSED** on the single gate run (zero retries).

| # | Section | Command ID | Exit | Elapsed (ms) |
| ---: | :--- | :--- | ---: | ---: |
| 1 | `0/13` | `PREBIND_WS5_ZIP` | 0 | 92 |
| 2 | `0/13` | `PREBIND_MEM01_ZIP` | 0 | 93 |
| 3 | `1/13` | `S01_TAGS_AND_LINEAGE` | 0 | 571 |
| 4 | `2/13` | `C01_WORKSPACE_TESTS` | 0 | 56397 |
| 5 | `2/13` | `C02_JEV_GRAPH_TIER1A_TESTS` | 0 | 31269 |
| 6 | `2/13` | `C03_JEV_STORAGE_TESTS` | 0 | 2970 |
| 7 | `2/13` | `C07_NO_DEFAULT_FEATURES_LIB` | 0 | 258 |
| 8 | `2/13` | `C08_LANG_PYTHON_LIB` | 0 | 2770 |
| 9 | `2/13` | `C09_LANG_TYPESCRIPT_LIB` | 0 | 2410 |
| 10 | `2/13` | `C10_LANG_JAVASCRIPT_LIB` | 0 | 2332 |
| 11 | `2/13` | `C11_LANG_RUST_LIB` | 0 | 1041 |
| 12 | `3/13` | `C04_CLIPPY_WORKSPACE` | 0 | 3303 |
| 13 | `3/13` | `C05_CLIPPY_TIER1A` | 0 | 2348 |
| 14 | `3/13` | `C12_CLIPPY_NO_DEFAULT_LIB` | 0 | 295 |
| 15 | `3/13` | `C13_CLIPPY_PYTHON_LIB` | 0 | 287 |
| 16 | `3/13` | `C14_CLIPPY_TS_LIB` | 0 | 986 |
| 17 | `3/13` | `C15_CLIPPY_JS_LIB` | 0 | 1031 |
| 18 | `3/13` | `C16_CLIPPY_RUST_LIB` | 0 | 1050 |
| 19 | `3/13` | `C18_CLIPPY_PYTHON_LIB_TESTS` | 0 | 268 |
| 20 | `3/13` | `C24_CHECK_PYTHON` | 0 | 2743 |
| 21 | `3/13` | `C25_CHECK_TS` | 0 | 2041 |
| 22 | `3/13` | `C26_CHECK_JS` | 0 | 2041 |
| 23 | `3/13` | `C27_CHECK_RUST` | 0 | 2018 |
| 24 | `4/13` | `C06D_ADR004_BOUNDARIES` | 0 | 986 |
| 25 | `5/13` | `C06A_RELEASE_BUILD_DEFAULT` | 0 | 39056 |
| 26 | `5/13` | `C06B_RELEASE_BUILD_OFFLINE_FEATURES` | 0 | 22035 |
| 27 | `6/13` | `C06C_ZERO_NETWORK_TREE` | 0 | 379 |
| 28 | `7/13` | `S07_CARGO_DENY_OFFLINE` | 0 | 770 |
| 29 | `7/13` | `S07_WILDCARD_GIT_GUARD` | 0 | 338 |
| 30 | `8/13` | `S08_DOCS_SNAPSHOT` | 0 | 63 |
| 31 | `8/13` | `S08_OWNER_DOC_AND_V133_AND_SCOPE` | 0 | 228 |
| 32 | `9/13` | `S09_PHASE2A1_TO_2A5_REGRESSIONS` | 0 | 8431 |
| 33 | `10/13` | `S10_IR_CACHE_SECURITY` | 0 | 734 |
| 34 | `10/13` | `S10_INCREMENTAL_CACHE_LEIDEN` | 0 | 9076 |
| 35 | `11/13` | `S11_COMPARATOR_SELF_TEST` | 0 | 1204 |
| 36 | `11/13` | `S11_PHASE2A6_PARITY_SUITE` | 0 | 3773 |
| 37 | `11/13` | `S11_VERIFY_PARITY_OUTPUTS` | 0 | 110 |
| 38 | `12/13` | `S12_W7_CONTRACT_CHECKS` | 0 | 1752 |
| 39 | `13/13` | `S13_WS5_AND_DISPOSITIONS_AUDIT` | 0 | 188 |

### Rust Test Summary Lines Observed in `phase2a6_gate_log.txt`

```text
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.00s
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.43s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.97s
test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.16s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.31s
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.38s
test result: ok. 33 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.88s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 25 filtered out; finished in 0.03s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 25 filtered out; finished in 0.03s
test result: ok. 26 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.12s
test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.04s
test result: ok. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.72s
test result: ok. 59 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 8.29s
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.05s
test result: ok. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.13s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.62s
test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s
test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.36s
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
test result: ok. 33 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.97s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 25 filtered out; finished in 0.03s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 25 filtered out; finished in 0.03s
test result: ok. 26 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.28s
test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.15s
test result: ok. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.98s
test result: ok. 59 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 8.56s
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.08s
test result: ok. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.13s
test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s
test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.37s
test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.11s
test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
test result: ok. 17 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.12s
test result: ok. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.08s
test result: ok. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.09s
test result: ok. 24 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.78s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 25 filtered out; finished in 0.03s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 25 filtered out; finished in 0.03s
test result: ok. 26 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.05s
test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.07s
test result: ok. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.76s
test result: ok. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.15s
test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.41s
test result: ok. 59 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 8.76s
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.50s
```

## 4. `W7` Hard Output-Byte, Pagination & Option A Closure (`P2A6-T43`–`T45`)

- **W7 Status:** **CLOSED** (`cdbfd79cebf9a72f9897dbd128d87f1663f689c4`, Option A).
- **Pre-Fix Defect & Remediation:** Original `expand_deviations()` truncated only `rec["item"]` (`<= 1,024 B`) rather than the complete serialized JSON record (emitting `1,083 B`–`5,085 B` records and `5,174 B` pages on oversized `evidence` fields), `emit_bounded()` could emit invalid JSON when raw-clipping oversized strings, and missing/malformed CLI inputs emitted raw tracebacks to `stderr`. Option A replaced raw clipping with JSON-escaped byte budgeting (`bound_deviation_record` `<= 1,024 B` full serialized record, `expand_deviations` `<= 4,096 B` exact page incl. `\n` across all records including first, `BoundedArgumentParser` + `main()` JSON errors, and strengthened self-test #7 + gate Section 12).
- **Boundary Clarification:** Observed compliance covers all controlled gate, comparator, and CLI paths; no universal guarantee is claimed over failures outside program control (e.g., shell startup or OS signal termination).
- **14 Authoritative Parity Reports:** Recomputed via `cargo test --offline -p jev-graph --features tier1a-langs --test phase2a6_parity`; **14/14 byte-identical** to `checkpoint_f_final_evidence.zip` (`evidence_checkpoint_f/raw/parity/*.json`).

| Probe / Target | Exit | `stdout` (B) | `stderr` (B) | Combined (B) | `<= 4,096 B` | `host_measured_tokens` |
| :--- | ---: | ---: | ---: | ---: | :---: | :---: |
| Final Gate (`PASS`, `890b8c6`) | 0 | 438 | 0 | 438 | PASS | `null` |
| Gate Failure Probe A (missing `--ws5-zip`) | 1 | 1137 | 0 | 1137 | PASS | `null` |
| Gate Failure Probe B (invalid CLI flag) | 2 | 276 | 0 | 276 | PASS | `null` |
| `evaluate_tier1a_parity.py --self-test` (Option A) | 0 | 217 | 0 | 217 | PASS | `null` |
| `--expand-deviations --limit 20` (live ledger) | 0 | 3928 | 0 | 3928 | PASS | — |
| `--expand-deviations --limit 999` (clamped `50`) | 0 | 3928 | 0 | 3928 | PASS | — |
| Oversized `5,000 B` `evidence` first record (Option A) | 0 | 1094 | 0 | 1094 | PASS (`rec<=1024B`) | — |
| Missing `--ledger` / Malformed JSON / Invalid Flag | 1/1/2 | <=260 | 0 | <=260 | PASS (valid JSON) | `null` |
| **W7-V01** `2,100`-digit `--offset` (after `5dfa72a`) | 2 | 249 | 0 | 249 | PASS (was `4,310 B`, `rc=0`) | `null` |
| **W7-V01** negative `--offset -1` (after `5dfa72a`) | 2 | 249 | 0 | 249 | PASS (valid JSON) | `null` |
| **W7-V01** normal terminal `--offset 99` (preserved) | 0 | 114 | 0 | 114 | PASS (empty page) | — |
| **W7-V02a** `5,000`-char `--cmd-manifest` (after `5dfa72a`) | 2 | 536 | 0 | 536 | PASS (was `5,133 B` stderr) | `null` |
| **W7-V02b** `5,000`-char `--parity-out-dir` (after `5dfa72a`) | 2 | 536 | 0 | 536 | PASS (was `1,046 B` raw stderr) | `null` |

- **Supplemental Input-Boundary Closure (`5dfa72a`):** `W7-V01` enforces `--offset` in `[0, 2_147_483_647]` (`MAX_PAGINATION_OFFSET`) in both `_parse_offset()` and `expand_deviations()`; `W7-V02` applies bounded `emit_cli_error` initialization handling (with `2>/dev/null` around `dirname` and `mktemp`) to `--cmd-manifest`, `--parity-out-dir`, `--full-log`, and temporary state files within application-controlled initialization boundaries.

## 5. Immutable WS5 Performance Evidence & Separate Owner Disposition

- **Authoritative Acceptance Path:** Accepted WS5 disposable scratch harness (`d3_closure_baseline_009bca3c.patch` + `d3_closure_candidate_f4d41bc.patch`) + Option B verifier (`verify_ws5_results.py`). Legacy `bench_phase2a6.rs` accounting is NOT used.
- **Archived WS5 Terminal Outputs (No Rerun):** `ws5_baseline_attempt1.log` (`39 B`, `BENCH_WS5_BASELINE_OK warmup=3 runs=20`), `ws5_candidate_attempt1.log` (`40 B`, `BENCH_WS5_CANDIDATE_OK warmup=3 runs=20`), `verify_ws5_option_b_attempt1.log` (`69 B`, `VALID_EVIDENCE_GATE_FAIL`), `verify_ws5_attempt1.log` (`62 B`, preserved `INVALID_EVIDENCE`), `verifier_option_b_regression_attempt2.log` (`49 B`, `61/61 PASS`), `audit_safeguards_attempt1.log` (`434 B`).
- **Immutable WS5 Evidence ZIP:** `ws5_final_acceptance_evidence.zip` (`sha256: e2f878f1fe6653950943ba0f9912ef14b3b980eebb324ea14898ced2dbfa6f8a`), **NO WS5 rerun performed**.
- **Raw Experimental Verdict (Preserved Unmodified):** `VALID_EVIDENCE_GATE_FAIL` (`8/11` top-level gates PASS; `27/31` subgates PASS; `157` raw 20-sample distributions reconciled).
- **Separate Owner Performance Disposition:** `PERFORMANCE_ACCEPTED_WITH_EXPLICIT_EXCEPTIONS` covering the 4 documented exceptions:
  1. `M02` (`ts_service` `parse_and_ir_build`): `0.654500 ms` vs `<= 0.550000 ms` (matched baseline `0.730166 ms`).
  2. `M04a` (`synthetic_500_polyglot` W1 TS body edit): `2.0178125 ms` vs `<= 2.000000 ms`.
  3. `M11` (`python_auth` P-A adjusted cold publish): `13.009416 ms` vs `10.452959 ms` (`1.244568x`).
  4. `M11` (`synthetic_150_polyglot` P-A adjusted cold publish): `50.5337705 ms` vs `37.6530825 ms` (`1.342089x`).

## 6. MEM-01 Diagnostic Closure & Separate Owner Risk Disposition

- **Immutable MEM-01 Diagnostic ZIP:** `ws4_mem01_final_diagnostic_evidence.zip` (`sha256: 381dc92fdbf64cbd30705c35f11ad337546b930f6e2d9ba8ac48371e85c398d6`), 30 runs / 2,400 operations / 8,542 attempt records; `30/30` DB integrity & committed-operation shard inventory OK.
- **Classification:** `PRE_WS2_FAILURE_CLASS_REPRODUCED — EXACT_CAUSAL_ATTRIBUTION_UNRESOLVED`.
- **Observed CAS Exhaustion (F-V04 Corrected Revision Labels):** Arm A (`98565ac841cdd9f43f5ba71ba6b97d2597221311`) `2/10`; Arm B (`6aaa7da62c7ee43e866d31f07a6ab9b387c99059`) `0/10` (corrected narrative IQR matching archived vectors: max retries IQR `3.0`, total retries IQR `22.0`); Arm C (`6aaa7da62c7ee43e866d31f07a6ab9b387c99059` + rejected disposable jitter intervention) `5/10` (**REJECTED** for production).
- **Separate Owner Reliability Disposition:** `MEM01_RISK_ACCEPTED_DEFERRED_REMEDIATION` — explicit CAS exhaustion under concurrent same-store writes accepted with failed operations reported as errors; Memory write-fairness remediation deferred to a separate workstream. This is NOT a claim that MEM-01 is fixed.

## 7. Unresolved Finding Inventory, Final Dispositions & Carry-Forward Deferrals

- **Final Dispositions Preserved:** `CHECKPOINT_F_VERIFICATION_PASS`, `PERFORMANCE_ACCEPTED_WITH_EXPLICIT_EXCEPTIONS`, `MEM01_RISK_ACCEPTED_DEFERRED_REMEDIATION`, immutable raw WS5 `VALID_EVIDENCE_GATE_FAIL`, `W7: CLOSED` (Option A).

- **MEM-01 (`UNRESOLVED_ATTRIBUTION` / `MEM01_RISK_ACCEPTED_DEFERRED_REMEDIATION`):** Remains open as an underlying reliability issue with scoped Owner risk acceptance; deferred to separate workstream.
- **Performance Exceptions (`PERFORMANCE_ACCEPTED_WITH_EXPLICIT_EXCEPTIONS`):** 4 raw FAILs (`M02`, `M04a`, `M11 python_auth`, `M11 synthetic_150_polyglot`) preserved in `benchmarks/phase2a6_results.json`.
- **Accepted Non-Mandatory D2 Diagnostics:** `C17`, `C19`–`C23` unsupported-target clippy/test-no-run diagnostics.
- **Deferred Blueprint Scope:** `U1`, `M1`, `M2` deferred; `M3` dropped; Tier 1B / Phase 3 / Cognitive Harness untouched; System One `SAFETY_STOP` preserved.
