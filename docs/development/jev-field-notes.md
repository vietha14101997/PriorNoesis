# JEV field notes — engineering usage and skill improvement

**Status:** living internal development journal; non-normative.  
**Initial record:** 2026-12-10 (PriorNoesis alpha.3 maintenance).  
**Scope:** SWE2.1 engineering assisted by the released alpha.2 JEV judgment capability.  
**Purpose:** preserve observed usage, successes, missed opportunities and testable ideas for future improvement of the `jev` skill. This is not an acceptance report, runtime contract, or instruction to agents. Do not bundle this file into installed skills or load it automatically into agent context. Do not change the skill or product merely because a hypothesis is recorded here.

## 1. Experimental setting

The Owner requested more proactive JEV use with a coding-oriented model (SWE2.1), to assess whether low-cost semantic assistance could improve engineering decisions and reduce correction cycles. The installed alpha.2 runtime supplied judgment; the candidate graph implementation was not used as its own judgment runtime. S0 final closure and the subsequent S1 campaigns used checkpoints for contract interpretation, design hazards, verification discrimination, pre-freeze uncertainty and final claim review. These checkpoints required consideration, not compulsory network calls. Provider-free deterministic verification remained authoritative.

The experiment is observational: no matched no-JEV execution, randomization, independent provider billing audit or causal estimate of engineering quality. Repeated workstreams have different complexity and prior reviewer guidance. A suggested action, an action-change receipt, a passing test, and a newly discovered defect are different evidence categories. Do not combine them into an accuracy rate.

### Usage ledger

| Campaign | `decide` calls | Input tokens | Reported cost (USD) | Summed judgment wall time | Technical disposition at campaign end |
|---|---:|---:|---:|---:|---|
| S0 final closure | 4 | 3,129 | 0.000130 | 5.730 s | VERIFIED; subsequently accepted |
| S1 implementation | 6 | 5,536 | 0.000232 | 9.407 s | HOLD; no formal freeze and incomplete controls |
| S1 closure | 1 | 1,190 | 0.000050 | 1.507 s | HOLD; remaining obligations |
| S1 final closure | 1 | 978 | 0.000041076 | 1.539 s | HOLD; final regression predicate STOP |
| S1 regression recovery | 0 | 0 | 0 | 0 s | VERIFIED recovery campaign (see E13) |
| OpenCode/Ember pilots | 1 | 961 | 0.000040362 | ~1 s | Read-only pilots accepted (see E14) |
| S2A Ember trial | 2 | 1,788 | 0.000075096 | ~3 s | Candidate VERIFIED pending Reviewer (see E15) |
| S2A closure supplement | 0 | 0 | 0 | 0 s | HOLD: ordering-boundary defect preserved; serial regression accepted (see E16) |
| S2A final correction | 1 | 884 | 0.000037128 | ~2 s | Corrected candidate formally accepted; VERIFIED pending Reviewer (see E17) |
| S2B Ember trial | 1 | 840 | 0.00003528 | ~2 s | S2B candidate formally accepted; VERIFIED pending Reviewer (see E18) |
| Total | 17 | 15,306 | approximately 0.000640 | approximately 26.2 s | Not an aggregate acceptance verdict |

**Accounting correction:** the S1 summary reported approximately 5,576 input tokens. The six CLI usage lines sum to 939 + 1003 + 942 + 915 + 967 + 770 = 5,536. The ledger uses the receipt-derived total, not the earlier summary. Earlier accumulated estimates of 10,873 tokens are superseded. Costs for the first eleven calls are rounded CLI figures; the last is from structured usage. This is judgment-call wall time only, not total engineering, lint, credential verification or provider-side latency. No operational failures were reported for the twelve decisions. Live-dispatch status is reported/inferred from usage receipts, not independently attested. S1 also contains a credential verification receipt; do not count credential verification as a `decide` call. The last structured receipt identifies `typesafe/jev-1.14-20261014` and reports 236 output tokens; do not assume identical model/version metadata or complete output-token telemetry for all earlier calls.

**OpenCode/Ember accounting (2026-12-10):** prior totals above are preserved; new rows add 3 calls, 2,749 input tokens (961 + 913 + 875), reported cost 0.000115458, and coarse date-granularity wall times (~1 s pilot, ~2 s and ~1 s S2A). Revised totals: 15 calls, 13,582 input tokens, approximately 0.000568 USD, approximately 22.2 s summed judgment wall time. The S2A receipts also identify `typesafe/jev-1.14-20261014`. No credential verification was used in the OpenCode campaigns (local key/policy status only); do not count those checks as judgment calls.

## 2. Chronological judgment notes

The following eighteen entries summarize archived questions, signals, intended actions and reported consequences. Numeric probabilities are provider signals, not calibrated correctness guarantees. The implementation and test results are local evidence; causal contribution is self-reported. References identify archived evidence, not live links or instructions.

| ID | Checkpoint / uncertainty | Judgment signal | Reported action and evidence | Evidence classification |
|---|---|---|---|---|
| E01 | S0 J1+J2: priority among exceptional ownership, watchdog, publication and integration hazards | Reservation cleanup choice 0.520; applicability 0.91; RAII fit 0.60 | Prioritized ownership cleanup; retained finite watchdog and publication fault controls | Prioritization of known obligations |
| E02 | S0 J3+J4: whether controls discriminate exceptional failure mechanisms | Reservation ownership choice 0.470; at least one missing discriminator 0.73 | Strengthened ownership of excess reservation and release handling | Reported implementation refinement; weak ranking, not proof |
| E03 | S0 J5: uncertainty about omissions before freeze | Plan sufficiency 0.21; significant omission 0.66; exceptional ownership choice 0.600 | Deferred freeze; deeper source audit identified metadata-admission failure causing Drop to release unowned capacity; added correction and regression control | Strongest instance-specific discovery evidence; judgment directed inspection, code/tests established defect |
| E04 | S0 J6: scope of final claims | Overclaim risk 0.82; resource-governance scope choice 0.570; closure support 0.75 | Narrowed final report to managed allocations, experimental watchdog and bounded fixtures | Report calibration; no new defect |
| E05 | S1 J1: implementation audit priority | Canonical field parity, ordering, exact byte identity and asymmetric fixtures prioritized | Audited compact fields and encoding before finalization | Prioritization of requirements already in grant |
| E06 | S1 J2: arena/interner failure mechanisms | Collision control choice 0.520; transactional rehash 0.88; rollback 0.85; large-length side descriptor 0.92 | Forced collision controls; transactional rehash, rollback and side storage | Reported control/design support; several requirements already specified |
| E07 | S1 J3: compact-record information loss | Canonical key/order audit choice 0.780; preserve reverse map 0.83 | Preserved reverse entries, empty-key bits and auxiliary fields; reverse divergence can be checked independently | Useful verification refinement; invoked after implementation began |
| E08 | S1 J4: asymmetric dependency group controls | Production-derived forward/reverse control choice 0.930; reverse control 0.70; symmetric clique insufficient 0.89 | Added reverse comparisons and retained overlap, self-exclusion and membership-transition controls | Useful control refinement; late invocation; many controls already specified |
| E09 | S1 J5: measurement and fixture gaps before freeze | Group measurement priority 0.780; single fixture insufficient 0.81; conversion temporaries gap 0.79 | Added grouped representation measurement and golden fixture breadth | Reported refinement, but workload equivalence and formal freeze still incomplete |
| E10 | S1 J6: whether pre-freeze results support VERIFIED | HOLD choice 0.990 | Retained HOLD; reported clean regression only as pre-freeze progress | Redundant judgment of a deterministic rule; action unchanged |
| E11 | S1 closure J1+J2: generation reconciliation and small-page cost | Explicit canonical path mapping 0.98; smaller initial pages 0.74; encoding risk 0.73; capacity reconciliation control 0.63 | Implemented path-based union reconciliation, adaptive pages and reconciliation controls; corrected an initially wrong test expectation | Design support for reviewer-identified issues, not independent discovery; only one call |
| E12 | S1 final closure J1: namespace binding and Go role measurements | Constructor digest choice confidence 1.0, but applicability noul 0.50; same-count wrong-namespace control 0.89; reverse lookup 0.73; bounded per-role queries choice confidence 1.0 | Bound stores to canonical path sequence digests; binary-search reverse mapping; wrong-namespace test; bounded query/cardinality tests for role distributions | Implementation/control refinement; not an independent proof; reported tests passed |
| E13 | S1 regression recovery: final-regression predicate STOP | No judgment requested (`SKIPPED_NO_DECISION_VALUE`); zero decide calls, zero credential verifications | Deterministic aggregate-aware predicate (per-target sums, nested subprocess results separate); eight parser negative controls; successful fresh regression recovery (528 passed, 0 failed, 4 ignored) | Deterministic workflow enforcement; lesson: do not delegate predicate compliance to semantic judgment |
| E14 | OpenCode/Ember investigation pilot: probe priority for duplicated graph representations | Consumer trace 0.37 vs ordering proof 0.34 vs last-use 0.29 (confidence 0.06); hazards 0.94/0.95; fit 0.93 | Nominal priority flip only; both deterministic probes run; ordering held by construction for same-source conversions | Weak prioritization + hazard corroboration; no JEV-discovered defect claimed |
| E15 | S2A (OpenCode/Ember): J1/J2 traversal mechanism, then J5 pre-freeze probe | J1/J2 stored-order 0.79 (confidence 0.68), hazards 0.93/0.92; J5 ordering-pathology probe 0.71 (confidence 0.56), ordering hazard 0.92, scratch-leak hazard 0.26 | Stored order adopted with documented structural phases; J5 probe exposed a real tuple-vs-string ordering divergence, fixed by map-key-ordered node traversal with a pathological-path regression test | J1/J2: known-obligation prioritization. J5: verified design defect found via prioritized probe; code/tests established it |
| E16 | S2A closure: canonical-ordering boundary + evidence relocation | No judgment requested (justified SKIP, 0 calls) | Deterministic probe: edge and Go phase first errors diverge under reversed stored order for the identical logical graph; node phase is order-independent after the E15 fix. Supplemental serial regression accepted (536 passed). Candidate preserved unchanged | Verified ordering-boundary defect (edge/Go phases conversion-defined only); closure disposition HOLD for Reviewer |
| E17 | S2A final correction: index-sort vs minimum-scan mechanism choice | Admitted index sort 0.69 (confidence 0.38) vs minimum scan 0.31; comparator-inconsistency hazard 0.93; fit 0.52 | Index sorting adopted as intended; decodability prechecks added before every sort; edge/Go/UTF-8 defects corrected with permanent permutation controls; frozen serial campaign accepted (540 passed) | Known-obligation prioritization assisted by judgment; defects were Reviewer/deterministically demonstrated (UTF-8 panic reproduced pre-fix), not JEV-discovered |
| E18 | S2B (OpenCode/Ember): reuse-core vs flat-CSR-rewrite mechanism choice | Reuse existing core 1.00 (confidence 1.0) vs rewrite 0.00; fit only 0.63; weight-overflow and identity-order hazards 0.89 | Reuse adopted as intended (sharp confidence with moderate fit treated as prioritization, not proof); i128 core unchanged, canonical string ordering via admitted indexes; exact community parity on all fixtures; frozen serial campaign accepted (547 passed) | Known-obligation prioritization assisted by judgment; no JEV-discovered defect claimed |

### E13 — S1 regression recovery (2026-12-10 record, retrospective)

Engineering model/runtime: SWE2.1 campaigns as previously recorded. Decision checkpoint: after the S1 final-closure Mandatory STOP on the literal `4 ignored` predicate. Initial intended action: recover the campaign without weakening any predicate. Decision-changing uncertainty: none suitable for semantic judgment — the failure was deterministic harness logic. Invocation: `SKIPPED_NO_DECISION_VALUE`; zero decide calls and zero credential verifications. Action after judgment: none (no judgment). Deterministic validation: aggregate-aware predicate summing per-target results (528 top-level passed, 0 failed, 4 ignored, two nested subprocess results accounted separately), eight parser negative controls, successful fresh regression recovery. Classification: deterministic workflow enforcement. Lesson: deterministic workflow enforcement should not be delegated to semantic judgment; test predicates on historical logs before freeze (see §2 negative experiences).

### E14 — OpenCode / Muse Ember pilots (2026-12-10)

Engineering model and runtime identity: Muse Ember 1.1 in OpenCode, using the installed PriorNoesis 2.0.0-alpha.2 runtime (candidate code was not its own judge). JEV provider/model: TypeSafe, `typesafe/jev-1.14-20261014` (structured receipt). Checkpoints: familiarization (lint only, no decide) and a read-only graph-consumer investigation (one decide, before resolving probe priority). Initial intended action: prove node-order equivalence before tracing external consumers of public duplicated fields. Flip test: a strong consumer-trace ranking would reorder the probes. Answer: consumer trace 0.37, ordering proof 0.34, last-use trace 0.29 at confidence 0.06 (near-flat); both hazard nouls ≈0.94–0.95; fit 0.93. Action changed: nominal flip only; confidence too weak to reorder strongly, so both deterministic probes ran. Deterministic validation: source tracing established that ordering held by construction for same-source conversions, while externally supplied assignments are validated by name in CSR. Classification: weak prioritization signal and hazard corroboration; **no new JEV-discovered defect is claimed for the pilot**. Integration limitations: Prepare reported `context=unbound` (no documented OpenCode native session binding); Locate graph was stale under `--no-build`; all PriorNoesis use was explicit CLI invocation. Usage: 961 input / 116 output tokens, reported cost 0.000040362, ~1 s wall.

### E15 — S2A Ember trial: direct compact validation (2026-12-10)

Engineering model and runtime identity: Muse Ember 1.1 in OpenCode; installed accepted PriorNoesis runtime for judgment, candidate S2A code for the product change. Checkpoints/timing: J1/J2 before consumer design (one decide) and J5 before formal freeze (one decide); J3/J4 skipped as out of S2A scope (`SKIPPED_NO_DECISION_VALUE`); J6 skipped (no remaining decision-changing uncertainty; deterministic receipts govern). J1/J2 initial action: stored-order traversal with dependency-structure validation at the dependency phase. Flip test: strong sorted-index or structural-first rankings would change the mechanism. Answer: stored-order 0.79 (confidence 0.68), hazards 0.93/0.92, fit only 0.58. Result: stored order adopted; hazard mitigation was deterministic (structural phase placement documented; group pairs checked by logical membership without expansion). J5 initial action: freeze after regression. Flip test: a strong alternative probe ranking would run that probe first. Answer: ordering-pathology probe 0.71 (confidence 0.56), ordering hazard 0.92, scratch-leak hazard 0.26 (correctly low: the state said scratch releases on drop). Resulting action changed: the ordering probe was run pre-freeze and demonstrated, deterministically, that stored (file, suffix) tuple order can diverge from legacy concatenated map-key order for unusual paths (files `a` vs `a::b`), which would have changed first-error identity in the node phase. Fix: node phase traverses in true map-key order via one governor-admitted index vector sorted by streaming segment comparison (no key materialization), with a pathological-path regression test. A cross-group-system membership hazard was identified deterministically during engineering (not by JEV, which ranked that probe last at 0.02 after the state already recorded the rejection) and is rejected structurally with a test. Classification: J1/J2 = known-obligation prioritization; J5 = verified design defect (ordering divergence) found via a JEV-prioritized probe, with code/tests establishing the defect and fix — narrowly scoped, no causal improvement estimate. Usage: J1/J2 913 in / 122 out, cost 0.000038346, ~2 s; J5 875 in / 113 out, cost 0.00003675, ~1 s; strict lint passed before each; synthetic payloads only. Technical disposition (separate from judgment): S2A candidate committed and formally verified pending Reviewer (see evidence index).

### E16 — S2A closure supplement: ordering boundary and evidence relocation (2026-12-10)

Engineering model and runtime identity: Muse Ember 1.1 in OpenCode; no JEV invocation in this closure. Decision checkpoint: Reviewer HOLD requiring evidence relocation, architecture retrieval, canonical-ordering boundary assessment, accepted-predicate reuse, and a fresh supplemental serial regression. Initial intended action: close all evidence obligations against the preserved S2A candidate. Decision-changing uncertainty: whether arbitrary direct compact construction can violate legacy first-error identity beyond the node phase fixed in E15. Invocation: justified SKIP — 0 decide calls, 0 credential verifications; checksum/retrieval/counting/contract questions are excluded from judgment, and the ordering question was settled by an executed deterministic probe. Probe result: canonical stored order matches legacy first errors in both edge and Go phases; reversed stored order surfaces different first errors for the identical logical graph in both phases. The node phase is order-independent after the E15 streaming-comparison fix (governor-admitted index scratch, released per phase). Classification: **verified ordering-boundary defect** — edge and Go phase ordering remains conversion-defined only (adapter/S3-builder order), not enforced by `CompactGraphStore` itself; preserved unchanged under the closure grant, with the bounded index-sort fix documented for a future authorized slice. Supplemental serial regression (accepted S1 predicate adapted prospectively, exact ignored identities, nested binding) accepted: 536 passed, 0 failed, 4 ignored, 26 non-doc + 1 doc target, wall 192.655 s under the frozen 1200 s timeout. Technical disposition (separate from judgment): **HOLD** on the preserved ordering defect; all other closure obligations sealed in the closure evidence archive. Skill-craft lesson: a stored-order traversal claim must name its authority per phase — construction incidentals are not store invariants, and a probe that reverses record order is a discriminating test a generic completeness question would not have produced.

### E17 — S2A final correction: canonical ordering correction (2026-12-11)

Engineering model and runtime identity: Muse Ember 1.1 in OpenCode; installed accepted PriorNoesis runtime for the single judgment call, corrected candidate for the product change. Decision checkpoint: before choosing between governor-admitted index sorting and a canonical-minimum failure scan for legacy-order edge traversal. Initial intended action: admitted index sorting (reuses the proven node-phase pattern; the minimum scan still needs the full comparator plus duplicated fail-evaluation logic). Flip test: a strong minimum-scan ranking would switch the design. Answer: index sort 0.69 vs minimum scan 0.31 (confidence 0.38); fit only 0.52; comparator-inconsistency hazard 0.93; scratch-leak hazard 0.36. Resulting action unchanged; the hazard was mitigated deterministically by decodability prechecks before every sort so comparators are total orders on accepted records, with undecodable records rejected structurally instead of classified Equal. Deterministic validation: the UTF-8 reproducer panicked pre-fix (`end byte index 2 is not a char boundary` inside 'é') and passes post-fix via byte-slice comparison; permanent permutation controls (reversed/rotated edges and Go records, endpoint twins differing only by site_line, valid-permuted acceptance) assert exact legacy error equality; the frozen supplemental serial campaign accepted (540 passed, 0 failed, 4 ignored, both CLI builds hash-matched). Classification: known-obligation prioritization assisted by judgment. The UTF-8 defect was Reviewer-identified from source and reproduced deterministically by Muse before the fix; the edge/Go defects were demonstrated in E16; neither is claimed as a JEV discovery. Usage: 884 input / 108 output tokens, reported cost 0.000037128, ~2 s, strict lint passed, synthetic payload only. Technical disposition (separate from judgment): corrected candidate formally accepted pending Reviewer (see evidence index).

### E18 — S2B Ember trial: direct compact Leiden (2026-12-11)

Engineering model and runtime identity: Muse Ember 1.1 in OpenCode; installed accepted PriorNoesis runtime for the single judgment call, S2B candidate for the product change. Decision checkpoint/timing: J1 before choosing the Leiden integration mechanism (one decide); J2/J3/J4 resolved deterministically from source (structural-pair and Go-receiver replication, checked-i128 bounds from the unchanged core); J5 justified skip after analysis showed the only candidate gap (evidence-string comparator component) cannot affect observable error identity because ties there have identical payloads; J6 skipped (deterministic receipts govern). Initial intended action: reuse the proven `LeidenGraph` + `run_leiden_core` unchanged, fed from compact pairs. Flip test: a strong flat-rewrite ranking would switch the design. Answer: reuse 1.00 at reported confidence 1.0 vs rewrite 0.00, but applicability fit only 0.63 — treated as prioritization, not proof (E12 lesson); weight-overflow and identity-order hazards 0.89. Resulting action unchanged; hazards mitigated deterministically (i128 arithmetic retained, canonical ordering derived by streaming string comparison). Deterministic validation: exact `LeidenGraph`, pair, fingerprint, community/file-assignment and hysteresis parity vs legacy on Python/mixed/Go/UTF-8/permuted fixtures, semantic negative controls, tight-governor cleanup, and the frozen serial campaign (547 passed, 0 failed, 4 ignored) with both CLI builds hash-matched. Classification: known-obligation prioritization assisted by judgment; no JEV-discovered defect claimed (the S2A ordering/UTF-8 defects were demonstrated deterministically in earlier grants). Usage: 840 input / 105 output tokens, reported cost 0.00003528, ~2 s, strict lint passed, synthetic payload only. Technical disposition (separate from judgment): S2B candidate formally accepted pending Reviewer (see evidence index).

### Strongest concrete case: exceptional reservation ownership (E03)

The intended action was to freeze after the existing focused controls. JEV prioritized an additional ownership audit. Engineering then inspected exceptional exits and discovered a case in which initial metadata admission could fail before ownership was acquired, yet Drop could release metadata accounting. The correction introduced explicit metadata ownership tracking (`metadata_accounted`) and the test `initial_metadata_admission_rejection_does_not_underflow_drop`. Source delta and regression receipts provide evidence of the change and test. The prior grant had already raised related reservation-cleanup hazards, so novelty should be scoped to this particular metadata-admission path. The receipt supports a narrow claim of useful assistance, not proof that the defect would have remained undetected without JEV.

### Negative or inconclusive experiences worth preserving

- S1 still omitted the mandatory formal freeze despite six judgment calls and a J5 plan review. JEV is not a process-control mechanism. The freeze gate must be enforced by a deterministic runner.
- Initial S1 memory workloads differed in cross-edge provenance and evidence despite an intended equivalence comparison. Judgment about benchmark coverage did not establish equal logical records. Build independent representations from one logical specification and verify complete fields before measuring.
- Initial cross-generation closure used equal file counts as a namespace condition. Later work introduced a canonical-path mapping and then constructor-time binding. The first mapping correction did not by itself guarantee that the caller supplied the mapping belonging to the exact stores. This was identified in review, not credited as a new JEV discovery.
- The S1 closure initially confused Cargo `--offline` (dependency-download policy) with a zero-network product build. Check exact feature contracts and executable identities deterministically.
- S1 final closure ended in Mandatory STOP even though the regression command exited zero: a frozen literal `4 ignored` predicate could not match Cargo's per-target `3 ignored` and `1 ignored` output. The preserved aggregate was 528 top-level passed, zero failed, four ignored, plus two nested child-process passes. This is a verification harness defect, not a product test failure. The correct prevention is pre-freeze parser testing against historical logs, with malformed/missing/duplicate/changed-identity negative controls, not another judgment call.
- No matched evidence shows JEV reduced the number of correction cycles. Some action-change receipts merely restate requirements already supplied by the Reviewer. Do not count them as independently prevented defects.

## 3. Question-craft observations

These are candidate improvements for a future skill review, not amendments to the current `SKILL.md`.

### A. Invoke before the action is committed

J3/J4 in S1 occurred after the corresponding implementation began. They still had verification value, but late invocation narrows the action space and can become post-hoc confirmation. Ask while there are genuine competing probes or mechanisms, or a meaningful unresolved hazard. If implementation is already committed, ask about a specific remaining failure mechanism that could change the next action; otherwise skip. Consideration checkpoints are reminders, not a quota.

### B. Make each semantic question atomic and polarity clear

The S0 payload `q_reservation_control_gap` actually asked whether a long list of controls was *sufficient*. Its ID suggests a gap; its instructions ask the opposite. This creates a polarity trap for programmatic consumers and human interpretation. The question also combines allocation failure, arithmetic failure, content preservation, shared ledger behavior, later operations and Drop. A low score cannot identify which missing discriminator matters.

A better synthetic question: “Can a constructor fail before it acquires a reservation but still reach a destructor that releases it?” Follow with a separate question on whether the planned negative control actually exercises that path. Use concise state containing only the relevant abstract facts; source inspection and executable controls must resolve the answer.

### C. Applicability is not the same as ranking confidence

E12 returned confidence 1.0 for the constructor digest option, while `q_binding_fit` returned 0.50. Its `q_digest_semantic_risk` instructions asked a compound sufficiency/cost question, and the ID suggested risk. Do not interpret a sharp choice distribution as proof that an option is viable, or treat a 0.50 applicability response as approval. An uncertain fit should lead to inspection of the missing precondition (e.g. how a mapping is bound to its exact source namespace), or abstention. A digest commitment is collision-resistant, not literal exact-string retention; do not infer equivalence from confidence alone.

When candidates are genuinely viable, ask for the best next probe and a separate suitability noul. Exclude obviously invalid alternatives unless needed for an explicitly labeled diagnostic comparison; otherwise they may inflate apparent ranking quality. If only one mechanism is plausible, use a targeted hazard/precondition question rather than a forced choice.

### D. Prefer judgments that name a discriminating observation

High-value questions should lead to an observable action: inspect an exceptional exit, add a same-count wrong-namespace test, compare reverse dependencies independently, or measure one role distribution while holding other workload dimensions fixed. General “is this complete?” judgments often produce ambiguous signals. A response should not be counted as useful merely because it sounds cautious or agrees with a plan.

### E. Keep deterministic rules out of semantic judgment

Checksums, byte equality, counts, exact identities, feature flags, frozen predicates, deadlines and Mandatory STOP can be evaluated directly. E10 asked whether absent freeze required HOLD despite an explicit rule; this was a redundant call. JEV can help identify a plausible *missing* test before freeze, but cannot certify freeze completeness, waive an obligation or authorize progression. Strict payload lint confirms input validity, not question relevance, atomicity, fairness, or truth.

### F. Minimize outbound context and keep decision value

The experiment used abstract synthetic engineering descriptions under existing authorization. Some states still included many details closely resembling the internal task. Future usage should abstract further: provide only the facts needed for one uncertainty; omit private code, paths, private evidence, credentials, unpublished internal deliberations and user data. Retain original payloads/responses in authorized private evidence custody, not in this general source journal. Policy, effective mode, credential requirements, circuit breaker, strict local lint, no agent-level retry and data-class authorization remain mandatory. Do not broaden authorization just to obtain more judgment samples.

## 4. Candidate skill improvements and future evaluation

These changes are hypotheses for a separate, authorized post-alpha.3 experiment. They are not a request to modify runtime or installed skills now.

| Hypothesis | Proposed evaluation |
|---|---|
| Proactive invocation hints at real decision boundaries improve discovery | Matched tasks with existing routing vs. explicit pre-decision reminders; compare verified novel findings, misses and cost |
| Atomic, polarity-consistent questions produce more actionable outputs | Compare compound sufficiency prompts with single-hazard and single-control prompts on identical sanitized states; score actionable discrimination |
| A choice/applicability conflict needs an explicit interpretation rule | Test confident choices with uncertain applicability; evaluate whether agents inspect missing preconditions or prematurely commit |
| Probe-oriented judgments reduce false leads | Compare concrete next-probe questions with broad approval/completeness questions; count independently confirmed useful probes and rejected false leads |
| A deterministic skip gate reduces wasted calls | Include explicit-rule, checksum, counting, build-feature and parser tasks as negative invocation controls |
| Smaller sanitized states retain decision value | Compare compact context against longer decontextualized descriptions under the same evidence and authorization constraints |

For a fair comparison, use the same SWE2.1 version, source baseline, task contract, budget, tool access and time limit. Keep QA and reviewer authority independent. Freeze evaluation criteria prospectively. Separate no-JEV, ordinary-skill and proactive-skill conditions if feasible. Avoid giving one condition extra reviewer hints. Measure correctness, verified novel defects, missed defects, unnecessary work/false leads, number of correction cycles, end-to-end wall time, main-model usage/cost where available, JEV usage/cost, and abstention/operational failures. Track late calls and deterministic skips as distinct outcomes. Do not infer a general causal effect from the current twelve calls.

## 5. Append-only entry template

Use this section to append future campaign observations. Record both useful and unsuccessful calls; do not erase historical HOLDs or overwrite prior receipts. Corrections to aggregates should state the prior number, new number and basis. Keep the journal concise enough to read selectively. This is not runtime Memory/Anchor and should not be written into their stores.

```text
Date / campaign / entry ID:
Engineering model and runtime identity:
JEV provider/model (if actually reported):
Decision checkpoint and timing (before/after implementation):
Initial intended next action (concise, observable):
Decision-changing uncertainty / counterfactual flip test:
Invocation or SKIP and reason:
Sanitized state summary and question primitives/IDs:
Actual answer signals / applicability / abstention:
Action after judgment and whether it changed:
Deterministic validation and evidence reference:
Classification: new verified defect | known-obligation prioritization |
  control refinement | claim calibration | false lead | redundant | inconclusive
Usage, wall time, cost, live/cache status, failures (or unavailable):
Technical disposition (separate from judgment outcome):
Skill-craft lesson / future test:
Evidence archive and SHA-256:
```

## 6. Evidence index and verification boundary

Initial entries were derived from the following four archived Engineering evidence bundles. Their archive SHA-256 values were recomputed when compiling this journal. The bundles contain `JEV_ASSISTED_ENGINEERING_REPORT.md` and the relevant `jev_experiment/` payloads, responses, lint and receipt files. The first two contain per-call `judgment_receipts.jsonl`; the latter two contain individual decision metadata and report summaries. Preserve the full receipts in their existing custody. The journal intentionally omits raw private state, absolute local paths and decision identifiers.

| Evidence archive (basename suffix after `PRIORNOESIS-MAINTENANCE-01-RESOURCE-FIRST-STAGE-1B-`) | SHA-256 | Entries |
|---|---|---|
| `S0-FINAL-CLOSURE_evidence.tar.gz` | `377633d4866754df19158b17979fefc919625ef3c13ea381814fe68fe732a2c0` | E01–E04 |
| `S1_evidence.tar.gz` | `fba8fa926d5f6e4030b112b3d5068e2d7f46757d1b5e91d4e0000eb35de3da89` | E05–E10 |
| `S1-CLOSURE_evidence.tar.gz` | `d8170e68de7cdaeda2f1339755cbf0919003d502a470b18fce4dd388a24c682a` | E11 |
| `S1-FINAL-CLOSURE_evidence.tar.gz` | `234c4bdc96e8146a79e9c8e05bdfdf6f0c62825f75474a2c9eb6f2791cd3acde` | E12 |
| `PRIORNOESIS-MAINTENANCE-01-STAGE-1B-S2A-EMBER-TRIAL-evidence.tar.gz` | `b901e6fbdea8d70726746bb3505e6e80a55b3a987810e3d3b206614d715d9b29` | E14–E15 (binaries hash-bound in `FORMAL_FREEZE.json`, retained with the bundle directory rather than inside the tar) |
| `PRIORNOESIS-MAINTENANCE-01-STAGE-1B-S2A-EMBER-CLOSURE-evidence.tar.gz` | `318f52bcbe0fccf8fa4d8b434e275955bcafff678c15bcd1d509fb8cb536b7b6` | E16 (closure supplement; retained CLI binaries included in the bundle) |
| `PRIORNOESIS-MAINTENANCE-01-STAGE-1B-S2A-EMBER-FINAL-CORRECTION-evidence.tar.gz` | `51805ee94fee3e16bb12fb248cbd17b9673f271946bf97a8398671a4a7ed291c` | E17 (final correction; corrected-candidate CLI binaries included in the bundle) |
| `PRIORNOESIS-MAINTENANCE-01-STAGE-1B-S2B-EMBER-evidence.tar.gz` | `cfa1c83b6985bc9a51ff5f27db759ff34a9f764698f17dd5034fbf8dbf75cfd6` | E18 (S2B direct Leiden; S2B CLI binaries included in the bundle) |

Relevant normative references (unchanged): `crates/priornoesis-cli/assets/skills/jev/SKILL.md`, its `references/` directory, `docs/contracts/judgment-api.md`, and `docs/contracts/runtime-mode.md`.

The current journal is a retrospective synthesis of Engineering receipts and documented Reviewer findings. It does not independently replay provider requests or execute the macOS candidate. The campaign-level PASS/HOLD states remain as recorded in their own authorities. Do not promote this journal to acceptance evidence or silently apply it as a new skill contract. Keep it internal until an explicit publication review authorizes a sanitized version.
