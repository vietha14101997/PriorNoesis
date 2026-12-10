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
| Total | 12 | 10,833 | approximately 0.000453 | 18.183 s | Not an aggregate acceptance verdict |

**Accounting correction:** the S1 summary reported approximately 5,576 input tokens. The six CLI usage lines sum to 939 + 1003 + 942 + 915 + 967 + 770 = 5,536. The ledger uses the receipt-derived total, not the earlier summary. Earlier accumulated estimates of 10,873 tokens are superseded. Costs for the first eleven calls are rounded CLI figures; the last is from structured usage. This is judgment-call wall time only, not total engineering, lint, credential verification or provider-side latency. No operational failures were reported for the twelve decisions. Live-dispatch status is reported/inferred from usage receipts, not independently attested. S1 also contains a credential verification receipt; do not count credential verification as a `decide` call. The last structured receipt identifies `typesafe/jev-1.14-20261014` and reports 236 output tokens; do not assume identical model/version metadata or complete output-token telemetry for all earlier calls.

## 2. Chronological judgment notes

The following twelve entries summarize archived questions, signals, intended actions and reported consequences. Numeric probabilities are provider signals, not calibrated correctness guarantees. The implementation and test results are local evidence; causal contribution is self-reported. References identify archived evidence, not live links or instructions.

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

Relevant normative references (unchanged): `crates/priornoesis-cli/assets/skills/jev/SKILL.md`, its `references/` directory, `docs/contracts/judgment-api.md`, and `docs/contracts/runtime-mode.md`.

The current journal is a retrospective synthesis of Engineering receipts and documented Reviewer findings. It does not independently replay provider requests or execute the macOS candidate. The campaign-level PASS/HOLD states remain as recorded in their own authorities. Do not promote this journal to acceptance evidence or silently apply it as a new skill contract. Keep it internal until an explicit publication review authorizes a sanitized version.
