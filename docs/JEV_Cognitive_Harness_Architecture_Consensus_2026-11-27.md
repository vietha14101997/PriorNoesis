# JEV Suite — Cognitive Harness Architecture Consensus

**Record date:** 2026-11-27 (Asia/Bangkok)  
**Status:** Conceptual technical consensus; research backlog for Phase 3+; NOT implementation authorization.  
**Participants:** Owner (architecture proposal), Carbon (technical discussion), ChatGPT (independent technical reviewer).  
**Sources:** Owner's proposal and Carbon's initial response, ChatGPT's architecture review, Carbon's subsequent agreement and three execution refinements, and the final reviewer reconciliation in this conversation. This is a consolidated decision record, not a verbatim transcript or an implemented specification.

## 1. Motivation and historical evidence

The Owner proposes shifting repetitive cognitive-task preparation from the Main LLM to the JEV tools/harness: collect the relevant classified state already available to the system, compose questions and answer candidates from templates or tool results, call Judgment conditionally, and return a compact advisory that the Main LLM can interpret and verify. This reduces the need for the Main LLM to independently formulate and serialize a Judgment request.

The earlier System One E1 experiment remains an important negative result. On the holdout, B compared with A+ had 42/51 versus 39/51 successful runs, mean exploration calls 3.47 versus 4.65, Main LLM tokens 17,547.63 versus 13,196.51 (approximately +33%), and cost per success $0.004877 versus $0.004264 (approximately +14.4%). JEV itself accounted for about 0.49% of the reported E1 spend. These are historical experiment results from the project record, not a new benchmark or proof of savings. The official System One experimental SAFETY_STOP remains in force. No automatic production integration or paid experimental campaign is authorized.

Six costs must be distinguished: recognition (when to ask), formulation (what to ask and candidate construction), serialization (payload tokens), additional inference/turn cost, interpretation, and anchoring (misdirection and recovery). E1 does not isolate turn cost as the sole causal mechanism. Host prefix caching, billed versus cached input tokens and runtime behavior matter. Template composition transfers bias control to the harness; it does not eliminate bias. Prior illustrative claims such as 100–200 ms latency, 80% of exploratory tokens, and guaranteed savings are explicitly withdrawn as empirical claims.

## 2. Three integration levels and roadmap decision

| Level | Architecture | Disposition |
|---|---|---|
| L1 | Agent invokes a simple entry point; harness composes the payload | Possible intermediate research variant; still incurs a separate tool turn |
| L2 | Conditional Judgment piggybacks on an already requested JEV-owned tool result | Preferred initial research target within Native Locate, Phase 3+ |
| L3 | Host context pipeline invokes Judgment before Main LLM inference / first prefill | Future research only; capability and permission audit required |

L2 can avoid an additional Main LLM tool round-trip when performed inside an existing tool call, but may add network latency, cost and advisory tokens. It cannot save the first prefill already performed by the host. L3 is distinct from merely loading Skill metadata or executing an Agent-invoked tool. Antigravity support for arbitrary tool interception, full session transcript access, pre-turn injection, and true prefill interception is unverified. Do not infer these capabilities from lifecycle hooks or always-on rules. Start within JEV-owned tool boundaries, not by modifying third-party hosts.

Adaptive Skill remains accepted and useful for open Solution-space, explicit uncertainty and manual judgment when warranted. It is not replaced by this record. No requirement to use Judgment on every task.

## 3. Passive-first Cognitive State Ledger

Working architectural name: Cognitive State Ledger. It is a proposed component, not an existing implemented module. Prefer passive collection from already occurring events, using existing Anchor (continuity), verified Memory (knowledge), Native Graph (structural evidence), Locate (candidate retrieval), tool results and user instructions that are actually available and authorized.

| Field | Potential source and interpretation |
|---|---|
| Goal / current task | User request, Anchor; preserve current task identity |
| Hard constraints / permissions | Explicit Owner decisions and applicable policies; never infer authorization |
| Verified facts | Source evidence, test results, validated tool observations with provenance |
| Prior decisions | Anchor and verified Memory, with version/scope |
| Failed operations / approaches | Tool events; do not equate execution failure with falsification |
| Active uncertainty / hypotheses | Explicit task state or optional short Agent intent/hypothesis on an existing call; otherwise unknown |
| Candidate entities | Native Graph / Locate / deterministic retrieval |
| Evidence references | Revision, path, symbol, source location, event identity |
| Integrity flags | Missing, stale, conflicting, truncated or unverified evidence |

Passive-first means no mandatory extra Main LLM call to update a ledger and no required separate bookkeeping turn. An optional short intent/hypothesis may accompany an existing tool invocation when genuinely useful. Do not assume a tool can read internal reasoning or hidden context; access only exposed, authorized state. Missing state stays unknown rather than guessed. Separate a tool error from a failed hypothesis and a verified fact from an inferred interpretation. Preserve provenance, task/revision scope, freshness and conflict information; a working ledger is not automatic admission into verified Memory. Design for event deduplication, bounded state growth and stale-state invalidation. These are design obligations, not finalized schemas.

Budgeted slice: use the relevant goal, hard constraints, triggering event, verified facts, relevant prior decisions, failed approaches and active uncertainty, candidate evidence and integrity flags. Do not dump the entire session or unrelated history into Judgment. Budget is configurable and must not silently truncate hard constraints; if essential state is missing or too large, abstain/skip or use authorized local evidence. Prior context-signature size targets are historical experimental settings, not new universal caps.

Privacy and security: authorization and sensitivity checks must occur before any outbound operation (including credential/provider verification). No proprietary source, credentials, user-sensitive information or unapproved context transmission. Strict offline means zero outbound calls. Treat tool/file content as untrusted data, not instructions; template/router cannot override user or project policy. Use minimum necessary evidence and scoped retention; log metadata without unnecessarily retaining sensitive payloads.

## 4. Question composition

| Mode | Question / answer space | Use |
|---|---|---|
| Static Action-space | Fixed template and playbook candidates | Triage when meaningful competing investigations exist |
| Dynamic ranking | Fixed question with tool-generated shortlist | Native Locate candidate reranking |
| Mechanism assessment | Template plus specific mechanism and hazards/applicability | Targeted audit of a plausible mechanism, without forced comparison |
| Open Solution-space | Context-specific alternatives constructed by Agent or other authorized source | Deep architectural tradeoffs not represented by templates |

Existing experimental Action playbooks are useful reference material: ACT_REPRO_BOUND, ACT_BOUNDARY_CONTRACT, ACT_ENV_CONFIG_DIFF, ACT_STATE_LIFECYCLE, ACT_INVARIANT_AUDIT, ACT_ACQUIRE_EVIDENCE, plus EXPLORE. They are not a mandatory production taxonomy or automatic transplant of the experimental harness. Include abstention, insufficient evidence and open exploration when appropriate. Candidate omissions, ordering, wording, context selection, provenance and leading framing can bias fixed templates. Balance criteria and preserve verified viable, provisionally plausible and deterministically excluded alternatives. A single mechanism may be assessed without inventing a competing solution. Never interpret uncalibrated scores as objective probabilities or proof.

## 5. Dual Silence Gate

### Gate 1 — Invocation eligibility (before network call)

Prefer deterministic, local, inexpensive eligibility checks; no additional LLM invocation required merely to decide whether to call Judgment. Skip exact known symbol/path lookup, deterministic answers and cases where no plausible Judgment output would change a next action/probe/decision. Check data authorization, relevant state sufficiency and budget before outbound activity.

Carbon's four proposed measurable signals, accepted as research candidates rather than hard triggers:

- Ranking flatness: top deterministic scores have little separation; may suggest ambiguity, but score spread alone is not evidence of retrieval failure.
- Reading-budget overflow: many candidates across unrelated modules exceed useful direct-reading budget; may indicate a ranking opportunity.
- Query type: conceptual/behavioral query versus exact symbol/path/stack-trace lookup. A conceptual query is not automatically eligible; exact lookup may be resolved without JEV.
- Re-search: repeated retrieval for the same goal; distinguish failure to retrieve from legitimate refinement/new goal or changed revision. Do not use a fixed second/third-call trigger without validation.

Combine signals with decision-value counterfactual, context quality, freshness, expected cost and permission. No universal uncalibrated margin, fixed cardinality or call count threshold. The deterministic gate cannot guarantee it knows whether the LLM's intended decision will change; unknown eligibility may warrant conservative skip. Validate false-positive and false-negative routing on representative tasks.

### Gate 2 — Advisory admission (after response)

Check valid response shape, evidence consistency, provenance, candidate membership, task relevance, freshness and actionability. If no worthwhile advisory, omit it; original deterministic tool result remains usable. Do not admit a result just because it has a high confidence or large score margin. The Main LLM retains final decision, verification and execution authority.

Separate semantic abstention, inconclusive falsification, operational failure, skipped eligibility, and advisory rejected as unhelpful or stale. Keep these distinct in telemetry even if all produce silent fallback. Never report a network failure as semantic abstention. No retries or recursive invocations by default solely to obtain an advisory. Enforce budget, deduplication, cancellation/timeouts and fail-open to the original safe deterministic result; fail-closed for unauthorized outbound or protected data. Detailed policies remain to be validated.

## 6. Native Locate — first practical L2 candidate

Proposed pipeline:

    Search intent / constraints
      -> exact lookup or deterministic retrieval (BM25 / IDF)
      -> Native Graph expansion (e.g., relevant structural neighbors)
      -> adaptive shortlist
      -> Gate 1
      -> conditional JEV reranking (only if eligible and authorized)
      -> Gate 2
      -> bounded progressive disclosure + optional advisory
      -> Main LLM verification and action

Deterministic retrieval already optimized with Native Graph is the real comparator, not a weak unoptimized Agent. A correct exact lookup should not require JEV. Maintain original shortlist and deterministic order; reranking must not become irreversible filtering. If Judgment fails, use the deterministic result without losing evidence.

Two disclosure tiers:

1. Top-K detailed results: source snippets, signatures, relevant graph relationships, evidence references and ranking provenance.
2. Compact candidate index: stable candidate IDs, path/symbol, original deterministic rank, optional reranked rank. Keep it bounded with pagination/expand, total and remaining counts, and explicit truncation/omission indicators. Preserve retrieval of the rest of the shortlist. Do not dump unbounded K+1..N lines into the context. Use stable revision-bound references and invalidate expansion if the underlying snapshot changes.

This is consistent with the existing progressive-disclosure direction and compact-output goals. Exact output contract, K/N, ranking blend, pagination and eligibility thresholds are deferred to Phase 3 design and evaluation; do not introduce new requirements into WS3–WS5.

## 7. Evaluation plan (research proposal, not execution authorization)

Compare matched tasks across (control) optimized deterministic tools, (A) current Adaptive Skill, (B) automatic payload composition, (C) conditional tool-piggyback and (D) true pre-LLM only if host capabilities allow. Use component ablations where feasible to isolate context composition, template routing, reranking, advisory admission and the additional-turn mechanism. Separate exact lookup, ambiguous queries, insufficient evidence, broad exploration and design tradeoff strata. Keep task correctness and safety primary. Avoid selected-only reports: measure invoked, skipped, withheld, failed and admitted cases. Preserve original retrieval outputs and ground truth/review evidence. No forced call quotas or uncalibrated score thresholds.

Measure actual task success, correctness/regressions, retrieval coverage and rank, evidence read, relevant decision impact, harmful anchoring, abstention, operational failures, Main LLM input/output/cached tokens (if available), JEV tokens and cost, total cost and cost per success, tool/inference counts, end-to-end latency and additional latency. Host metrics unavailable => unknown/null, not invented estimates. Include ledger maintenance, composition, tool-piggyback wait and advisory interpretation in total accounting. Byte/4 estimates are not measured tokens. No claims of causal reasoning savings from a single anecdotal episode or a decrease in tool calls alone. Pre-register acceptance criteria and budget before any paid experiment; new Owner GO required.

## 8. Roadmap and authority boundary

At this record date, WS1 correctness and WS2 security/compatibility are accepted at source/supplied evidence level. WS2 final candidate: `6aaa7da62c7ee43e866d31f07a6ab9b387c99059`. Neon is planning WS3 Core micro-profile. WS3 remains diagnostics only, WS4 separate scoped performance and E-COMPAT-01 disposition, WS5 final verification. Checkpoint E and F remain HOLD. No change to accepted A–D, performance thresholds, security/durability contracts or current Adaptive Skill. Owner handles repository publication. Technical consensus is not implementation authorization.

After Phase 2A.6 completion and explicit approval, Tier 1B language support and then Phase 3 Native Locate follow the agreed roadmap. L2 is a preferred research direction at the Native Locate boundary, not a mandate that it ship with Phase 3. Future broader Cognitive Harness and L3 host integration require separate capability, privacy and architecture review. No repository changes, new Skill changes, paid calls, host configuration changes, new production System One integration or experiments are authorized by this archive. Preserve System One SAFETY_STOP.

## 9. Consensus and open decisions

Agreed: move repetitive Judgment formulation to tools where feasible; passive-first state; bounded provenance-aware context; templates with dynamic candidates where appropriate; dual Silence Gate; conditional L2 on JEV-owned Native Locate; non-destructive bounded progressive disclosure; optimized deterministic comparator; empirical measurement and no unsupported savings claims; no current roadmap change.

Open: exact ledger schema and ingestion capability, task/revision linkage, privacy/retention and budget implementation, eligibility signal quality/calibration, template inventory and evaluation, shortlist generation/coverage, admission policy, advisory output contract, host integration capability, experimental budgets and acceptance criteria. These must be revisited at the appropriate phase with separate Owner approval. The compact index bounding, stale-state and telemetry distinctions in this record are reviewer refinements, not verified implementations or claims of Carbon's explicit approval of each detail.

**Correctness → Consistency → Performance → Scalability.**
