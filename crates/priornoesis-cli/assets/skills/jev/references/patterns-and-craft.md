# Patterns and craft

Use this reference only if the main skill does not give you a grounded question or you need a worked transformation. Apply its authorization, strict lint and stop rules to every example.

## When options or risks are not obvious

After a surprise or stall, consider the last change, unusual or missing input, version/settings/permissions, timing or order, a faulty test or measurement, and a previously unchecked assumption. For a fork, compare the smallest useful reversible check, obtaining another fact, and the full action. For a commit, look for an untested edge case, an unsupported causal claim or an irreversible consequence. These are prompts for local reasoning, not reasons to call JEV automatically. If no credible distinction remains, inspect or ask the user.


## Evidence-boundary drill (PLAN, COMMIT, CLOSE)

- A document search found no occurrence of a phrase. Claiming the requirement is absent needs more than that query: check synonyms, scope and whether scanned text was searchable. If one direct inspection settles it, use DIRECT. If several costly inspections compete and the ordering matters, use PICK to prioritize an informative one.
- A workflow succeeds in a demonstration. A success result may also be possible when the fallback path bypasses the intended operation. Check an observable effect at the intended boundary or a negative control. If the best probe is unclear and the choice matters, use CHECK for the specific unverified premise or PICK for grounded probes. Never ask JEV to certify the workflow.

Local notes record only the observable decision, evidence boundary, route and next action. Example: `CLOSE | claim all pages searchable | text query found matches on sampled pages | scanned pages untested | DIRECT: inspect one known scanned page and test its text layer`. When the check is inexpensive and discriminating, no call is needed. If evidence cannot establish the claim, narrow it. Do not ask generic "is anything missing?" questions.

## Repair a draft in four moves

1. Cross out “good”, “correct”, “best overall” or “everything”. Underline the first action still open.
2. Name two plausible explanations or one unmet prerequisite. Write what would be different if each held. Find the cheapest observation that separates them.
3. Read anything directly available. Remove endorsements, retain contrary facts, and replace names with functional roles. If swapping option labels changes which sounds credible, rewrite both using the same detail and criterion.
4. Select a predicate or a comparison. Say what to check for a different answer before spending a call.

| Draft | What to do |
|---|---|
| Is my implementation correct? | If the contract specifies an exact output for this input, compare it. Skip. |
| Should I use the obviously safer queue? | Check the documented delivery guarantee first. If duplicates are possible, remove “safer” and test the remaining risk below. |
| Is this architecture good? | Choose which prototype gets the single load-test slot. Compare a shared queue against separate queues for isolating slow consumers under the same load. Check whether either can expose the failure. Verify isolation with a slow consumer. |
| What should I do next? | Identify the expensive fork. For a failed experiment with two plausible causes, compare controls that change one variable each. If no cause is grounded, read the failure record first. |
| Find all problems | List required checks locally. If one additional check fits, ask which missing observation could discriminate a specific uncovered hazard. No optional choice or meaningful order difference means skip. |

**Valid but unhelpful.** “Is the workflow good?” fits a yes/no slot yet gives no criterion or next step. “I would feel reassured” is a weak alternative. “Either way I run the same required comparison now” is a false choice. “I would trace the writer before the reader because only one trace fits today” changes the work.

## One risk

A worker retries after losing a receipt. Default to tracing delivery. If duplicate effects are plausible, prioritize a replay with the same operation identifier. If uncertain, inspect the persistence boundary. A weak signal cannot clear the risk.

```json
{"state":{"facts":["The worker can stop after writing a ledger entry but before acknowledging delivery.","A retry reuses the operation identifier."],"unknown":"Whether the ledger enforces uniqueness","assumption":"A retry can reach a different worker"},"questions":{"duplicate_effect_possible":{"type":"noul","instructions":"Could a retry produce a second ledger entry under these conditions?"}}}
```

If the uniqueness rule is accessible, **read it first**. This example applies when it is unavailable and the order of costly probes matters. One question suffices. An optional `criteria` object may describe `true` and `false`. A low value means weak support for the written predicate. Read the prose before interpreting a negatively worded ID.

## Compare under one constraint

A researcher has one follow-up session. Baseline is to repeat the original instructions. A wording effect suggests a different first control. Keep procedure and population constant.

```json
{"state":{"facts":["Two groups interpreted the same survey item differently.","One group used a translation."],"unknown":"Translation effect versus group composition","limit":"One group can be retested.","options":{"repeat_original":"Repeat the prior wording with the same respondents","alternate_wording":"Use a second translation with the same respondents"}},"questions":{"control_fits":{"type":"noul","instructions":"Can any listed control help isolate a wording effect within the available group?"},"control":{"type":"choice","instructions":"Which control gives stronger evidence about translation effects within one group?","criteria":{"repeat_original":"Repeat the prior wording with the same respondents","alternate_wording":"Use a second translation with the same respondents"}}}}
```

Check comprehension and possible repeat exposure before interpreting a difference. If the same retest is mandated regardless, skip. Builder work can compare prototypes. Independent verification can compare negative controls using only evidence available to that role. Planning can compare which dependency to investigate first when delay changes the schedule.

## Shape and operational checks

- Use unique ASCII IDs matching `^[A-Za-z0-9_-]{1,64}$`. Write the full question in `instructions`. A label alone is insufficient.
- `questions` is an object, never a list. `choice.criteria` is a map of descriptive keys to comparable descriptions. Use 2–255 real alternatives. An `options` list is invalid. Keep one criterion per question and a relevant fit predicate for each ranking. Test whether “yes” could mean two independent things. Split only if both answers change actions.
- Lint accepts a bare question map and a wrapped request. It can miss absent `state`. Use the full wrapper for both lint and dispatch. `context` cannot replace `state`. A warning with `ok` true still fails strict lint.
- Exit 2 at key check indicates missing credentials. Decision errors include 10 unavailable key, 11 rate limit, 12 bad request, 13 transient error and 14 policy block. Stay local. Report sanitized status only. Avoid live credential checks unless specifically needed and authorized. The main skill governs all outbound permission checks. Do not use an exit code alone to treat a degraded answer as valid.
- Reject `_jev_validation.degraded`, `invalid_answer` and `refusal` for the affected decision even on exit 0. For comparisons require usable per-option values, finite and in [0,1]. A near tie such as 0.46 versus 0.45 gives little basis to prefer one. Check whether either option fits. Do not treat incomplete distributions as certainty.
