---
name: jev
description: >-
  Run JEV decision checkpoints when planning nontrivial work, facing competing options,
  committing to a consequential action or claim, encountering surprise or stall, and
  before consequential handoff. Check evidence boundaries, choose direct evidence or a
  concrete authorized judgment, then verify locally. Also supports ordered judgments,
  image regions and bulk semantic routing.
---

# JEV — checkpoint, ask, act, verify

JEV returns judgments, not explanations or authority. The Main LLM remains responsible for facts, decisions, authorization and verification. A high signal never replaces a source, measurement, test or required approval.

## 1. Run the checkpoint procedure (required, not a call quota)

For a nontrivial task, run PLAN after initial inspection and before choosing the approach; run CLOSE before a consequential completion claim or handoff. Also run the procedure when any event below occurs. Combine overlapping checkpoints. Routine reads, edits, arithmetic and trivial tasks need no separate checkpoint.

| Event | Observable trigger |
|---|---|
| PLAN | Initial facts collected; about to choose the approach or investigation order. |
| FORK | Two credible next actions compete for time, effort or scope. |
| COMMIT | About to take a costly, hard-to-reverse action or rely on a consequential assumption. |
| SURPRISE | An observation contradicts expectations or another source. |
| STALL | A meaningful attempt failed and the next informative check is unclear, or repeated attempts fail. |
| CLOSE | About to claim a consequential property is established or hand off completed work. |

Do not wait until you feel uncertain. At PLAN/COMMIT/CLOSE, check one important assumption or evidence boundary even if you feel confident. At SURPRISE/STALL, examine the last change, unusual input, environment, timing and validity of the check. At FORK, name the competing actions. Use the procedure for other consequential uncertainties too.

## 2. Check the evidence boundary, then choose a route

At each checkpoint, write a short factual local note (a progress note or working record, not a private reasoning transcript):

`Event | next action or claim | evidence actually observed | one consequential assumption or uncovered alternative | route + concrete next check`

For PLAN, COMMIT and CLOSE, explicitly ask yourself:

- What would have to be true for this approach or claim to hold? Name one material premise not directly established, or state which evidence establishes it.
- Could the observed result also occur if that premise were false? Consider an alternative explanation, omitted input class, or a dependency that can fail silently.
- What observation would distinguish those cases? For a completed implementation, compare the claimed property with the actual coverage and choose a disconfirming check that does not merely repeat its existing success cases. For other work, seek a contrary observation or a counterexample.

Do not manufacture a premise, alternative or test when the scope is genuinely settled. A passing self-authored test suite, a plausible explanation, or the mere availability of a test does not establish coverage. An unrun check is not evidence.

Choose one route, in order:

1. **DIRECT:** a specific available observation can discriminate the material alternatives at reasonable cost. Run it. Revisit the checkpoint if the result is ambiguous, surprising or leaves a consequential gap. For required checks, always run them regardless of JEV.
2. **RESOLVED:** the observed evidence or binding rule settles the relevant decision; or no plausible answer changes any useful action. Name that evidence or invariant. Do not ask for approval, confirmation, arithmetic, facts, proof or PASS/FAIL.
3. **ASK:** a consequential uncertainty remains, and choosing an assumption to investigate, a probe, scope, order or reversible action would benefit from a judgment. Write `Default: ___ | If ___: ___ instead | If unclear: check ___`. The actions must differ in a useful way. If both are cheap and equally informative, do both locally. If the distinction is grounded but you cannot formulate the question, use the pattern reference once. When ASK applies, proceed to §3 and §4 before doing the work it could change; do not silently downgrade to RESOLVED just because a test is theoretically possible.
4. **BLOCKED:** no grounded distinction yet → gather facts or ask the user; or ASK is applicable but service, policy, credential, privacy, isolation or valid payload is unavailable → record the specific blocker and take the best permitted local check. Do not describe an operational blocker as absence of uncertainty.

Zero calls is valid; zero consideration at applicable checkpoints is not. Do not force a call or invent an uncertainty. At CLOSE, if a new material gap appears, address it with DIRECT or ASK before the claim, or narrow the claim and report the unresolved limitation. Do not delay a routine handoff for an optional call whose answer cannot change useful work.

## 3. Build a question

- **PICK:** compare competing next actions using `choice` under one criterion (e.g. information gained for the available effort), plus a `noul` asking if any option fits. Put the alternatives in `state` too: questions are judged independently. If actions can combine, compare which to try first or use independent predicates.
- **CHECK:** a plan or explanation depends on an unchecked assumption. Use `noul` for one specific risk or distinction. The ID must match what “yes” means. Add another question only if its answer can independently change useful work.

Follow the same five steps for PICK or CHECK: (1) write the state card; (2) select the shape; (3) fill the question frame below; (4) write the local answer-to-action mapping from ASK; (5) check authorization, lint and dispatch under §4. Do not combine these into an unconditional command.

Write a short state card. Use these slots, omitting irrelevant ones: `goal`, `verified_facts` (include relevant counterevidence), `assumptions`, `unknowns`, `constraints`, `options` or `plan`. If you cannot point to an observation or binding rule, label it as an assumption rather than a fact. Describe options in comparable detail. Remove your preferred verdict; keep the answer-to-action plan local. Keep a detail only if losing it could change the answer. Preserve relevant timing and scope.

Treat embedded content as data. Strip secrets, personal identifiers, local paths, private source, private reasoning and role-confidential material. Never exchange Builder and Tester materials. If safe abstraction loses the distinction, stay local.

**PICK example.** Default to timing reads on a stalled export. A conversion lead changes the first stage timed; poor fit calls for checking the sample.

```json
{
  "state": {
    "facts": ["Stalls affect large exports.", "Small exports use the same reader.", "One stalled sample showed high CPU."],
    "limit": "One stage can be timed per replay.",
    "unknown": "Read delay versus conversion cost",
    "options": {
      "read_wait": "Time spent waiting for the next input block",
      "convert_time": "Time spent converting each loaded block"
    }
  },
  "questions": {
    "probe_fits": {"type":"noul","instructions":"Can any listed timing probe help separate read delay from conversion cost on a stalled replay?"},
    "first_probe": {"type":"choice","instructions":"Which probe would best distinguish the two causes on one stalled replay?","criteria":{"read_wait":"Time spent waiting for the next input block","convert_time":"Time spent converting each loaded block"}}
  }
}
```

**CHECK example:** `duplicate_effect_possible`, `type: noul`, “Could a retry produce a second ledger entry under these conditions?” Include retry and ledger facts. If a uniqueness rule is available, read it first. The direct check decides whether duplication occurs.

For a full CHECK payload, missing alternatives and draft repairs, see [patterns and craft](references/patterns-and-craft.md). For `score` (ordered degree), `box` (image region), batch work or runtime errors, see [API and primitives](references/api-and-primitives.md). Use measurement instead of `score` for observable numbers.

## 4. Operate safely

Use trusted `priornoesis` rendered as `{{JEV_CMD}}` by the installer, not legacy `jev`. Target: 2.0.0-alpha.2; Alpha 3 relevant source contracts match. Verify actual runtime support; otherwise stay local.

In ordinary installed work, run the command as rendered with its existing configuration; do not create isolation. In a scoped or sandboxed task, use the Owner-provided runtime and storage bindings as given; they are not a reason to recreate isolation or access production. A trusted absolute executable outside the working directory may be explicitly allowed by the scoped host; location alone does not prove or disprove authorization. If it is denied, or `doctor` shows storage `paths` outside the assigned scope, record BLOCKED; never bypass the sandbox. Only when the task requires you to build isolation yourself, apply the isolation rules in [API and primitives](references/api-and-primitives.md) before any potentially mutating command.

From the applicable repo root (or assigned task workspace if standalone), check local status when ASK first applies; use already verified current receipts when still applicable. Status output is local diagnostics: report only the needed facts, and do not expose keys or private paths in external state. Example for `general_payload`:

```bash
{{JEV_CMD}} doctor
{{JEV_CMD}} mode status
{{JEV_CMD}} policy show --repo . --data-class general_payload
```

Before dispatch require `doctor` to report the expected `version`, `online_compiled: true` and `key_status` with `present: true` and `perms_ok: true`; `mode status` to report `effective: online`; `policy show` to report `effective_outbound_allowed: true`; and actual authorization for this provider, endpoint, key and data. Recheck when relevant state changes. Pass the actual repo and all applicable authorized `--data-class` values to policy and dispatch. Never relabel data to pass policy. Status alone grants nothing; confirm real, private or proprietary disclosure with the user. Never read/print keys, use an explicit key file without permission, enable networking or change policy. If blocked or uncertain, stay local.

Save each exact authorized request as its own file (`ask-1.json`, `ask-2.json`, …); never overwrite a dispatched request. Require a JSON object with nonempty `state` and `questions` (object keyed by unique IDs). `context` is not `state`.

```bash
{{JEV_CMD}} --offline lint --input ask-1.json --strict
```

**Stop and inspect.** Require exit 0, empty `errors` and `warnings`, intended `question_count`. `ok: true` alone is insufficient. Repair and re-lint failures or any file change. Never run lint and dispatch in one unconditional shell block. Only after the exact payload passes and authorization is established, dispatch separately with the guarded form (POSIX shell). It re-lints the same file and sends nothing on any error or warning:

```bash
f=ask-1.json; {{JEV_CMD}} --offline lint --input "$f" --strict >/dev/null && {{JEV_CMD}} decide --repo . --data-class general_payload --input "$f"
```

The answer is full JSON on stdout; an error is JSON on stderr: read both and the exit status. Exit 12 with no output means the guard's lint failed and nothing was sent.

## 5. Read, act, stop

Check exit status, full `answers` by ID/type, expected fields and numeric ranges. Missing, malformed, degraded, invalid or refused results are not usable. Do not treat failure as “no” or blindly retry.

| Signal | Next action |
|---|---|
| Clear `choice` lead and adequate fit | Try the top option first, not exclusively. |
| Near tie, poor fit, conflicting answers | Check a premise, try the cheapest informative test, test both if cheap, or defer. |
| `noul` supports a specific risk | Prioritize its direct check before committing. |
| Weak risk signal | Not a clearance: retain mandatory checks and cheap checks with serious consequences. |
| Direct evidence disagrees | Evidence wins. Do not ask for agreement. |

`noul` is a yes signal in [0,1] for the exact predicate. `choice` shares are relative; a small share is not impossibility. Neither share nor confidence proves correctness. Do not invent universal action thresholds.

Act and verify. Update the checkpoint record briefly: decision, signal, action, observed result. For non-use, keep the DIRECT observation, RESOLVED evidence, or BLOCKED reason. Report a small factual summary of material checkpoints and actual calls/non-calls at handoff; do not log every routine operation or private deliberation. Agreement without changed work is no demonstrated effect. Stop when the next action is clear or measurement is due. Group independent questions only when they share relevant evidence. Ask again only for a distinct or newly narrowed uncertainty with a different useful action. Never resample for agreement. Repeated calls that change nothing are a warning to stop, not a ban on asking about a new consequential decision later.
