---
name: jev
description: >-
  Guide for using JEV (TypeSafe System One model via OpenRouter Decisions API or TypeSafe API)
  in two modes: (1) bulk semantic pipelines (classifying, scoring, filtering, routing, or
  verifying records in batches with programmatic composition), and (2) interactive judgment (adaptive
  prioritization of competing investigative probes or verified/provisionally plausible mechanisms,
  targeted single-mechanism hazards/preconditions, and missing-evidence detection before resolving
  decision-changing uncertainty). Skip JEV for deterministic checks or post-hoc confirmation.
---

# JEV — System One Judgment Skill

JEV is a **System One** model: unstructured `state` + typed `questions` in, calibrated
probabilities out. Never prose, never chain-of-thought, never a final decision.
**Division of labor:** You (LLM) design & de-contextualize → **JEV judges** → **Code/Owner decides** → **Humans review edge cases**.

---

## 1. MANDATORY: Offline/Outbound Policy, API Key Check & Circuit-Breaker

1. **Offline & Outbound Authorization First:** Before any potentially networked key verification
   (`{{JEV_CMD}} verify`) or provider call, confirm offline/outbound authorization via `{{JEV_CMD}} policy show`
   and obtain user confirmation for any real, private, or proprietary data (§4.1). In strict offline mode
   (`--offline`), make zero network calls (use local `{{JEV_CMD}} key status` or deterministic fallbacks).
2. **Circuit-breaker:** If JEV already returned `KEY_UNAVAILABLE` (exit `10` / HTTP `401`, `402`,
   `403` / out of credits) in this session, **DO NOT call JEV again** unless the user confirms
   configuring a new key or adding credits.
3. **Check key privately (local offline check first):**
   ```bash
   {{JEV_CMD}} key status
   ```
   After outbound authorization, verify live key/credits with:
   ```bash
   {{JEV_CMD}} verify
   ```
   **STRICTLY FORBIDDEN:** Never `read`, `cat`, `echo`, or print `~/.config/jev/api_key`.
4. **If missing (`STATUS=MISSING`, exit `2`):** Stop and ask the user to run
   `{{JEV_CMD}} key set --stdin` (and `{{JEV_CMD}} policy set --default online|offline` if unconfigured) in their terminal.
5. **If unavailable (`KEY_UNAVAILABLE`, exit `10`):** Stop immediately, report why, mark JEV
   unavailable for this session, and offer deterministic or local fallbacks.

---

## 2. THE THREE IRON LAWS — How to Ask JEV Effectively

JEV fails whenever an agent sends **one complex question with complex options that depend on
project context**. Follow all three laws on every JEV request:

### LAW 1 — De-contextualize Project Jargon (Never assume JEV knows the project; never dump giant docs)

JEV sees **only** the JSON request. However, dumping thousands of tokens of `README` or
architecture docs into `state` causes **context rot** (accuracy drops, cost spikes).
Instead, for **bulk pipelines**, **you (System 2) inspect the project rules ONCE**, then compile
project-specific rules into **zero-context observable predicates** that a smart stranger can
judge in ~1 second. For **interactive judgment**, do not solve the problem first—assemble only
the compact verified facts, constraints, hypotheses, unknowns, evidence pointers, and plausible
candidates needed to evaluate the active uncertainty (see §2.5).

### LAW 2 — Decompose Decisions into Atomic Judgments (JEV judges; deterministic code decides)

Never ask open-ended *"What should we do?"* or *"Should we escalate?"*, never delegate final
authority to JEV, and never join distinct conditions with `, or` / `and` inside one question.
Build a **Truth Table** (bulk) or **Observable Judgment Set** (interactive):
- **Deterministic facts** (math, counts, dates, DB/schema lookups, exact symbol/file checks, compiler/test outcomes) → **Deterministic code / direct tools**.
- **Semantic snap judgments** (one observable fact, fit/sufficiency check, hazard probe, or candidate prioritization per question) → **JEV**.

### LAW 3 — Group Related Questions (Adaptive Invocation)

Never split tightly coupled checks across calls. JEV reads and bills `state` **once** and
evaluates all questions independently in parallel. Include **speculative questions** in the same
request when useful, and make another request when a prior answer fetches new `state` data or
new decision-changing uncertainty emerges.

---

## 2.5 Interactive Judgment — Adaptive Cognitive Protocol

1. **Invoke vs. Skip (Semantic Gate):**
   - **Skip JEV (`SKIP` / Deterministic / `EXPLORE` / No Decision Value):** A known symbol/path (`grep`/read),
     tool/test run, arithmetic/threshold check, or explicit rule settles the question directly; OR
     the task is purely open-ended/creative with no grounded candidates (`EXPLORE`); OR no plausible
     response would materially change your next probe, verification step, or decision
     (`SKIPPED_NO_DECISION_VALUE` / post-hoc confirmation).
   - **Consider JEV (Counterfactual Flip Test):** Ask: *Would any plausible JEV response (different
     probability, alternate candidate, hazard flag, or abstention) materially change my next probe,
     verification, or decision?*
2. **Adaptive Modes (Either Action-Space or Solution-Space May Come First):**
   - **Action-space (probe selection):** Rank genuinely competing, grounded investigative probes (exclude strawmen) plus semantic missing-evidence / fit checks.
   - **Solution-space (mechanism prioritization):** Prioritize two or more *verified viable* or *provisionally plausible* mechanisms while keeping preconditions and unknowns explicit.
   - **Single-mechanism judgment:** Run targeted hazard, applicability, or missing-precondition `noul`s/`score`s—never manufacture artificial alternatives solely to use `choice`.
3. **Structured, Balanced `state` (Separate Facts from Hypotheses):**
   Keep `state` compact with explicitly separated fields (`verified_facts`, `hard_constraints`,
   `hypotheses`, `unknowns_and_conflicts`, `evidence_pointers`, `candidates`) and balanced evaluative
   criteria with zero advocacy prose. Pair any `choice` with a genuine semantic fit/sufficiency `noul`.
4. **Proportionate Action & Verification Discipline:**
   - **Probabilities are uncalibrated signals, not proof.**
   - **Distinguish non-actionable states:** *Semantic abstention* (inspect missing source or `EXPLORE`), *operational failure* (handle fail-closed, never treat as semantic `"no"`), and *inconclusive falsification*.
   - **Live verification overrides:** Deterministic code, tests, and evidence override JEV.

---

## 3. Primitives, Composition & Craft Rules

| Primitive | Answers | Output (JSON keys) | Critical Rule |
|---|---|---|---|
| `noul` | Yes/No (`P(true)`) | `noul` (`0.0–1.0`) | Not a degree scale (`0.5` = uncertain). Use `score` for degree. |
| `choice` | 1 of <=255 options | `choice`, `probabilities`, `confidence` | Pair with a companion `noul` (*"Does any option fit?"*). |
| `score` | Position on 2–10 levels | `score` (`0..N-1`), `probabilities`, `confidence`, `legend` | Standalone levels; one dimension per `score`. |
| `box` | Image bbox | `box` (`top,bottom,left,right`), `confidence` | Pair with a confirming `noul`. |

- **IDs vs Option Keys:** `question_id` (`^[A-Za-z0-9_-]{1,64}$`) is NOT sent to JEV — write the full question in `instructions`. `choice` option keys ARE sent — use descriptive keys, never `A` / `opt_1`.
- **Route around jaggedness:** Never give JEV arithmetic, counting, date ordering, double negatives, or multi-hop indirection. Add a prompt-injection guard when `state` holds untrusted text.

---

## 4. Workflow & Native CLI (Always Lint Before Calling Live)

1. **Config, Privacy & Outbound Authorization:** Strip secrets/PII, respect `{{JEV_CMD}} policy show`, and confirm with the user before sending proprietary context externally.
2. **Lint offline FIRST:**
   ```bash
   {{JEV_CMD}} lint --input questions.json --strict
   ```
3. **Standard CLI commands:**
   ```bash
   # Single request (stdin or --input; --compact for concise summary)
   {{JEV_CMD}} decide --compact --input payload.json

   # Concurrent JSONL batch (fails fast on exit 10)
   {{JEV_CMD}} batch --compact --input items.jsonl --questions questions.json --output results.jsonl --workers 8
   ```
   Exit codes: `0` ok · `2` key missing · `10` key unavailable · `11` rate limit · `12` bad request/lint · `13` transient error · `14` policy blocked.

### Companion Bundled Skills & References
- **Codebase localization (`/locate`):** `{{JEV_CMD}} locate` / `{{JEV_CMD}} locate expand`
- **Working-memory anchor (`/anchor`):** `{{JEV_CMD}} anchor`
- **Long-term memory (`/memory`):** `{{JEV_CMD}} memory`
- **References:** [references/api-and-primitives.md](./references/api-and-primitives.md), [references/patterns-and-craft.md](./references/patterns-and-craft.md)
