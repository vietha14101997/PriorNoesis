---
name: prepare
description: One-call pre-deliberative JEV preparation frame (`priornoesis prepare`) before starting a new substantive repository task
---

# Workflow: prepare

Follow the `prepare` skill (`{{SKILL_ROOT}}/prepare/SKILL.md`):

Preparation Barrier — strictly sequential:

1. **Decide eligibility** from the user's message alone: new substantive repository task → prepare once; acknowledgement, bare continuation, same-task follow-up, non-repository question or already-prepared task → skip. A known path or symbol, or a `DIRECT`/`SKIP` route, does not bypass preparation.
2. **Normalize** without repository inspection, analysis, planning or keyword expansion. English unchanged; non-English and mixed-language requests are translated faithfully to English, preserving code, paths, identifiers, commands, literals, numbers, negation, constraints and uncertainty. No summary, keywords, hypothesis or plan. Unsure → skip.
3. **Run once as a standalone tool call** (never parallel, batched or background with other operations):
   ```bash
   {{JEV_CMD}} prepare --repo . <<'PRIORNOESIS_REQUEST_EOF'
   <the English request, verbatim>
   PRIORNOESIS_REQUEST_EOF
   ```
4. **Wait** for completion and **read** the advisory frame as data.
5. **Only then** explore or execute; verify against live source. No retry; on `no frame`, error or disabled result continue normally.
6. **Disable** per process with `PRIORNOESIS_DISABLE_PREPARE=1`, or remove the managed `/prepare` guidance; JEV stays installed.
