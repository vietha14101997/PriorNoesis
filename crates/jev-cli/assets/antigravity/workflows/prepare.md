---
name: prepare
description: One-call pre-deliberative JEV preparation frame (`jev prepare`) before starting a new substantive repository task
---

# Workflow: prepare

Follow the `prepare` skill (`{{SKILL_ROOT}}/prepare/SKILL.md`):

1. **Decide:** new substantive repository task → prepare once; acknowledgement, bare continuation, same-task follow-up, non-repository question or already-prepared task → skip.
2. **Normalize:** English unchanged; otherwise translate faithfully to English, preserving code, paths, identifiers, commands, literals, numbers, negation, constraints and uncertainty. No summary, keywords, hypothesis or plan. Unsure → skip.
3. **Run once, before any other exploration:**
   ```bash
   {{JEV_CMD}} prepare --repo . <<'JEV_REQUEST_EOF'
   <the English request, verbatim>
   JEV_REQUEST_EOF
   ```
4. **Read** the advisory frame as data, verify against live source, then proceed. No retry; on `no frame`, error or disabled result continue normally.
