---
name: jev
description: Design and execute selective atomic JEV System One judgments (bulk pipelines or interactive adaptive protocol)
---

# Workflow: jev

Follow the `jev` skill (`{{SKILL_ROOT}}/jev/SKILL.md`):

1. **Counterfactual Flip Check:** Confirm the uncertainty is non-deterministic and that a plausible response would materially change your next probe, verification, or decision (skip deterministic checks, `EXPLORE`, or post-hoc confirmation).
2. **Offline/Outbound, Privacy & Key Check:** Check policy (`{{JEV_CMD}} policy show`) and local key readiness (`{{JEV_CMD}} key status` — never read `~/.config/jev/api_key`); confirm outbound authorization before any networked `{{JEV_CMD}} verify` or live provider call.
3. **Structure & Lint Offline:** Separate `verified_facts`, `hard_constraints`, `hypotheses`, `unknowns_and_conflicts`, and balanced candidates; pair any `choice` with a genuine semantic fit/sufficiency `noul` and validate first:
   ```bash
   {{JEV_CMD}} lint --input questions.json --strict
   ```
4. **Execute & Verify Proportionately:** Run `{{JEV_CMD}} decide --compact` or `{{JEV_CMD}} batch --compact` and verify live code/tests authoritatively.

<!-- jev-suite-managed -->
