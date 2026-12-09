# Patterns & Craft: Decomposition & Composition Recipes

Companion to `SKILL.md` for designing clean, de-contextualized JEV questions executed via `{{JEV_CMD}} lint`, `{{JEV_CMD}} decide`, and `{{JEV_CMD}} batch`.

## 1. De-contextualizing Project Logic (System 2 -> System 1 Compilation)

1. **Inspect once in System 2:** Read the relevant code/docs/schema to extract surface-level conditions.
2. **Precompute deterministic facts in code:** Parse timestamps, diffs, file imports, regex spans, numeric deltas, and exact DB flags deterministically.
3. **Send JEV only minimal `state` + zero-context observable questions:** Every question must be answerable from `state` alone without internal jargon.

## 2. Four Core Composition Patterns

1. **Rule Checklist (`K` violation `noul`s) -> `max()` gate, NEVER `mean()`:** Frame each check so `true` = violates rule `i`; escalate if `max(p_i) >= threshold`.
2. **Subtle Boundary -> Multi-Angle `mean()` + Inverted Control:** Pair 2–3 complementary `noul`s with 1 inverted control (`1.0 - p_inv`) in one request.
3. **Value Extraction -> Deterministic Candidate Extraction + JEV `choice`:** Extract candidate spans deterministically, then let JEV pick via descriptive `choice` keys + companion fit `noul`.
4. **Large Catalog -> 2-Pass Skim & Verify:** Pass 1 skims compact summaries; Pass 2 verifies top candidates with focused excerpts and per-candidate `fits_<id>` `noul`s.

## 3. Non-Negotiable Craft & Safety

- Lint every schema locally first: `{{JEV_CMD}} lint --input questions.json --strict`.
- Never treat JEV refusal, timeout, or `KEY_UNAVAILABLE` as semantic `"no"`; handle fail-closed.
- Confirm outbound policy (`{{JEV_CMD}} policy show`) and user authorization before transmitting private or proprietary code/data.
