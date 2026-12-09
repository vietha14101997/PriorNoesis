---
name: locate
description: Pinpoint primary source files, 1-hop AST callers/deps, communities, and unit tests via native `priornoesis locate`
---

# Workflow: locate

Follow the `locate` skill (`{{SKILL_ROOT}}/locate/SKILL.md`):

1. **Adaptive Tool Selection:**
   - `SKIP` if current context is already sufficient.
   - `DIRECT` (`grep`/`glob`/`read`) if an exact path, symbol, or literal is known or exhaustive search is needed.
   - `LOCATE` when structural discovery or semantic navigation improves the next action:
     ```bash
     {{JEV_CMD}} locate \
       --repo . \
       --goal "<observable runtime behavior>" \
       --terms "<comma-separated seed terms>"
     ```
     (Default `--detail compact`; pass `--detail impact` when planning edits, or `--no-jev` / `--offline` if offline or key-unavailable.)
   - `EXPAND` when additional local context is needed after Locate:
     ```bash
     {{JEV_CMD}} locate expand <result_id> --repo . --section impact
     ```
2. Read sufficient current source and surrounding dependencies before editing.

<!-- jev-suite-managed -->
