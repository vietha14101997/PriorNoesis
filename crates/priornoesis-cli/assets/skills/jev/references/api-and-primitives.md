# JEV API, Primitives & Native CLI Reference

Technical specification for `{{JEV_CMD}}` (`jev` / `priornoesis-offline`) and the two supported JEV providers:
**OpenRouter Decisions API** and **TypeSafe System One API**.

## 1. Providers, Endpoints & Limits

| Provider | Decision Endpoint | Verify Endpoint | Default Pinned Model |
|---|---|---|---|
| `openrouter` | `POST https://openrouter.ai/api/alpha/decisions` | `GET https://openrouter.ai/api/v1/auth/key` | `typesafe/jev-1.14` |
| `typesafe` | `POST https://api.typesafe.ai/v1/systemone` | `GET https://api.typesafe.ai/v1/models` | `jev-1.14.0` |

- **Authentication:** Private API key stored in `~/.config/jev/api_key` (`0600`) via `{{JEV_CMD}} key set --stdin` (never read or print the key contents).
- **Zero-network safety:** `priornoesis-offline` omits HTTP transport entirely (`POLICY_BLOCKED`, exit `14` on network commands) while retaining `priornoesis lint` and local pipelines. `--offline` enforces zero network calls on `jev`.

## 2. Native CLI Commands

```bash
{{JEV_CMD}} key status [--json]
{{JEV_CMD}} key set --stdin [--provider openrouter|typesafe]
{{JEV_CMD}} policy show [--repo .]
{{JEV_CMD}} policy set --default online|offline [--ceiling online|offline] [--no-repo-exceptions]
{{JEV_CMD}} lint [--input questions.json] [--strict]
{{JEV_CMD}} verify
{{JEV_CMD}} decide [--input payload.json] [--repo .] [--data-class <class>] [--long-context] [--compact]
{{JEV_CMD}} batch --input items.jsonl [--questions questions.json] [--model <id>] [--output results.jsonl] [--workers 8] [--repo .] [--fail-on-error] [--compact]
```

Exit codes: `0` (`OK`), `2` (`KEY_MISSING`), `10` (`KEY_UNAVAILABLE`), `11` (`RATE_LIMITED`), `12` (`BAD_REQUEST`), `13` (`TRANSIENT_ERROR`), `14` (`POLICY_BLOCKED`).

## 3. Primitives & Validation Rules

- **`noul`**: `{"type": "noul", "instructions": ..., "criteria": {"true": ..., "false": ...} (optional)}` -> `{"type": "noul", "noul": float}`.
- **`choice`**: `{"type": "choice", "instructions": ..., "criteria": {"opt_key": "description", ...}}` -> `{"type": "choice", "choice": str, "probabilities": {...}, "confidence": float}` (`picked` must belong to `criteria`).
- **`score`**: `{"type": "score", "instructions": ..., "criteria": ["level 0", "level 1", ...]}` -> `{"type": "score", "score": float, "legend": {...}, "probabilities": {...}, "confidence": float}` (`score` bounded to `criteria` range).
- **`box`**: `{"type": "box", "instructions": ...}` -> bounding coordinates + confidence.
- **`question_id`**: Must match `^[A-Za-z0-9_-]{1,64}$`.
