# Contract: Code Navigation & Impact Analysis (`jev-locate`)

- **Tham chiếu:** Blueprint §6.2, `locate.py`, ADR-001, ADR-008.

## 1. CLI Defaults & Progressive Disclosure

- Defaults: `--top 6`, `--wide-limit 40`, `--deep-limit 10`, `--threshold 0.32`, `--workers 8`, `--detail compact`.
- `jev locate expand <result_id> --section impact|callers|deps|tests|peers|memory|full`: TTL `24h` trong `cache.sqlite`, tự kiểm tra `STALE_RESULT` (branch, HEAD, dirty_sig, file mtimes).

## 2. Pipeline Stage 0–3 & Relevance Formula

- **Stage 0:** Kiểm tra `manifest.json` + dirty files; sync incremental qua `jev-graph` nếu cần.
- **Stage 1:** Inverted posting list + BM25/IDF + live dirty files + community centrality bonus (`wide_limit = 40`).
- **Stage 2A/2B:** Pass-1 RRF + dirty boost -> `deep_limit = 10`. Adaptive Shortlist Expansion nếu `any_candidate_relevant < 0.15` hoặc không có candidate đạt ngưỡng.
- **Relevance Formula:** `R = 0.50 * P(implements_goal) + 0.30 * P(must_read) + 0.20 * (1 - P(unrelated_noise))`. Có custom `--check`: `0.60 * R + 0.40 * custom_signal + explicit_filename_tiebreak (0.04)`. Loại `unrelated_noise`, fallback tối đa 2 non-noise nếu không đạt `0.32`.
- **Stage 3:** 1-hop CSR traversal `O(deg)` trên `GraphIndexView`, join `jev-memory`, và gắn **Per-File Capability Metadata** (`language`, `analysis_tier`, `parse_status`, `symbol_resolution`, `call_graph`, `unresolved_references`).
