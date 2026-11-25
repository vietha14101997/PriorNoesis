# Contract: Judgment API (`jev-judgment` & `jev-client`)

- **Tham chiếu:** Blueprint §6.1, `jev_client.py:41-107`, `886-1267`, ADR-005, ADR-006.

## 1. Providers & Endpoints

| Provider | Base URL | Decide Path | Verify Path | Default Model |
|---|---|---|---|---|
| `openrouter` | `https://openrouter.ai` | `/api/alpha/decisions` | `/api/v1/auth/key` | `typesafe/jev-1.14` |
| `typesafe` | `https://api.typesafe.ai` | `/v1/systemone` | `/v1/models` | `jev-1.14.0` |

- TypeSafe headers đặc biệt: `TypeSafe-Danger-Zone-Images: true` (khi có image/`box`), `TypeSafe-Danger-Zone-Long-Context: true` (khi `--long-context` hoặc `JEV_LONG_CONTEXT=1`).

## 2. Primitives, Fail-Closed Readers & Request-Aware Validator (`jev-judgment`)

- **4 Primitives:** `noul` (`[0.0, 1.0]`), `choice` (`choice` + `probabilities`), `score` (`score` + `confidence` + `probabilities`), `box` (`top <= bottom`, `left <= right` trong `[0.0, 1.0]`).
- **`noul_band(prob, low=0.30, high=0.70)`:** `>= high` -> `yes`; `<= low` -> `no`; khoảng giữa, `None`, `NaN`, `Inf`, ngoài `[0, 1]` -> `unsure`.
- **Request-Aware Validator (v2.0 fix):**
  - `read_choice`: `picked` bắt buộc nằm trong tập keys của `questions[qid].criteria` gốc; sai lệch -> `None` (fail-closed).
  - `read_score`: `score` bắt buộc nằm trong miền min/max của thang `criteria` gốc; ngoài miền -> `None`.
- **Strict Linter (`ValidationMode::Strict | Warn | Off`):** Phát hiện ID sai regex `^[A-Za-z0-9_-]{1,64}$`, câu hỏi ghép (`_is_compound_question`), catch-all keys, opaque options, gymnastics.

## 3. Retry, Circuit Breaker, Budget State Machine & Cache (`jev-client`)

- **Retry:** `max_retries = 2`, backoff `2^attempt` giây (`1s`, `2s`), tôn trọng `Retry-After` tối đa `15.0s`.
- **Circuit Breaker:** Kích hoạt khi HTTP `401/402/403` hoặc `429` có marker cạn quota/credit (`insufficient`, `credit`, `quota`, `limit exceeded`, `spending limit`, `expired`, `revoked`). TTL mặc định `900s` trong `cache.sqlite`. Tự xóa khi `verify` thành công hoặc file key thay đổi `mtime`/`size`.
- **Atomic Budget Reservation (`i64` nano-USD):** 5 trạng thái `RESERVED -> IN_FLIGHT -> SETTLED | UNKNOWN`, `RESERVED -> RELEASED`, `UNKNOWN -> SETTLED`. Hết TTL chỉ hoàn trả `RESERVED`; `IN_FLIGHT` chuyển `UNKNOWN` và giữ dự phòng. Settlement idempotent; retry có tính phí hạch toán đủ.
- **Policy-Before-Cache:** Bắt buộc chạy `evaluate_outbound_policy()` trước khi tra `jev_response_cache`. Cache key = `blake3(canonical_json(provider, endpoint, model_revision, protocol_version, validator_version, canonical_request, policy_scope))`. Chỉ cache response đã qua validator.
