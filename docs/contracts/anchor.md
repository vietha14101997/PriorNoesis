# Contract: Working Memory & Adaptive Context Meter (`jev-anchor`)

- **Tham chiếu:** Blueprint §6.4, `anchor.py`, ADR-002, ADR-007.

## 1. Anchor Capsule Contract

- **5 Slots:** `user_constraints`, `pinned_locations` (hỗ trợ Symbol-Anchored Pins), `dead_ends`, `completed_evicted` (<= 160 chars/mục), `next_atomic_steps`.
- **Giới hạn & Hết hạn:** Tổng capsule rendered <= `2,200` ký tự (~550 token ước lượng); `AUTO_EXPIRE_SECONDS = 18 * 3600`.
- **Deterministic Pre-Save Pin Check:** Kiểm tra file tồn tại, symbol hợp lệ, line hợp lệ trước khi lưu `save`/`quick-save`.
- **JEV Quality-Audit Thresholds (`anchor save`):** `concrete_anchors >= 0.35`, `resumable_handoff >= 0.35`, `concise_eviction >= 0.30`. Refusal hoặc response thiếu -> fail-closed (trừ khi `--force`).

## 2. 4-Tier Adaptive Context Meter & Auto-Shadow

1. Host-reported usage + context window (`PLANNER_RESPONSE` / payload).
2. Configured model/host context window.
3. Transcript delta bytes với nhãn độ tin cậy.
4. Khi không rõ window: **không fallback đoán mò 200k–500k**; nhắc theo milestone / số tool call / tiến độ.

- Early nudge ~72% window; High-water nudge ~84% window; cooldown `90s` chống bắn đúp `PreInvocation` + `PostToolUse`.
- **Auto-Shadow (`Best-Effort Ephemeral` trong `cache.sqlite`):** Theo dõi top 5 file đọc/sửa tách theo sub-repo branch; dừng khôi phục an toàn khi mơ hồ giữa nhiều child repo (`ambiguous=True`).
