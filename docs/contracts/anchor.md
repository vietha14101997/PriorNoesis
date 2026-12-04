# Contract: Working Memory & Adaptive Context Meter (`jev-anchor`)

- **Tham chiếu:** Blueprint §6.4, `anchor.py`, ADR-002, ADR-007.

## 1. Anchor Capsule Contract

- **5 Slots:** `user_constraints`, `pinned_locations` (hỗ trợ Symbol-Anchored Pins), `dead_ends`, `completed_evicted` (<= 160 chars/mục), `next_atomic_steps`.
- **Non-Authoritative Framing, Boundary Access & Atomic Handoff (`ANCHOR-02A/B-R1-FIX`):** Render tiêu đề lịch sử non-authoritative từ `AnchorCapsule` có cấu trúc (mặc định `--next` bỏ trống là `Next action: unspecified`); scope khóa theo `AnchorScopeV2` (`framed_blake3_hex`: `SessionPrivate`, `ManualUnbound`, `TargetedHandoff`, `LegacyUnresolved`), kiểm tra đầy đủ cột danh tính trước khi ghi (`ScopeCollision` fail-closed), tắt auto-broadcast mặc định. `list` (bao gồm `--all`, `--json`) và `show --id` đồng nhất kiểm tra đầy đủ repository/worktree/branch/session/task/role (`--include-legacy` chỉ cho CLI standalone không gắn session tại cùng repo); `anchor claim <id> --source-revision <rev> --source-nonce <nonce>` bắt buộc ràng buộc chính xác thế hệ nguồn ngay trong store/CLI trước khi đọc/sửa đích và bảo toàn đích trừ khi có `--replace` (receipt dạng normal/compact/JSON của `TargetedHandoff` xuất đủ `revision` và `save_nonce`). Mô hình trusted-installation: tham số CLI định danh ranh giới nội bộ cùng OS user, không xác thực thực thể thù địch có quyền truy cập trực tiếp tệp SQLite.
- **Giới hạn & Hết hạn:** Tổng capsule rendered <= `2,200` ký tự (~550 token ước lượng); `AUTO_EXPIRE_SECONDS = 18 * 3600`.
- **Tương thích ngược Legacy (`ANCHOR-02D`):** Bản ghi v1.3.3 đã migrate (`anchor_<digest>.json` bởi `jev migrate --from-v1`, tối đa 7 trường `git_snapshot` không có `head_full_sha`, hoặc `jev_audit` thiếu `failures`/`scores`/`cost_usd`) và bản ghi nâng cấp v3→v4 mang `scope_kind = legacy_unresolved` cùng `render_version = 1`. Hook tự động (`PreInvocation`/`PreCompact`) từ chối inject `legacy_unresolved`, `anchor claim` từ chối claim làm nguồn handoff, và chỉ CLI standalone không gắn session tại cùng repository khi truyền `--include-legacy` mới được liệt kê/đọc chỉ-đọc với provenance `origin=unverified`. Trình đọc tương thích không tự bịa `branch="main"`, `head_full_sha`, hay `dirty=0` (giữ trạng thái `unknown` qua `SnapshotFieldKnowledge`), đồng thời từ chối `capsule_json` rỗng mục tiêu (`goal`) và cô lập bản ghi hỏng vào `unreadable` mà không chặn bản ghi hợp lệ cùng boundary hay rò rỉ dữ liệu ngoài boundary.
- **Deterministic Pre-Save Pin Check:** Kiểm tra file nằm trong repo (`O_NOFOLLOW`, không symlink escape / special file), symbol hợp lệ, line hợp lệ trước khi lưu `save`/`quick-save`.
- **JEV Quality-Audit Thresholds (`anchor save`):** `concrete_anchors >= 0.35`, `resumable_handoff >= 0.35`, `concise_eviction >= 0.30`. Refusal hoặc response thiếu -> fail-closed (trừ khi `--force`).

## 2. 4-Tier Adaptive Context Meter & Auto-Shadow

1. Host-reported usage + context window (`PLANNER_RESPONSE` / payload).
2. Configured model/host context window.
3. Transcript delta bytes với nhãn độ tin cậy.
4. Khi không rõ window: **không fallback đoán mò 200k–500k**; nhắc mang tính tham khảo (không cấp quyền ghi file/repo), nêu trung thực việc ghi checkpoint ra `state.sqlite` + `cache.sqlite` ngoài repo.

- Early nudge ~72% window; High-water nudge ~84% window; cooldown `90s` chống bắn đúp `PreInvocation` + `PostToolUse`.
- **Auto-Shadow (`Best-Effort Ephemeral` trong `cache.sqlite`):** Gắn chặt phạm vi `SessionPrivate`, chỉ kích hoạt khi `state.sqlite` xác nhận `CONFIRMED_ABSENT` (hoặc expired manual với shadow mới hơn `shadow_updated_at > saved_at` và chưa hoàn tất plan); không bao giờ fallback khi DB bận/lỗi/mơ hồ (`AMBIGUOUS` / `UNAVAILABLE_OR_UNREADABLE`) và không báo giả `dirty=0` khi chưa đo.
