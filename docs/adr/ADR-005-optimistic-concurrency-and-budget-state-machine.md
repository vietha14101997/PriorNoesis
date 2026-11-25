# ADR-005: Optimistic Store Concurrency (`memory_store_revisions`) & Atomic Budget State Machine

- **Trạng thái:** Accepted — Architecture Frozen (`v2.0-final`)
- **Tham chiếu Blueprint:** Mục 4.3, Mục 6.1, Mục 6.3

## Context
Trong v1.3.3 (`memory.py:999-1023`), `upsert_memory_shard()` giữ `fcntl.flock` suốt lúc gọi JEV API, làm block mọi agent khác. Tuy nhiên, nếu chỉ kiểm tra `version` trên từng dòng shard thì không ngăn được phantom conflict khi 2 agent đồng thời `INSERT` 2 shard mới mâu thuẫn nhau. Tương tự, kiểm tra ngân sách dạng đọc-rồi-ghi với TTL đơn giản có thể gây vượt ngân sách hoặc mất chi phí nếu agent crash sau khi đã gửi HTTP request.

## Decision
1. **Namespace-Level Optimistic Concurrency:** Thêm bảng `memory_store_revisions(store_key, revision)`. Writer đọc `(store_revision, candidates)` trong 1 read transaction -> chạy Unified Write Gate + JEV evaluation **bên ngoài** lock -> mở `BEGIN IMMEDIATE` kiểm tra `revision == expected_rev` -> commit & tăng `revision` (nếu lệch thì rollback và đọc lại snapshot).
2. **Atomic Budget Reservation State Machine:** Dùng số nguyên `i64` nano-USD (không dùng `REAL`). Bảng `jev_budget_reservations` quản lý 5 trạng thái: `RESERVED -> IN_FLIGHT -> SETTLED | UNKNOWN`, `RESERVED -> RELEASED`, `UNKNOWN -> SETTLED`.
3. Khi hết TTL: chỉ `RESERVED` được hoàn trả tự động; `IN_FLIGHT` chuyển sang `UNKNOWN` và **không tự động hoàn trả toàn bộ budget**. Mọi HTTP retry có tính phí đều hạch toán vào ngân sách; settlement phải idempotent.

## Alternatives Considered
- Giữ SQLite write transaction suốt lúc gọi JEV API (gây `SQLITE_BUSY` toàn cục).
- Hoàn trả toàn bộ reservation khi hết TTL bất kể trạng thái (gây đánh giá thấp chi phí thực tế khi crash sau HTTP request).

## Consequences
- Nhiều agent có thể đánh giá JEV song song mà không block nhau, nhưng vẫn phát hiện 100% phantom conflict.
- Ngân sách không bao giờ bị vượt lố trong các đợt batch/locate song song 8+ workers.

## Invariants
- Không bao giờ giữ SQLite write lock hoặc file lock trong lúc thực hiện HTTP I/O.
- Settlement gọi lặp lại 2 lần cho cùng `reservation_id` không được cộng tiền 2 lần.

## Acceptance Tests
- Concurrent test 2 agent cùng `INSERT` 2 shard mâu thuẫn vào cùng `store_key` -> agent thứ 2 phát hiện revision mismatch và tạo conflict group.
- Crash simulation test ở trạng thái `IN_FLIGHT` hết TTL -> ngân sách không bị hoàn trả mù.
