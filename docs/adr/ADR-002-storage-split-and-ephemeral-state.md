# ADR-002: 3-Tier Storage Split (`Config` / `Durable` / `Cache`) & Ephemeral Session State

- **Trạng thái:** Accepted — Architecture Frozen (`v2.0-final`)
- **Tham chiếu Blueprint:** Mục 4.1, Mục 4.3

## Context
Trong v1.3.3 và Blueprint Revision 1, toàn bộ dữ liệu (bao gồm Memory Shards và Anchor Capsules) đều nằm dưới `~/.cache/`. Nếu người dùng hoặc hệ điều hành dọn thư mục cache, tri thức kỹ thuật tích lũy nhiều tháng sẽ bị xóa mất. Ngoài ra, áp chung `busy_timeout = 5000 ms` cho cả silent hook lẫn explicit write có thể làm treo Coding Agent.

## Decision
1. Phân tách nghiêm ngặt 3 thư mục chuẩn OS qua crate `directories` (hỗ trợ env override):
   - **Config (`~/.config/jev/`):** `api_key` (`0600`), `policy.json`, `config.toml`.
   - **Durable Data (`state.sqlite` + `backups/` + `migrations/`):** Memory Shards, Anchors, Links, Store Revisions, Manual Anchor Capsules, Budget Ledger & Reservations, Migration Runs. Dùng `PRAGMA synchronous = FULL; PRAGMA busy_timeout = 3000;`.
   - **Rebuildable Cache (`cache.sqlite` + `graphs/`):** Graph snapshots, IR cache, JEV response cache, Locate expand artifacts, Circuit Breaker, Telemetry, Seen deliveries, Hook dedup, Context meters. Dùng `PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 25;`.
2. Phân loại tường minh `hook_pending_queue` và `anchor_shadow_state` trong `cache.sqlite` là **Best-Effort Ephemeral Session State** (nhằm giữ hook p95 `< 30–50 ms` và tránh tranh chấp writer với `state.sqlite`; không thêm DB thứ 3).
3. Quy định Lock-Wait Budget: Silent hook `10–30 ms` (fail-open `{}`), Recall `30–100 ms`, Explicit write `1–3 s` (trả lỗi tường minh nếu thất bại).

## Alternatives Considered
- Giữ chung 1 `state.sqlite` trong `~/.cache/` (rủi ro mất tri thức dài hạn).
- Tạo DB thứ 3 cho ephemeral session state (tăng phức tạp transaction và lock).

## Consequences
- Xóa sạch Cache không bao giờ làm mất Memory Shard, Evidence hay Manual Anchor.
- Silent hook không bao giờ làm treo Coding Agent quá 30 ms khi có tranh chấp lock.

## Invariants
- Mọi bảng durable nằm trong `state.sqlite` ở `JEV_DATA_DIR`, tuyệt đối không nằm trong `JEV_CACHE_DIR`.
- Zero-repo-footprint: không ghi file runtime vào repository hay sửa `.gitignore`.

## Acceptance Tests
- Test xóa toàn bộ `JEV_CACHE_DIR` và kiểm chứng 100% Memory Shards + Manual Capsules vẫn còn nguyên trong `state.sqlite`.
- Test giữ write lock trên `cache.sqlite` > 50 ms và xác minh `jev hook` fail-open trả `{}` trong `< 40 ms`.
