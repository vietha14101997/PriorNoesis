# Contract: Migration v1.3.x -> v2.0, `LegacyV1Resolver` & Downgrade Safety

- **Tham chiếu:** Blueprint §9, `memory.py:279-334`, ADR-004.

## 1. Hybrid `LegacyV1Resolver`

- **Non-Python v1 anchors:** Tái hiện 100% thuần Rust trong `jev-symbol` (brace normalizer, regex fallback, `file_sha1:`).
- **Python `.py`/`.pyi` v1 anchors:** v1.3.3 băm `ast.dump(matched_node, annotate_fields=True, include_attributes=False)`. Không viết lại CPython AST serializer bằng Rust; dùng **migration-only Python bridge** tùy chọn (chỉ gọi `python3` 1 lần lúc `jev migrate --from-v1` trên cùng buffer `&[u8]`). Nếu không có Python lúc migrate -> bảo toàn shard với `VERIFICATION_UNAVAILABLE`.

## 2. Same-Bytes Dual-Fingerprint & Idempotency

- Đọc nội dung file **1 lần duy nhất vào `&[u8]`** để tính cả `fp_v1_legacy` và `fp_v2_ast`.
- Nâng cấp độc lập từng anchor trong shard nhiều anchor.
- Ghi vết vào `migration_runs`; chạy lại `jev migrate --from-v1` phải idempotent.

## 3. Cutover & Post-Cutover Downgrade

- **Trước cutover:** Vô hiệu hóa hook v1 trước khi cutover (tránh dual-write). Sao lưu v1 vào `backups/<run_id>/`. Thất bại trước cutover -> `jev migrate --rollback <run_id>`.
- **Sau cutover (đã phát sinh dữ liệu v2):** Tuyệt đối không rollback phá hủy âm thầm. Bắt buộc chụp snapshot bằng **SQLite Online Backup API** (không copy thô `.sqlite` đang mở WAL) và xuất dữ liệu v2 (`jev memory export`) trước khi chuyển.

## 4. Legacy Namespace Revision Binding & Replay Quarantine (`MEMORY-05B` & `MEMORY-05B-R1`, giữ nguyên `state v5`)

- `StateDb::migrate()` nâng cấp lược đồ (`1..4 -> 5`) nguyên tử trong `BEGIN IMMEDIATE` và gọi `ensure_legacy_namespace_revisions_conn` (`INSERT OR IGNORE INTO memory_store_revisions ... revision = 1`) cho mọi namespace đã có `memory_shards` mà thiếu dòng revision; khi `user_version >= 5`, `StateDb::migrate()` trả về sớm nên `StateDb::open` thông thường **không** tự sửa cơ sở dữ liệu đã ở `v5` nhưng bị thiếu dòng revision. Các dòng revision hiện có, trust, `evidence_raw`, anchors, timestamps và trạng thái `forgotten`/`archived`/`superseded` được giữ nguyên toàn vẹn.
- `jev migrate --from-v1` thực thi backfill `INSERT OR IGNORE` (`revision = 1`) tương ứng cho các namespace có shard đã tồn tại được bỏ qua và báo cáo số đếm trung thực qua `summary.revisions_initialized`; chạy lặp lại khi không có thay đổi là no-op (`revisions_initialized == 0`). Đồng thời trong đường dẫn di trú v1, mọi khóa top-level `distill_replay_*` hoặc `distill_source_capsule_blake3` do nguồn ngoài cung cấp được tách/cách ly vào `migrated_unverified_replay_meta` thay vì tin cậy làm `local_v1`.
- Đường dẫn chỉ-đọc (`--dry-run`, `jev locate`, `jev locate expand`) tuyệt đối không tạo hay backfill `memory_store_revisions`; artifact `locate` cũ chưa gắn revision trước khi di trú không được kế thừa hồi tố revision hậu di trú. Định dạng xuất JSONL v1 và giới hạn rollback mất mát hiện hữu giữ nguyên không tuyên bố mở rộng.
