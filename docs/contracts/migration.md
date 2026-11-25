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
