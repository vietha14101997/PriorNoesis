# Contract: Graph Format, Generation Snapshots & Crash Recovery (`jev-graph`)

- **Tham chiếu:** Blueprint §4.2, ADR-003.

## 1. Cấu trúc thư mục & Single-Builder `build.lock`

```text
graphs/<worktree_id>/
├── build.lock              # fd-lock per-worktree cho writer; reader không cần giữ lock
├── manifest.json           # JSON nhỏ, đọc/ghi atomic, KHÔNG mmap
├── snapshots/
│   ├── gen-000041.jev
│   ├── gen-000042.jev
│   └── gen-000043.tmp
└── ir_cache.sqlite
```

- **Writer 7 bước:** (1) Acquire `build.lock`; (2) Đọc lại `manifest.json`; (3) Kiểm tra cần rebuild; (4) Build & validate `gen-N.tmp` (`rkyv 0.8` `rkyv::access`); (5) Verify pre/post worktree unchanged; (6) Rename `gen-N.jev` + atomic commit `manifest.json`; (7) Release lock + Safe GC (bỏ qua êm trên Windows khi `ERROR_SHARING_VIOLATION`).
- **Reader GC-Race Retry:** Nếu `open()` gặp file vừa bị GC, đọc lại `manifest.json` và retry tối đa 3 lần.

## 2. Binary Format (`rkyv 0.8`) & Limits

- `IndexHeader`: `magic = b"JEVIDX02"`, `format_version = 2`, `abi_flags`, `header_checksum`, `payload_blake3`, `generation_id`, `git_oid_len` (`20` hoặc `32`), `git_head_oid: [u8; 32]`, `dirty_sig: [u8; 16]`, `built_at_unix`, `ast_coverage_bps`.
- Giới hạn: `u32` offsets (`< 4 GiB`, checked -> `INDEX_LIMIT_EXCEEDED`), `u16` length (`<= 65,535` bytes), `posting_scores_q16 = round(clamp(score, 0.0, 16.0) * 4095.0)`, `ast_fp: [u8; 8]` chỉ dùng pre-filter.
- Truy xuất qua `trait GraphIndexView`.

## 3. 5 Kịch bản Crash Recovery Tests bắt buộc

1. Kill giữa lúc ghi `.tmp` -> generation cũ vẫn hợp lệ.
2. Kill sau khi hoàn tất `.jev`, trước publish `manifest.json` -> snapshot mới chưa dùng.
3. Kill sau publish `manifest.json` -> generation mới hợp lệ.
4. Reader đang `mmap` khi GC chạy -> reader không crash.
5. Hai writer cùng build -> tuần tự qua `build.lock`, không stale publication.
