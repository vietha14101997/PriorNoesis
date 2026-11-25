# ADR-003: Immutable Graph Generations, Single-Builder `build.lock` & `rkyv 0.8` Limits

- **Trạng thái:** Accepted — Architecture Frozen (`v2.0-final`)
- **Tham chiếu Blueprint:** Mục 4.2

## Context
Ghi đè trực tiếp `index.jev` bằng `rename` khi các tiến trình khác đang `memmap2` file đó có thể gây `ERROR_SHARING_VIOLATION` hoặc undefined behavior trên Windows. Đồng thời, nếu hai agent cùng build generation mới đồng thời, agent chậm hơn có thể ghi đè hoặc publish snapshot cũ hơn.

## Decision
1. Lưu mỗi lần build đồ thị thành file bất biến `snapshots/gen-XXXXXX.jev` dưới `graphs/<worktree_id>/`, trỏ bởi file JSON nhỏ `manifest.json` (không bao giờ `mmap` `manifest.json`).
2. Áp dụng **Single-Builder `build.lock`** (`fd-lock` per-worktree) cho writer với quy trình 7 bước: acquire lock -> đọc lại manifest -> kiểm tra cần rebuild -> build & validate `.tmp` -> verify pre/post worktree unchanged -> rename `.jev` + atomic commit `manifest.json` -> release lock & Safe GC.
3. Reader hoạt động lock-free và có **GC-race retry** (tối đa 3 lần đọc lại `manifest.json` nếu generation vừa bị GC đúng lúc mở).
4. Pin `rkyv = "0.8"` (`rkyv::access::<ArchivedCsrGraphSnapshot, rancor::Error>()`); mở rộng `IndexHeader` hỗ trợ cả Git SHA-1 và SHA-256 (`git_oid_len: u8` + `git_head_oid: [u8; 32]`) + `abi_flags`; kiểm tra `checked_add` cho mọi `u32` offset và giới hạn `u16` length.

## Alternatives Considered
- Ghi đè `index.jev` tại chỗ (gãy trên Windows khi file đang `mmap`).
- Cho phép nhiều writer cùng build không khóa (rủi ro stale publication).

## Consequences
- Reader không bao giờ đọc phải file ghi dở hoặc bị crash khi GC chạy song song.
- Mở `mmap` + kiểm tra `IndexHeader` rất nhanh, nhưng full-file validation vẫn tốn `O(file_size)` và không được bỏ qua tùy tiện.

## Invariants
- Một generation sau khi publish không bao giờ bị sửa hoặc truncate.
- `ast_fp: [u8; 8]` trong `NodeRecord` chỉ làm fast pre-filter, không dùng xác minh Memory dài hạn.

## Acceptance Tests
- 5 kịch bản crash recovery (kill khi ghi `.tmp`, trước commit manifest, sau commit manifest, reader đang `mmap` khi GC chạy, 2 writer đồng thời).
- Test overflow `checked_add` trả mã lỗi `INDEX_LIMIT_EXCEEDED`.
