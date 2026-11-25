# ADR-004: Symbol Identity (`#sig_hash`), `ast-v2` Fingerprint, Hybrid Migration & Downgrade

- **Trạng thái:** Accepted — Architecture Frozen (`v2.0-final`)
- **Tham chiếu Blueprint:** Mục 5.3, Mục 9

## Context
1. Dùng `NodeId(u32)` của CSR làm khóa ngoại cho Memory/Anchor sẽ gãy mỗi lần rebuild index; dùng `#arity` trong `SymbolKey` vẫn trùng với overloaded methods cùng số tham số.
2. Hash flat leaf tokens làm mất cấu trúc cây AST (ví dụ dịch indentation khối `if` trong Python).
3. Trong v1.3.3 (`memory.py:279-334`), fingerprint Python dùng `ast.dump()` của CPython — tái tạo byte-for-byte bằng Rust rất tốn kém và rủi ro sai lệch.

## Decision
1. Tách rõ 3 khái niệm trong `jev-symbol` (không phụ thuộc `tree-sitter`): `NodeId(u32)`, `SymbolKey` (`<rel_path>::<container>.<symbol>#<kind>[#<sig_hash>]`), và `AnchorId` (`anc_<blake3>`).
2. `ast-v2` (trong `jev-graph`): pre-order tree walk có **node boundaries & length prefixes**, bảo toàn `node_kind`, parent–child, `field_name`, thứ tự, identifier/operator/literal, decorator/attribute, và allowlist pragmas (`# type:`, `//go:`, `#[...]`, `@ts-`), băm 128-bit: `ast-v2:<lang>:<normalizer_ver>:<grammar_epoch>:<blake3_128>`.
3. Nếu AST subtree của symbol hoặc scope chứa nó có node `ERROR` hoặc `MISSING` -> bắt buộc trả `VERIFICATION_UNAVAILABLE` (`parse_error`), tuyệt đối không báo `ANCHOR_UNCHANGED`.
4. **Hybrid `LegacyV1Resolver`:** Non-Python v1 anchors chạy thuần Rust; Python `.py`/`.pyi` v1 anchors dùng **migration-only Python bridge** tùy chọn (1 lần lúc `jev migrate --from-v1` trên cùng buffer `&[u8]`); nếu thiếu Python lúc migrate -> `VERIFICATION_UNAVAILABLE`.
5. **Cutover & Downgrade Safety:** Tắt hook v1 trước khi cutover; thất bại trước cutover dùng `jev migrate --rollback <run_id>`; downgrade sau khi đã có dữ liệu v2 mới bắt buộc dùng **SQLite Online Backup API** và export dữ liệu v2.

## Alternatives Considered
- Port toàn bộ CPython `ast.dump()` sang Rust (chi phí cao, dễ lệch theo phiên bản Python).
- Cho phép rollback phá hủy sau cutover (làm mất tri thức mới sinh ở v2).

## Consequences
- `jev-symbol` gọn nhẹ, dùng chung được từ Phase 1 cho Memory và Anchor.
- `grammar_epoch` chỉ tăng khi compatibility corpus chứng minh AST thay đổi.

## Invariants
- Dual-fingerprint (`fp_v1_legacy` + `fp_v2_ast`) luôn tính trên **cùng một buffer `&[u8]`**.
- `RELOCATION_CANDIDATE` không bao giờ chạy trên hook hot path.

## Acceptance Tests
- Mutation test `py_indent_shift` (khác hash), `java_overloads` (khác `#sig_hash`), `syntax_error_mid_edit` (`VERIFICATION_UNAVAILABLE`).
- Test migration idempotency, `--rollback`, và Online Backup snapshot.
