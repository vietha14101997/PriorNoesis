# Contract: Symbol Identity & AST-v2 Fingerprint (`jev-symbol` & `jev-graph`)

- **Tham chiếu:** Blueprint §5.3, ADR-004.

## 1. Tách biệt 3 thực thể & Dependency Rule

- `jev-symbol` **KHÔNG phụ thuộc `tree-sitter`**.
- `NodeId(u32)`: Địa chỉ tạm trong một CSR generation.
- `SymbolKey`: `<rel_path>::<container_chain>.<symbol_name>#<kind>[#<sig_hash>]`. Dùng `sig_hash` đặc thù theo ngôn ngữ (không dùng `#arity`) để phân biệt overloaded methods cùng số tham số (ví dụ Java `process(String)` vs `process(Integer)`).
- `AnchorId`: `anc_<blake3_hex>` — danh tính bền vững của Memory Anchor.

## 2. AST-v2 Canonical Serialization & `grammar_epoch`

- Pre-order walk trên cây Tree-sitter với **explicit node boundaries & length-prefixed frames**.
- Bảo toàn: `node_kind`, parent–child nesting, `field_name`, thứ tự node, identifier/operator/literal, decorator/attribute, và allowlisted pragmas (`# type:`, `//go:`, `#[...]`, `@ts-`).
- Format: `ast-v2:<lang>:<normalizer_ver>:<grammar_epoch>:<blake3_128>`.
- `grammar_epoch` chỉ tăng khi compatibility corpus chứng minh AST thay đổi (không gắn với patch version của crate).

## 3. Bất biến Parse Error, 7 Trạng thái & Hot-Path Rule

- **Parse Error Invariant:** Nếu subtree của symbol hoặc scope chứa nó có node Tree-sitter `ERROR` hoặc `MISSING` -> bắt buộc trả `VERIFICATION_UNAVAILABLE` (`parse_error`), tuyệt đối không báo `ANCHOR_UNCHANGED`.
- **7 `AnchorState`:** `ANCHOR_UNCHANGED`, `CODE_MODIFIED_SINCE_SAVED`, `PARTIAL_ANCHOR_REMOVED`, `TARGET_REMOVED`, `RELOCATION_CANDIDATE`, `AMBIGUOUS_TARGET`, `VERIFICATION_UNAVAILABLE`.
- **Hot-Path Ban:** Tìm kiếm `RELOCATION_CANDIDATE` chỉ chạy trong lệnh chủ động (`jev memory doctor` / `jev locate`), **tuyệt đối không chạy trên hook hot path**.
- **Ranh giới nhận thức:** `ANCHOR_UNCHANGED` chỉ chứng minh *local AST stability*, không chứng minh callee ở file khác giữ nguyên hành vi runtime.
