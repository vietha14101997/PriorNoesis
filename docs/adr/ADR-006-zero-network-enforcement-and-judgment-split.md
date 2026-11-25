# ADR-006: Zero-Network 3-Layer Enforcement & Splitting `jev-judgment`

- **Trạng thái:** Accepted — Architecture Frozen (`v2.0-final`)
- **Tham chiếu Blueprint:** Mục 6.1, Mục 7

## Context
Trong v1.3.3 (`locate.py:409-424`), chế độ `--no-jev` vẫn có thể chạy `uv tool run --from graphifyy` và chạm mạng. Ngoài ra, nếu gạt bỏ toàn bộ `jev-client` khỏi `jev-offline`, người dùng offline sẽ mất luôn `jev lint --strict`, safe readers và `noul_band` vốn chạy 100% cục bộ.

## Decision
1. Tách **`jev-judgment`** (luôn được build kể cả trong `jev-offline`): chứa 4 primitives, schema, strict linter, `noul_band`, và Request-Aware Response Validator.
2. Cô lập **`jev-client`** (chỉ HTTP transport, retry, circuit breaker, budget, response cache) sau Cargo feature `online`.
3. Áp dụng **Zero-Network 3 lớp**:
   - *Compile-time:* `jev-offline` build với `--no-default-features --features tier1a-langs,tier1b-langs`; `gix` bắt buộc `default-features = false` (tắt toàn bộ network transport); kiểm tra `cargo tree` toàn workspace chống feature unification.
   - *Runtime:* Mọi network capability & subprocess đi qua `evaluate_outbound_policy()`; cờ `--offline` khóa mọi đường mạng ngay từ khi khởi động.
   - *Behavioral:* Chạy suite test offline trong Linux `unshare -n` kết hợp `strace -f -e trace=network` (kiểm tra syscall allowlist, chỉ cho phép `AF_UNIX` nếu dùng IPC cục bộ) và kiểm thử installer offline.

## Alternatives Considered
- Chỉ dùng cờ `--no-jev` runtime và loại toàn bộ `jev-client` khỏi `jev-offline` (mất linter local và dễ bị `gix` kéo crate mạng qua feature unification).

## Consequences
- `jev-offline lint --strict` hoạt động đầy đủ không cần HTTP stack.
- Mọi hành vi *thử* mở socket/DNS dù thất bại đều bị `strace` phát hiện trong CI.

## Invariants
- `cargo tree` của `jev-offline` chứa `jev-judgment`, nhưng 0 crate `reqwest`, `hyper`, `rustls`, `tokio`.
- Policy-Before-Cache: bắt buộc chạy `evaluate_outbound_policy()` trước khi tra `jev_response_cache`.

## Acceptance Tests
- CI check `cargo tree` + `unshare -n` + `strace -f -e trace=network jev-offline ...` pass với 0 network syscalls.
