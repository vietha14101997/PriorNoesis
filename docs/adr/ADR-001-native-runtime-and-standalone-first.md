# ADR-001: Native Rust Runtime & Standalone-First Execution

- **Trạng thái:** Accepted — Architecture Frozen (`v2.0-final`)
- **Tham chiếu Blueprint:** Mục 1, Mục 3, Mục 8

## Context
JEV Suite v1.3.3 gồm 4 script Python (~9,458 LOC), `install.sh` (1,411 LOC) và phụ thuộc runtime vào `graphifyy==0.9.112` (102 files / 104,442 LOC). Mỗi lần hook hoặc CLI chạy đều chịu chi phí khởi động Python interpreter, rủi ro sai lệch môi trường `pip`/`uv`, và lỗi tương thích Windows (`fcntl.flock`, `os.getuid()`).

## Decision
1. Chuyển toàn bộ runtime sang **Native Rust**, đóng gói thành 1 binary duy nhất `jev` (và bản `jev-offline`), loại bỏ hoàn toàn Python runtime dependency.
2. Áp dụng mô hình **Standalone-First, Daemon-Later**: truy xuất đồ thị bằng `memmap2` trên immutable generation snapshots qua `trait GraphIndexView` (`MmapCsrView` ở v2.0) kết hợp SQLite WAL, **không bật background daemon mặc định**.
3. Chỉ cân nhắc `jev-daemon` (sau feature `daemon-experimental`) ở v2.x khi benchmark trên monorepo `> 50,000` files chứng minh warm open + query p95 `> 80 ms`, hoặc có `>= 4` agent song song liên tục gây chi phí quét dirty worktree đáng kể.

## Alternatives Considered
- Dịch 1:1 Python sang Rust dùng `petgraph` (vẫn tốn `O(V+E)` deserialize mỗi lần CLI chạy).
- Bật background daemon ngay từ v2.0 (tăng phức tạp về crash recovery, IPC socket, quản lý vòng đời process).

## Consequences
- Khởi động CLI và silent hooks không còn chi phí Python interpreter.
- Chia sẻ OS page cache liên tiến trình mà không cần process nền.

## Invariants
- `jev-locate` chỉ truy xuất đồ thị qua `trait GraphIndexView` để có thể cắm `BasePlusDeltaView` sau này mà không viết lại Locate.
- Không giữ Python runtime làm điều kiện bắt buộc khi chạy `jev`.

## Acceptance Tests
- `jev --version` và `jev hook` (silent) chạy độc lập trên máy không có Python trong `PATH`.
- Benchmark warm `mmap` open + query trên repo chuẩn đạt mục tiêu ngân sách GA.
