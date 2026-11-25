# Báo Cáo Baseline & Nghiệm Thu Phase 0 (Engineering Readiness)

> **Ngày thực hiện:** 2026-11-25  
> **Phạm vi:** Đo đạc thực địa trên máy trạm macOS arm64, đóng băng v1.3.3 (`jev-suite-installer/`), pin toolchain Rust, khởi tạo 11-crate workspace (`JEV-Suite/`), và xuất Golden Fixtures từ `graphifyy==0.9.112`.

---

## 1. Môi trường & Toolchain đã đóng băng

- **Rust Toolchain (`JEV-Suite/rust-toolchain.toml`):** `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0`, `clippy 0.1.100`, `rustfmt 1.11.0-stable`.
- **License & Advisory Audit:** `cargo-deny 0.22.1` (`deny.toml`, kết quả `licenses ok`).
- **Baseline v1.3.3 Frozen:** `32` files trong `/Users/os_hanv/JEV_Suite/jev-suite-installer/` đã khóa SHA-256 tại `JEV-Suite/tests/baseline_v1_3_3_manifest.sha256` (0 thay đổi).

---

## 2. Telemetry Thực tế trên Máy Trạm (`anchor.py telemetry --json`)

Số liệu thực tế từ `~/.cache/jev-suite/usage.jsonl` + `hook_counters.json`:

| Chỉ số | Giá trị đo được | Ý nghĩa kiến trúc |
|---|---:|---|
| `silent_hook_calls` | **1,702** | Đường nóng chạy nhiều nhất toàn hệ thống |
| `internal_or_hook_by_skill.anchor` | **70** | `hook_anchor_nudge` (40), `hook_capsule_inject` (28), `hook_shadow_inject` (2) |
| `internal_or_hook_by_skill.memory` | **303** | `duplicate_recall_suppressed` (238), `hook_memory_gate` (27), `hook_file_recall` (23), `hook_session_recall` (12) |
| `direct_cli_by_skill.anchor` | **46** | `anchor.quick-save` (46) |
| `direct_cli_by_skill.memory` | **15** | `remember` (10), `list` (3), `status` (2) |
| `direct_cli_by_skill.locate` | **6** | `locate` (5), `expand` (1) |

**Kết luận thực nghiệm:** Tỷ lệ số lần chạy Hook (`1,702 + 373 = 2,075` lượt) so với `locate` (`6` lượt) là **~346:1**, xác nhận hoàn toàn quyết định đảo ngược lộ trình **Phase 1 = Cognitive Core (Hooks + Memory + Anchor + Judgment)** là chính xác.

---

## 3. Benchmark Độ trễ Python v1.3.3 (`benchmarks/baseline_python_bench.py`)

Chạy trong thư mục tạm cô lập hoàn toàn (`JEV_ANCHOR_DIR`, `JEV_MEMORY_DIR`, `JEV_LOCATE_CACHE_DIR`, `JEV_POLICY_FILE`):

| Thao tác | Số lần chạy | Median (ms) | p95 (ms) | Min (ms) | Max (ms) |
|---|---:|---:|---:|---:|---:|
| `anchor.py hook` (silent `PostToolUse` Claude) | 10 | **145.58** | **157.21** | 130.67 | 157.21 |
| `anchor.py quick-save --compact` | 10 | **133.41** | **144.34** | 122.80 | 144.34 |
| `jev_client.py lint --strict` | 10 | **120.05** | **149.39** | 116.65 | 149.39 |
| `memory.py recall` (10 shards) | 10 | **138.58** | **187.12** | 129.48 | 187.12 |
| `memory.py recall` (100 shards) | 10 | **263.50** | **291.43** | 241.92 | 291.43 |
| `memory.py recall` (1,000 shards) | 10 | **3,005.49** | **3,165.49** | 2,922.66 | 3,165.49 |
| `locate.py --no-jev` (disk fallback, 6 files) | 5 | **547.00** | **1,946.44** | 539.30 | 1,946.44 |

**Phát hiện quan trọng từ số đo:**
1. Mọi lệnh Python đều chịu sàn khởi động ~120–145 ms, vượt xa mục tiêu `< 30–50 ms` cho CLI và hook.
2. `memory.py recall` trên 1,000 shards tăng vọt lên **3.0 giây** (`O(N)` JSONL scan + fingerprint từng shard), chứng minh yêu cầu chuyển sang SQLite indexed query ở Phase 1 là cấp thiết.
3. `locate.py --no-jev` có lần chạy đầu lên tới **1,946 ms** do chi phí `_probe_graphify_python()`.

---

## 4. Golden Fixtures (`graphifyy==0.9.112`) & Dual-Track Comparator

- Đã xuất 4 Golden Graph Outputs vào `JEV-Suite/tests/golden_fixtures/graphify_0_9_112/`:
  - `python_auth.graph.json`: 10 nodes, 16 edges
  - `ts_service.graph.json`: 8 nodes, 12 edges
  - `rust_mini.graph.json`: 9 nodes, 11 edges
  - `jev_suite_v133_scripts.graph.json`: 388 nodes, 1,261 edges
- Đã kiểm thử `normalize_and_compare.py`:
  - Self-comparison (`python_auth` vs chính nó): `1.0000` trên mọi metric.
  - So sánh `python_auth` của Graphify 0.9.112 với `ground_truth.json`: `calls` recall chỉ đạt `0.25` (1/4) do Graphify bỏ sót `validate_token -> JsonHandler.process` qua inferred return type — khẳng định sự cần thiết của **Dual-Track Parity** (Graphify regression + Human Ground Truth).
