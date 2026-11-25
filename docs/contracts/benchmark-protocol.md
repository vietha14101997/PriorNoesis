# Contract: Benchmark & Differential Parity Protocol

- **Tham chiếu:** Blueprint §11, ADR-008.

## 1. Python v1.3.3 Baseline Benchmark (`benchmarks/baseline_python_bench.py`)

Đo wall-clock median & p95 (N=10) trong thư mục tạm cô lập cho:
- `anchor.py hook` (silent `PostToolUse` Antigravity & Claude)
- `anchor.py quick-save --compact`
- `memory.py recall` (trên 10, 100, 1,000 shards)
- `jev_client.py lint --strict`
- `locate.py --no-jev`

## 2. Differential Comparison (`benchmarks/differential/normalize_and_compare.py`)

- Chuẩn hóa: loại bỏ timestamp, duration, `result_id`, absolute paths.
- Đo riêng precision & recall cho từng loại edge (`calls`, `imports_from`, `inherits`, `references`) và symbol recall/precision theo từng ngôn ngữ Tier 1.
- Community: so bằng **partition membership** (pairwise F1 / Adjusted Rand Index), không so raw community ID.
- Ngưỡng EP Parity Gate: Symbol `>= 98%`, Cross-file edge `>= 95%` (kết hợp human ground truth để không phạt khi Rust sửa lỗi Graphify).

## 3. Agent Ablation (Nhóm A -> F)

So sánh 6 cấu hình (Baseline, +JEV, +Locate, +Anchor, +Memory, Full Suite v2.0) trên 12 metrics, trọng tâm là **Task Success Rate**, **Regression Rate**, **Memory-Induced Error Rate**, **Anchor Retention Rate**, **JEV Brier Score**, và **Total Cost per Successful Task**.
