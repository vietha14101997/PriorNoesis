# ADR-008: Language Tiers (2A/2B), Resolution-Aware Invalidation & Dual-Track Parity

- **Trạng thái:** Accepted — Architecture Frozen (`v2.0-final`)
- **Tham chiếu Blueprint:** Mục 5.1, Mục 5.2, Mục 5.4, Mục 11

## Context
Gói `graphifyy==0.9.112` nặng 102 files / 104,442 LOC cho ~30 ngôn ngữ. Port toàn bộ cùng lúc sẽ gây trễ tiến độ lớn. Đồng thời, sửa thân hàm mà không đổi chữ ký vẫn có thể đổi return-type inference hoặc trait resolution ở file khác; và bản thân Graphify cũng có false positives/negatives nên không thể coi Graphify là ground truth tuyệt đối.

## Decision
1. Phân tầng ngôn ngữ: **Phase 2A** (Python, TS/JS, Rust), **Phase 2B** (Go, Java, C#, C/C++, Bash), **Tier 2** (`.scm` queries dùng chung, feature-gated), **Tier 3** (lexical fallback).
2. **Resolution-Aware Dependency Invalidation:** Lưu cả `body_fp` và `resolution_fp` trong `ir_cache.sqlite`. Khi không chắc chắn thay đổi có ảnh hưởng xuyên file hay không (hoặc khi sửa manifest build), chọn invalidation bảo thủ.
3. **Dual-Track Parity Gate:**
   - *Track 1 (Regression vs Graphify 0.9.112):* Chuẩn hóa graph trước khi so; symbol recall/precision `>= 98%`, cross-file edge parity `>= 95%` đo riêng từng loại edge (`calls`, `imports_from`, `inherits`, `references`), so community bằng partition membership.
   - *Track 2 (Ground Truth & Mutation):* Human-verified fixtures (để không phạt khi Rust sửa lỗi Graphify), mutation tests, adversarial fixtures, và per-file capability metadata trong output Locate.

## Alternatives Considered
- Port tất cả 30 ngôn ngữ trong Phase 2 (quá tải).
- Chỉ so byte-for-byte với `graph.json` của Graphify (bị phạt khi sửa đúng lỗi của Graphify).

## Consequences
- Đảm bảo chất lượng phân tích AST đạt chuẩn trước khi gỡ bỏ hoàn toàn Graphify runtime ở Phase 3.

## Invariants
- Pure-Rust Leiden chạy sau resolution, không dùng parallel floating-point reductions.
- Mọi output `jev locate` gắn capability metadata theo từng file.

## Acceptance Tests
- Chạy `benchmarks/differential/normalize_and_compare.py` đạt ngưỡng Track 1 & Track 2 trên toàn bộ repo mẫu Tier 1A/1B.
