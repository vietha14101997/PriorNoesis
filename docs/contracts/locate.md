# Contract: Code Navigation & Impact Analysis (`jev-locate`)

- **Tham chiếu:** Blueprint §6.2, `locate.py`, ADR-001, ADR-008.

## 1. CLI Defaults & Progressive Disclosure

- Defaults: `--top 6`, `--wide-limit 40`, `--deep-limit 10`, `--threshold 0.32`, `--workers 8`, `--detail compact` (Memory bật mặc định từ L6-A; opt-out qua `--no-memory`, hỗ trợ `--detail brief|compact|impact|full` và `--no-build`).
- `jev locate expand <result_id> --section impact|callers|deps|tests|peers|memory|full`: TTL `24h` trong `cache.sqlite`; mặc định fail-closed với `CORRUPT_ARTIFACT` (exit 12), `RESULT_EXPIRED` (exit 12, không ghi đè được), `MEMORY_ARTIFACT_STALE` / `MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE` cho phần tử chứa Memory (`memory` / `full`) khi `memory_store_revisions` lệch, thiếu, hoặc không xác định được một cách chỉ-đọc (exit 12, không ghi đè được bằng `--allow-stale`, không rò rỉ nội dung Memory cũ, không tự chạy lại `locate`), hoặc `STALE_RESULT` khi trôi repo/branch/HEAD/dirty/graph (exit 12 mặc định; `--allow-stale` trả dữ liệu lịch sử với `0` receipt khi Memory vẫn tươi hoặc phần tử chỉ chứa đồ thị).

## 2. Pipeline Stage 0–3 & Relevance Formula

- **Stage 0:** Kiểm tra `manifest.json` + dirty files; sync/build tự động snapshot ngoài repo qua `jev-graph` nếu cần (trừ khi truyền `--no-build`).
- **Stage 1:** Inverted posting list + BM25/IDF + live dirty files + community centrality bonus (`wide_limit = 40`).
- **Stage 2A/2B:** Pass-1 RRF + dirty boost -> `deep_limit = 10`. Adaptive Shortlist Expansion nếu `any_candidate_relevant < 0.15` hoặc không có candidate đạt ngưỡng.
- **Relevance Formula:** `R = 0.50 * P(implements_goal) + 0.30 * P(must_read) + 0.20 * (1 - P(unrelated_noise))`. Có custom `--check`: `0.60 * R + 0.40 * custom_signal + explicit_filename_tiebreak (0.04)`. Loại `unrelated_noise`; từ L3–L6-A giữ chiến lược đơn-nguyên thủy với admitted Stage-2 deterministic fallback khi JEV từ chối/lỗi (`L6-DEC-01`, không cắt rỗng `0.32`).
- **Stage 3:** 1-hop CSR traversal `O(deg)` trên `GraphIndexView`, join `jev-memory`, và gắn **Per-File Capability Metadata** (`language`, `analysis_tier`, `parse_status`, `symbol_resolution`, `call_graph`, `unresolved_references`).

## 3. Workspace, Worktree & External Storage Isolation (`#47`, `#53`, `#55`, `#56`)

- **Linked & Nested Worktrees (`#47`):** Nhận diện ranh giới `.git` bất biến tên thư mục (`crates/jev-core/src/git.rs`); bỏ qua mọi `.git` file/dir lồng sâu ở `depth >= 1` qua toàn bộ tuyến scan và dirty overlay (`scanner.rs`, `freshness.rs`); `0` ghi vào `.git/info/exclude`, `0` thay đổi `git status`.
- **Preflight Cache Guard (`#55`):** `paths::validate_external_cache_dir_for_workspace` chạy trước khi tạo thư mục, mở DB hay publish đồ thị trong cả `cmd_locate` và `cmd_expand`. Mọi `JEV_CACHE_DIR` nằm trong workspace (gốc, thư mục con, `..` lexical, symlink alias hoặc DB có sẵn trong repo) bị chặn fail-closed exit 12 `IN_REPO_CACHE_BLOCKED` với `0` ghi FS; `repo/graphify-out/graph.json` cũ không bị chạm.
- **Home / Ancestor & Temp Cache Security (`#56`):** Khi workspace trùng `$HOME` hoặc là tổ tiên của thư mục cache mặc định (kể cả `JEV_CACHE_DIR=""`), cache chuyển sang thư mục temp riêng của owner (`0700`) ngoài workspace; temp path là symlink, sai owner, sai mode, hoặc nằm trong repo đều bị từ chối fail-closed exit 12 `INSECURE_CACHE_DIR`.

## 4. Graph Availability, On-Demand Build & Fail-Closed 4-Case Matrix (`#52`, `#54`)

- **Zero External Probes (`#52`):** `jev-graph` biên dịch tĩnh trong binary, không phát sinh tiến trình `python3`, `uv`, `pip`, `pip3`, hay `graphify`.
- **Ma trận 4 trường hợp (`L6-DEC-02` & `L6-DEC-02B Option A`):**
  1. Có sẵn đồ thị native hợp lệ và tươi (kể cả với `--no-build`) -> tái sử dụng xác định, exit `0`.
  2. Thiếu/cũ/cần build lại và không truyền `--no-build` (mặc định hoặc `--allow-build`; trực giao với `--offline` và `--no-jev`) -> dựng nguyên tử trong cache ngoài qua `GraphPublisher::publish_worktree`, exit `0`, `0` dấu vết repo.
  3. Truyền `--no-build` khi thiếu/cũ hoặc lỗi build/cache không ghi được -> fail-closed exit `12` (`GRAPH_UNAVAILABLE` hoặc `GRAPH_BUILD_FAILED`); không có bộ quét đĩa thay thế và không giả lập `VerifiedStage0Session`.
  4. Lỗi bảo mật, thẩm quyền, hỏng artifact, vượt ngân sách quét hoặc xung đột cờ -> fail-closed exit `12` tách biệt (`IN_REPO_CACHE_BLOCKED`, `INSECURE_CACHE_DIR`, `CORRUPT_GRAPH_ARTIFACT`, `GRAPH_RESOURCE_OR_SCAN_ERROR`, `INVALID_FLAG_COMBINATION`, `BAD_REQUEST`).
- **Xung đột cờ:** `--allow-build` + `--no-build` -> exit `12` `INVALID_FLAG_COMBINATION`; `--include-memory` + `--no-memory` -> exit `12` `INVALID_FLAG_COMBINATION`.

## 5. Judgment Authority, Degradation & Secret Scrubbing (`#49`, `#50`, `#51`)

- **Strict Validation & Cache Namespace:** `JevClient` dùng `ValidationMode::Strict` và scope cache `"{policy_scope_hash}|locate_strict_qid_v2"`; mọi dòng cache cũ được giữ nguyên.
- **Single-Turn Degradation:** Response hợp lệ (`Applied`) tái xếp hạng trong phạm vi shortlist Stage-2 được chấp nhận. JEV refusal (`FallbackRefusal`), JSON lỗi, unknown QID, thiếu API key (`KEY_MISSING`), hoặc repo `.jevpolicy.json` `"network": "offline"` (`POLICY_BLOCKED`, kiểm tra policy trước cache) đều suy biến an toàn trong một lượt với exit `0`, giữ shortlist Stage-2 tất định, `0` điểm JEV bịa đặt, cảnh báo tường minh, và `0` HTTP / `0` ghi bảng budget đối với đường dẫn thiếu key / offline policy.
- **R02 Security Boundary:** Credential đang hoạt động và các mẫu secret nhận diện được bị lọc sạch khỏi outbound payload, unknown-QID evidence (`__unknown_qid_redacted__`), và validation diagnostics.

## 6. Bounded Dirty Graph Inspection & Provenance (`#48`)

- File hiện hữu đang dirty giữ nguyên community ID/name kèm provenance `InheritedBaseDirtyExistingFile`, hiển thị symbol dirty mới, và loại bỏ cạnh bị che bóng/tombstone/xóa khỏi peers và rationale hiện hành.
- Truy vấn `community_peers` và `linked_tests` bị chặn trần cứng (`DEFAULT_MAX_LINKED_TESTS=32`, `HARD_MAX_LINKED_TESTS=64`, `DEFAULT_MAX_RATIONALE_PROVENANCE_ENTRIES=64`, `HARD_MAX_COMMUNITY_FILE_RECORDS_INSPECTED`) với trạng thái định kiểu `CommunityPeerStatus` (`Supported`, `Truncated`, `Empty`, `Unknown`, `Unsupported`).
- Base rationale chỉ giữ ở trạng thái hiện hành khi khớp cả `canonical_key`, `ast_fp` và nội dung live buffer (`L6-DEC-04 Option B`).

## 7. Progressive Disclosure, Expand Freshness & Delivery Receipts (`#57`, `#58`, `#59`)

- **Disclosure Modes (`--detail brief|compact|impact|full`):** `--detail compact` (mặc định) luôn hiển thị Memory bounded (trừ `--no-memory`) + tóm tắt đếm Impact + `result_id`; `--detail brief` là chế độ opt-in path-only v1 (`range: null` / `range=none`, không khẳng định vắng symbol; dùng `--detail brief --json` cho envelope có cấu trúc rút gọn, bản text thường bảo toàn đầy đủ chuẩn định tính nên có thể dài hơn text của `compact`) giữ phân loại candidate, `retrieval_qualifications`, qualified Memory advisories + chẩn đoán vận hành, đếm `impact_counts` quan sát được (`max_hops`), status/warnings và gợi ý `expand`, đồng thời vẫn lưu artifact đầy đủ 24h; `--detail impact` bổ sung 1-hop relations, `linked_tests`, `community_peers`, `rationale_provenance`. Artifact L5 cũ giải mã bình thường với đánh dấu `LEGACY_FIELD_ABSENT`; khi WAL/Memory không sẵn sàng, ranking và impact vẫn trả về bình thường.
- **Expand Precedence (`jev locate expand` — `0` network, `0` graph build, `0` Memory write):** Hỗ trợ 256-bit `result_id` hoặc prefix duy nhất (`AMBIGUOUS_PREFIX` / `NOT_FOUND`). Artifact `locate` mang metadata cộng thêm `memory_freshness` gắn `store_key` + `observed_revision` đọc trong cùng snapshot read-only với ứng viên Stage 3. Thứ tự kiểm tra: (1) `CORRUPT_ARTIFACT` -> exit `12` luôn; (2) `RESULT_EXPIRED` (`>= 24h` TTL) -> exit `12` luôn ngay cả khi có `--allow-stale`; (3) Với `--section memory|full`, kiểm tra `memory_freshness` và đọc chỉ-đọc `memory_store_revisions` (fail-closed exit `12` không rò rỉ nội dung Memory ngay cả khi có `--allow-stale`: `MEMORY_ARTIFACT_STALE` khi revision/store thay đổi bởi write/forget/purge/prune/import/supersede, `MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE` khi artifact legacy thiếu binding có Memory, sai namespace/metadata, DB chưa gắn revision, hoặc WAL read-only không khả dụng; các section đồ thị thuần giữ nguyên độc lập); (4) `STALE_RESULT` -> exit `12` mặc định hoặc exit `0` (`status="STALE_RESULT"`, `is_current=false`, `0` receipt) khi có `--allow-stale` (chỉ khi Memory freshness đạt chuẩn hoặc section chỉ chứa đồ thị); (5) hiện hành -> exit `0` `OK`.
- **Atomic-After-Flush Receipts & Shared Delivery Identity (`write_flush_and_maybe_commit`, `MEMORY-04B`):** Cả `locate` (`compact|impact|full|brief`, khi bật Memory) và `locate expand` (`is_current && section in {Memory, Full}`) tính `delivery_refs` bằng định danh ngữ nghĩa chuẩn hóa chung `dsig-v1:` (tương thích chéo với `jev hook` trong cùng `DeliveryScope(platform, store_key, session_id)` và `compact_epoch`), bỏ qua các advisory bị loại/không hợp lệ (`SuppressedStaleDecay`, `UnavailableUnverified`, `TargetRemoved`, `NotApplicable`). Ghi `memory_seen_deliveries` chỉ thực hiện khi truyền tường minh `--delivery-session` (không fallback biến môi trường khi thiếu/xung đột phiên; bỏ qua epoch âm; từ chối ghi nếu `lifecycle_tracked != 1` khi không có `--delivery-epoch`) và chỉ sau khi stdout ghi + `flush()` thành công hoàn toàn (broken pipe trả exit `13` với `0` receipt; `--no-memory`, `--allow-stale` không-hiện-hành, section chỉ đồ thị, và lỗi `MEMORY_ARTIFACT_STALE`/`FRESHNESS_UNAVAILABLE` đều ghi `0` receipt). Receipt xác nhận phát ra từ CLI/hook, không suy diễn host đã tiếp nhận; `locate`/`expand` và `memory recall` tường minh không bị receipt từ hook tự động chặn âm thầm, còn receipt cũ khác phiên bản không triệt tiêu `dsig-v1:`.

## 8. Phase 3-L6-B Scoped Graphify Runtime Retirement (`L6-DEC-05`)

- **Zero Active Graphify Runtime Dependency:** `JEV-Suite` (`jev` / `jev-offline`) không còn phụ thuộc runtime, cài đặt hay fallback vào Graphify; `jev locate` và `jev locate expand` vận hành hoàn toàn bằng CSR native và cache ngoài repo (`§3`–`§4`) với `0` tiến trình cài/gọi Graphify.
- **Preserved Scope Boundaries:** Bảo vệ `graphify-out/` của người dùng (`§3`, `git.rs`, `shadow.rs`), cầu nối di trú Python stdlib tùy chọn ADR-004 (`legacy_v1.rs`, không dùng Graphify, ngoài phạm vi `locate`/`expand`), bộ golden corpora/benchmark/test đối chứng và `NOTICE` Apache-2.0 được giữ nguyên; sibling `../jev-suite-installer/` và cài đặt Phase 4 nằm ngoài phạm vi phase này.
