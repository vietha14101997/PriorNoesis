# Contract: Code-Anchored Long-Term Memory (`jev-memory`)

- **Tham chiếu:** Blueprint §6.3, `memory.py`, ADR-002, ADR-004, ADR-005.

## 1. Kinds, Scopes & Authority Ranks

- **3 Kinds:** `OWNER_PREFERENCE`, `HIDDEN_INVARIANT`, `COSTLY_DEAD_END` (loại 2 và 3 bắt buộc có `>= 1` `--file` anchor).
- **2 Scopes:** `repository`, `revision_bound`.
- **Stored Trust Labels vs Effective Consumer Authority (`MEMORY-02A` / `L5`):** Stored `trust` labels distinguish historical ranks (`OWNER_CONFIRMED` / `EVIDENCE_VERIFIED` = `3`, `REFERENCE_CONFIRMED` = `2`, `TENTATIVE` = `1`), while consumer retrieval (`Locate`, `recall`, `hook`) separates stored trust from effective authority: unverified caller-asserted `OWNER_CONFIRMED`, weak commit associations / unverified `REFERENCE_CONFIRMED`, and unreplayed `EVIDENCE_VERIFIED` claims evaluate conservatively with `effective_trust = TENTATIVE` and grant no binding authority (while preserving durable legacy mutation/supersession protection for legacy `EVIDENCE_VERIFIED` records carrying non-empty `evidence_raw`).

## 2. Namespace CAS, Unified Write Gate & Evidence Verification

- **Namespace CAS:** Đọc `(store_revision, candidates)` -> Unified Write Gate (12..320 chars, non-ephemeral, anchor file/symbol tồn tại) + JEV semantic evaluation **bên ngoài** lock -> `BEGIN IMMEDIATE` kiểm tra `memory_store_revisions.revision == expected_rev` -> commit & tăng `revision`.
- **Git Commit Evidence & Current Admission (`L5` / `MEMORY-02A`):** `git rev-parse --verify --quiet <sha>^{commit}`; merge commit diff `^1`; normal/root commit `--root --name-status -M -r -z` bắt cả old/new path khi rename. Khi `commit_exists && touches_anchor`, đường dẫn ghi hiện tại lưu `trust = TENTATIVE` cùng `evidence_classification = "weak_commit_file_association"` (`technical_verification = false`); `--owner-confirmed` cũng lưu `TENTATIVE` (`owner_provenance = false`). Explicit distillation (`anchor clear --distill` / `memory distill`) lưu `TENTATIVE` và dùng `unverified_fallback` khi offline/blocked — không tự thiết lập tri thức đã xác minh kỹ thuật.
- **Portable JSONL Import Admission (`MEMORY-02B`):** `jev memory import` phân tích JSONL nghiêm ngặt (từ chối nguyên lô với `exit=12` / `INVALID_IMPORT_INPUT` tại dòng/cột lỗi mà không bỏ qua âm thầm và không phản chiếu nội dung thô) và nạp nguyên tử trong một `BEGIN IMMEDIATE` transaction. Record `active` phải vượt qua quy tắc nội dung (`12..320` ký tự, không ephemeral, không byte NUL) và quy tắc anchor theo `kind`; đường dẫn anchor phải tương đối, không traversal/ordinal/AST-v2 không tương thích, nhưng cho phép tệp vắng mặt trên máy nhận (`last_state = TARGET_REMOVED`). `import` luôn đánh giá lại provenance thành `TENTATIVE` (bảo toàn nhãn cũ ở `imported_original_trust`), giữ nguyên idempotence theo ID trong cùng repo, từ chối xung đột ID giữa các repo khác nhau, và là giao hoán di động (không phải backup/restore đầy đủ).

## 3. Decay, Multi-Anchor & Purge

- **Decay Formula & Consumer Constants:** `weight(t) = min(1.2, min(1.35, 1.0 + 0.08 * (c - 1)) * 2^(-t / H))`, với `H = 90.0` ngày (verified L5 tier / legacy `prune_shards` retention) và `H = 14.0` ngày (`TENTATIVE`). Trong consumer retrieval (`Locate`, `recall`, `hook`), mọi shard thiếu L5 verified provenance — bao gồm claim `EVIDENCE_VERIFIED` chưa replay — dùng conservative decay `H = 14.0`, `c = 1`, mốc `min(created_at, updated_at)`; `maintenance::prune_shards` giữ nguyên retention `90.0` ngày cho legacy `EVIDENCE_VERIFIED` có `evidence_raw` khác rỗng.
- **Multi-Anchor Deletion:** Mất 1 phần anchor -> `PARTIAL_ANCHOR_REMOVED`; mất hết -> `TARGET_REMOVED`.
- **Conflict Preservation:** Không cắt nửa cặp `[UNRESOLVED_CONFLICT]` khi áp dụng `--top`.
- **`forget` / `purge` / `purge --secure`:** `forget` đánh dấu `forgotten`; `purge` xóa khỏi `state.sqlite` active; `purge --secure` bật `secure_delete`, `WAL checkpoint(TRUNCATE)` + `VACUUM` (kèm cảnh báo không cam kết xóa pháp chứng tuyệt đối trên SSD/backup ngoài).
- **Dual-Channel Recall & 1-Way Dedup:** Channel 1 (`Locate` -> hiển thị đầy đủ) và Channel 2 (`Hooks` -> tối đa 1 lần/file/compact_epoch, fail-open khi thiếu `lifecycle_tracked`).
