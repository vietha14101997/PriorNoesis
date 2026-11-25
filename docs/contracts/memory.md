# Contract: Code-Anchored Long-Term Memory (`jev-memory`)

- **Tham chiếu:** Blueprint §6.3, `memory.py`, ADR-002, ADR-004, ADR-005.

## 1. Kinds, Scopes & Authority Ranks

- **3 Kinds:** `OWNER_PREFERENCE`, `HIDDEN_INVARIANT`, `COSTLY_DEAD_END` (loại 2 và 3 bắt buộc có `>= 1` `--file` anchor).
- **2 Scopes:** `repository`, `revision_bound`.
- **Authority Ranks:** `OWNER_CONFIRMED` / `EVIDENCE_VERIFIED` = `3`, `REFERENCE_CONFIRMED` = `2`, `TENTATIVE` = `1`.

## 2. Namespace CAS, Unified Write Gate & Evidence Verification

- **Namespace CAS:** Đọc `(store_revision, candidates)` -> Unified Write Gate (12..320 chars, non-ephemeral, anchor file/symbol tồn tại) + JEV semantic evaluation **bên ngoài** lock -> `BEGIN IMMEDIATE` kiểm tra `memory_store_revisions.revision == expected_rev` -> commit & tăng `revision`.
- **Git Commit Verification:** `git rev-parse --verify --quiet <sha>^{commit}`; merge commit diff `^1`; normal/root commit `--root --name-status -M -r -z` bắt cả old/new path khi rename. Chỉ nâng `REFERENCE_CONFIRMED` khi `commit_exists && touches_anchor` (không dùng keyword heuristics).

## 3. Decay, Multi-Anchor & Purge

- **Decay Formula:** `weight(t) = min(1.2, min(1.35, 1.0 + 0.08 * (c - 1)) * 2^(-t / H))`, với `H = 90.0` ngày (trust mạnh) và `H = 14.0` ngày (`TENTATIVE`).
- **Multi-Anchor Deletion:** Mất 1 phần anchor -> `PARTIAL_ANCHOR_REMOVED`; mất hết -> `TARGET_REMOVED`.
- **Conflict Preservation:** Không cắt nửa cặp `[UNRESOLVED_CONFLICT]` khi áp dụng `--top`.
- **`forget` / `purge` / `purge --secure`:** `forget` đánh dấu `forgotten`; `purge` xóa khỏi `state.sqlite` active; `purge --secure` bật `secure_delete`, `WAL checkpoint(TRUNCATE)` + `VACUUM` (kèm cảnh báo không cam kết xóa pháp chứng tuyệt đối trên SSD/backup ngoài).
- **Dual-Channel Recall & 1-Way Dedup:** Channel 1 (`Locate` -> hiển thị đầy đủ) và Channel 2 (`Hooks` -> tối đa 1 lần/file/compact_epoch, fail-open khi thiếu `lifecycle_tracked`).
