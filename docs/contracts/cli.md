# Contract: Unified CLI (`jev` / `jev-offline`)

- **Tham chiếu:** Blueprint §7, `install.sh`, `jev_client.py`, `locate.py`, `anchor.py`, `memory.py`.

## 1. Bảng ánh xạ lệnh v1.3.3 -> v2.0

| Lệnh v1.3.3 | Lệnh `jev` v2.0 | Ghi chú |
|---|---|---|
| `python3 locate.py ...` | `jev locate ...` | Mặc định `--detail compact`, `--top 6`, `--wide-limit 40`, `--deep-limit 10`, `--threshold 0.32`, `--workers 8` |
| `python3 locate.py expand <id>` | `jev locate expand <id> --section <sec>` | `<sec>`: `impact`, `callers`, `deps`, `tests`, `peers`, `memory`, `full` |
| `python3 anchor.py save\|quick-save\|show\|status\|clear\|telemetry` | `jev anchor save\|quick-save\|show\|status\|clear\|telemetry` | Thêm `--verify-pins` (bật mặc định ở v2.0) |
| `python3 anchor.py hook` | `jev hook` | Đọc stdin JSON, xuất stdout theo host adapter, luôn exit `0` |
| `python3 memory.py remember\|distill\|recall\|list\|status\|forget\|prune\|export\|import` | `jev memory ...` + `purge [--secure]` + `doctor` | `doctor` chạy relocation candidate check |
| `python3 jev_client.py verify\|lint\|decide\|batch\|policy` | `jev verify\|lint\|decide\|batch\|policy` | `lint` chạy trên cả `jev-offline` |
| *(Mới)* | `jev index build\|update\|status\|inspect` | Quản trị `jev-graph` & generation snapshots |
| *(Mới)* | `jev doctor`, `jev migrate`, `jev benchmark`, `jev install\|uninstall` | Chẩn đoán, nâng cấp, benchmark, cài đặt |

## 2. Global Flags & Exit Codes

- `--offline`: Cấm tuyệt đối mọi network operation trong phiên chạy.
- `--no-jev`: Bỏ qua JEV API, chạy local AST/SQLite.
- `--compact`: Xuất tóm tắt 1 dòng cho agent (vẫn giữ nguyên `REFUSAL`, confidence, audit failure, `UNRESOLVED_CONFLICT`).
- **7 Exit Codes:** `0` (`OK`), `2` (`KEY_MISSING`), `10` (`KEY_UNAVAILABLE`), `11` (`RATE_LIMITED`), `12` (`BAD_REQUEST`), `13` (`TRANSIENT_ERROR`), `14` (`POLICY_BLOCKED`).

## 3. Thin Python Shims (`shims/`)

Trong giai đoạn chuyển tiếp, `shims/{locate,anchor,memory,jev_client}.py` chỉ gọi `os.execvp("jev", ...)` để giữ tương thích cho workflow cũ.
