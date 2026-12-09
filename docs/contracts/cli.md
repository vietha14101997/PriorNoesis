# Contract: Unified CLI (`priornoesis` / `priornoesis-offline`)

> Since `2.0.0-alpha.1` the commands are invoked as `priornoesis` / `priornoesis-offline` (formerly `jev` / `jev-offline`); subcommands, flags and exit codes are unchanged. See [identity-migration.md](./identity-migration.md).

- **Tham chiếu:** Blueprint §7, `install.sh`, `jev_client.py`, `locate.py`, `anchor.py`, `memory.py`.

## 1. Bảng ánh xạ lệnh v1.3.3 -> v2.0

| Lệnh v1.3.3 | Lệnh `jev` v2.0 | Ghi chú |
|---|---|---|
| `python3 locate.py ...` | `jev locate ...` | Mặc định `--detail compact` (hỗ trợ `--detail brief\|compact\|impact\|full`), `--top 6`, `--wide-limit 40`, `--deep-limit 10`, `--threshold 0.32`, `--workers 8` |
| `python3 locate.py expand <id>` | `jev locate expand <id> --section <sec>` | `<sec>`: `impact`, `callers`, `deps`, `tests`, `peers`, `memory`, `full` |
| `python3 anchor.py save\|quick-save\|show\|status\|clear\|telemetry` | `jev anchor save\|quick-save\|show\|status\|clear\|telemetry` | Thêm `--verify-pins` (bật mặc định ở v2.0) |
| `python3 anchor.py hook` | `jev hook` | Đọc stdin JSON, xuất stdout theo host adapter, luôn exit `0` |
| `python3 memory.py remember\|distill\|recall\|list\|status\|forget\|prune\|export\|import` | `jev memory ...` + `purge (--id <ID> \| --all) [--secure]` + `doctor` | `doctor` chạy relocation candidate check |
| `python3 jev_client.py verify\|lint\|decide\|batch\|policy` | `jev verify\|lint\|decide\|batch\|policy` | `lint` chạy trên cả `jev-offline` |
| *(Mới)* | `jev index build\|update\|status\|inspect` | Quản trị `jev-graph` & generation snapshots |
| *(Mới)* | `jev doctor`, `jev migrate`, `jev benchmark`, `jev install\|uninstall`, `jev key status\|set` | Chẩn đoán, nâng cấp, benchmark, cài đặt native (P4-I1), quản lý API key cục bộ |
| *(Mới, CH-FINAL)* | `jev prepare [--repo <DIR>]` (request trên stdin) | Frame chuẩn bị tiền-suy-luận tất định, cục bộ (`0` network); exit `0`/`12`; tắt bằng `JEV_DISABLE_PREPARE=1`. Xem [prepare.md](./prepare.md) |

## 2. Global Flags & Exit Codes

- `--offline`: Cấm tuyệt đối mọi network operation trong phiên chạy.
- `--no-jev`: Bỏ qua JEV API, chạy local AST/SQLite.
- `--compact`: Xuất tóm tắt 1 dòng cho agent (vẫn giữ nguyên `REFUSAL`, confidence, audit failure, `UNRESOLVED_CONFLICT`).
- **7 Exit Codes:** `0` (`OK`), `2` (`KEY_MISSING`), `10` (`KEY_UNAVAILABLE`), `11` (`RATE_LIMITED`), `12` (`BAD_REQUEST`), `13` (`TRANSIENT_ERROR`), `14` (`POLICY_BLOCKED`).

## 3. Native Install, Uninstall & Key Subcommands (P4-I1 / P4-I2)

- `jev install (--global | --project <DIR>) [--bin-dir <DIR>] [--no-copy-bin] [--retire-standalone-graphify] [--dry-run] [--json]`
- `jev install --restore-standalone-graphify <BACKUP_DIR> [--force] [--dry-run] [--json]` (`--force` chỉ áp dụng cho ghi đè legacy `#27` / bản sao `copy` có xung đột trong lúc phục hồi; từ chối mọi kết hợp cờ xung đột hoặc đường dẫn ngoài thẩm quyền)
- `jev uninstall (--global | --project <DIR>) [--dry-run] [--json]`
- `jev key status [--json]` (offline-only, không chạm mạng, không in secret)
- `jev key set --stdin [--provider openrouter|typesafe] [--json]` (đọc key qua stdin, ghi `0600` không sửa `policy.json`)
- Chi tiết kiến trúc sở hữu, phát hiện xung đột Python v1, và cô lập/phục hồi Graphify standalone xem tại [installer.md](./installer.md).
