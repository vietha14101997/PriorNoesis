# Contract: 3-Tier Storage & Split SQLite (`jev-storage`)

- **Tham chiếu:** Blueprint §4.1, §4.3, ADR-002.

## 1. Quy tắc 3 thư mục chuẩn OS (`directories` crate)

1. **Config (`JEV_CONFIG_DIR`):** `~/.config/jev/` -> `api_key` (`0600`), `policy.json`, `config.toml`.
2. **Durable Data (`JEV_DATA_DIR`):** `$XDG_DATA_HOME/jev-suite/` (Linux), `~/Library/Application Support/jev-suite/` (macOS), `%LOCALAPPDATA%\jev-suite\data` (Windows) -> `state.sqlite` (+ WAL), `migrations/`, `backups/`.
3. **Rebuildable Cache (`JEV_CACHE_DIR`):** `$XDG_CACHE_HOME/jev-suite/` -> `cache.sqlite`, `graphs/<worktree_id>/`. Nếu workspace là chính `$HOME`, cache tự chuyển sang `std::env::temp_dir()/jev-suite-<uid_or_sid>/`.

**Bất biến:** Xóa toàn bộ **Rebuildable Cache** không bao giờ làm mất dữ liệu trong **Durable Data** hay **Config**.

## 2. Cấu hình SQLite & Lock-Wait Budgets

- `state.sqlite`: `PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA busy_timeout = 3000; PRAGMA foreign_keys = ON;`
- `cache.sqlite`: `PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 25; PRAGMA foreign_keys = ON;`
- **Lock-Wait Budgets:** Silent hook `10–30 ms` (fail-open `{}`); Recall `30–100 ms`; Explicit write `1–3 s` (trả lỗi tường minh).

## 3. Phân loại Ephemeral Session State

`hook_pending_queue` và `anchor_shadow_state` nằm trong `cache.sqlite` và được định nghĩa công khai là **Best-Effort Ephemeral Session State** để bảo toàn p95 hook `< 30–50 ms` và tránh tranh chấp writer với `state.sqlite`.
