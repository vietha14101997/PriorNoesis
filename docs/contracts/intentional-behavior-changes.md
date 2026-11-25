# Register: Intentional Behavior Changes (v1.3.3 -> v2.0)

Những hành vi sau đây của v1.3.3 được xác định là lỗi hoặc hạn chế kiến trúc và **cố ý thay đổi trong v2.0**:

1. **Offline Probe (`locate.py:409-424`):** Bỏ `uv tool run --from graphifyy`; `--no-jev` và `--offline` tuyệt đối không chạm mạng hoặc tự cài gói.
2. **Multi-Anchor Deletion (`memory.py:531-537`):** Shard có `>= 2` anchor bị mất một phần trả `PARTIAL_ANCHOR_REMOVED` thay vì `ANCHOR_UNCHANGED`.
3. **Validator Bounds (`jev_client.py:1189-1231`):** `read_choice` bắt buộc option nằm trong `criteria`; `read_score` bắt buộc nằm trong miền min/max của `criteria`.
4. **Lock-Free JEV Eval (`memory.py:999-1023`):** Không giữ DB/file lock khi gọi JEV API; dùng Optimistic Namespace CAS (`memory_store_revisions`).
5. **Adaptive Context Meter (`anchor.py:35`):** Bỏ ngưỡng cứng `420,000` tokens; dùng 4-tier Adaptive Context Meter.
6. **Cross-Platform Locking & Paths (`fcntl` / `os.getuid()`):** Thay bằng SQLite WAL, `fd-lock`, `directories` để chạy trên Windows/macOS/Linux.
7. **Hardcoded Repo Heuristics (`locate.py:274, 305, 900`):** Bỏ `Bridge-v\d`, `meeting-room/attachments`, `_p`/`_json`; dùng `.gitignore` + `.jevignore`.
8. **Opt-In Retire Graphify (`install.sh:17`):** `jev install` giữ Graphify standalone trừ khi truyền tường minh `--retire-standalone-graphify`.
