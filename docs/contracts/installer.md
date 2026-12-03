# Contract: Native Installer, Uninstaller & Key Setup (`P4-I1`)

- **Tham chiếu:** `crates/jev-cli/src/install/`, `crates/jev-cli/src/key_cmd.rs`, `docs/contracts/hooks/*.md`, IBC-01, IBC-08.
- **Trạng thái phạm vi P4-I1:** Triển khai nghĩa vụ `#4`, `#8`, `#11`. Các nghĩa vụ `#18`, `#19`, `#27` (retire/restore Graphify độc lập) giữ nguyên hoãn sang P4-I2.

## 1. CLI Contract

```text
jev install (--global | --project <DIR>)
            [--bin-dir <DIR>]
            [--no-copy-bin]
            [--dry-run]
            [--json]

jev uninstall (--global | --project <DIR>)
              [--dry-run]
              [--json]

jev key status [--json]
jev key set --stdin [--provider openrouter|typesafe] [--json]
```

- **Yêu cầu phạm vi tường minh:** Bắt buộc chọn đúng một trong `--global` hoặc `--project <DIR>` (thiếu hoặc truyền cả hai trả exit `12` `BAD_REQUEST`).
- **`--dry-run`:** Chạy đầy đủ preflight và lập kế hoạch nhưng thực hiện `0` thao tác ghi hệ thống tệp.

## 2. Binary Placement & Identity Separation

- **Thứ tự ưu tiên `--bin-dir`:** `--bin-dir <DIR>` > `JEV_BIN_DIR` > mặc định nền tảng (`~/.local/bin` trên macOS/Linux).
- **Tách biệt danh tính & xác minh nhị phân:** `jev` (`feature = "online"`) được định danh bởi target `jev` và `jev-offline` (`not(feature = "online")`) bởi target `jev-offline` ngay từ cấu hình build (không quét marker chuỗi trong binary, không thực thi binary lạ). Với file đích đã tồn tại cùng `SHA-256` nguồn + có quyền thực thi hợp lệ, installer chấp nhận dùng lại; nếu khác `SHA-256`, chỉ cho phép ghi đè nâng cấp khi durable manifest của đúng phạm vi xác nhận quyền sở hữu (`copied_by_installer`, `scope`, `path`, `sha256` cũ, `identity`), còn lại fail-closed (`UNMANAGED_BINARY_CONFLICT`, `BINARY_IDENTITY_MISMATCH`).
- **Project mode:** Không sao chép binary vào thư mục repository (chặn `--bin-dir` nằm trong `<DIR>` bằng `IN_REPO_BINARY_BLOCKED`). Tham chiếu binary đã xác minh ngoài repo; trong P4-I1, `--no-copy-bin` kiểm tra binary đích tồn tại, có quyền thực thi, không trỏ tới đường dẫn build tạm `target/{debug,release}`, và **phải trùng khớp chính xác `SHA-256` với binary đang chạy** (`MISSING_BINARY_TARGET`, `UNSTABLE_BINARY_PATH`, `UNMANAGED_BINARY_CONFLICT`; chưa hỗ trợ `--no-copy-bin` chéo phiên bản trong checkpoint này).
- **Platform support:** Hỗ trợ đầy đủ và đã kiểm chứng trên macOS/Linux (POSIX single-quoting); nhánh Windows biên dịch bảo toàn cấu trúc nhưng chưa kiểm thử runtime trực tiếp trong P4-I1.

## 3. Host Integrations (Antigravity, Claude Code, Codex, Devin)

- Sử dụng embedded native assets (`SKILL.md`, `agents/openai.yaml`, `references/*`, Antigravity `workflows/*.md`, `rules/locate.md`) với bản sao trực tiếp được quản lý và tệp `.jev_suite_managed` / `<!-- jev-suite-managed -->`.
- **Không phụ thuộc Python hoặc Graphify runtime:** Mọi lệnh trong skill, rule, workflow, và hook gọi trực tiếp native `jev`/`jev-offline`.
- **Giữ nguyên cấu hình hiện hữu:** Từ chối fail-closed với config JSON lỗi hoặc rule marker đứt/trùng (`MALFORMED_HOST_CONFIG`, `AMBIGUOUS_HOST_CONFIG`); bảo toàn mọi key JSON và hook không do JEV quản lý.
- **Global + Project coexistence:** Cài đặt `--project` và `--global` tách biệt không ghi đè lẫn nhau; báo thông tin cảnh báo khi phạm vi đối ứng đang có hook JEV (không giả định cơ chế dedup của host ngoài cửa sổ dedup 2.5s identical-stdin trong `jev hook`).

## 4. Ownership, Backups & Safe Preservation

- **Durable manifest:** Lưu tại `JEV_DATA_DIR/install_manifests/global.json` hoặc `project_<sha256_16>.json`, ghi nhận `scope`, `binary` (identity/path/sha256), `owned_files` (path + sha256), `owned_hooks`, `owned_rule_blocks` (block sha256), và `backups`.
- **Marker chỉ dùng để phát hiện, không làm căn cứ xóa:** Không bao giờ xóa đệ quy theo marker. Cả `install` lẫn `uninstall` chỉ cập nhật/xóa các tệp khớp `sha256` trong manifest, giữ nguyên các tệp do người dùng sửa (`modified_managed_preserved`) và các skill/workflow/rule không do JEV quản lý (`unmanaged_preserved`), báo cáo rõ trong `skipped`.
- **Backup & permissions:** Tạo bản sao lưu `.jev-bak.<stamp>` ngay trước khi ghi đè hoặc gỡ bỏ tệp cấu hình/rule có thay đổi nội dung; dùng atomic write bảo toàn file mode và không đổi permission thư mục cha; từ chối ghi qua symlink.
- **Không xóa dữ liệu được bảo vệ:** `uninstall` không xóa `api_key`, `policy.json`, `state.sqlite`, `cache.sqlite`, `graphs/`, `backups/`, `graphify-out/`, hay binary `jev`/`jev-offline`.

## 5. Legacy Conflict, Graphify Boundary & Adaptive Routing

- **Legacy Python conflict (`CONFLICTING_LEGACY_INSTALL`):** Phát hiện thư mục skill v1 (`scripts/*.py`, `jev-suite-v1`), hook `anchor.py`, rule/workflow chứa `.py`, hoặc legacy `install_manifest.json` v1 -> fail closed với `0` thay đổi (không tự xóa Python, không tự migrate; dữ liệu lịch sử `~/.cache/jev-{memory,anchor}` chỉ nhận cảnh báo hướng dẫn dùng `jev migrate --from-v1`).
- **Graphify boundary (P4-I1):** Giữ nguyên toàn bộ tài sản Graphify độc lập và `graphify-out/`; không thêm câu cấm Graphify độc lập vào rule mặc định; không thêm `--skip-graphify` hoặc `--auto-install-graphify`.
- **Adaptive Skill Routing:** Phân biệt rõ 4 chế độ `SKIP` / `DIRECT` / `LOCATE` / `EXPAND`; đọc đủ mã nguồn và phụ thuộc xung quanh trước khi sửa; không bắt buộc đọc toàn tệp, không bắt buộc `locate` cho mọi tác vụ, không dùng ngưỡng số tệp tùy tiện, và giữ nguyên 100% ngữ nghĩa `Locate`, `Judgment`, `Anchor`, và `Memory`.
