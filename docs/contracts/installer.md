# Contract: Native Installer, Uninstaller & Key Setup (`P4-I1` / `P4-I2`)

- **Tham chiếu:** `crates/jev-cli/src/install/`, `crates/jev-cli/src/key_cmd.rs`, `docs/contracts/hooks/*.md`, IBC-01, IBC-08.
- **Trạng thái phạm vi:** Đã chấp nhận nghĩa vụ `#4`, `#8`, `#11` (`P4-I1`, 76/79); đang triển khai nghĩa vụ `#18`, `#19`, `#27` (`P4-I2`: retire/restore Graphify standalone theo cơ chế opt-in).

## 1. CLI Contract

```text
jev install (--global | --project <DIR>)
            [--bin-dir <DIR>]
            [--no-copy-bin]
            [--retire-standalone-graphify]
            [--dry-run]
            [--json]

jev install --restore-standalone-graphify <BACKUP_DIR>
            [--force]
            [--dry-run]
            [--json]

jev uninstall (--global | --project <DIR>)
              [--dry-run]
              [--json]

jev key status [--json]
jev key set --stdin [--provider openrouter|typesafe] [--json]
```

- **Yêu cầu phạm vi tường minh:** Bắt buộc chọn đúng một trong `--global` hoặc `--project <DIR>` khi install/uninstall (thiếu hoặc truyền cả hai trả exit `12` `BAD_REQUEST`). `--restore-standalone-graphify <BACKUP_DIR>` lấy phạm vi từ `restore_manifest.json` và từ chối mọi kết hợp với `--global`, `--project`, `--bin-dir`, `--no-copy-bin`, hoặc `--retire-standalone-graphify` (`INVALID_FLAG_COMBINATION`). `--force` chỉ hợp lệ cùng `--restore-standalone-graphify`.
- **`--dry-run`:** Chạy đầy đủ preflight (bao gồm kiểm tra an toàn/xung đột restore) và lập kế hoạch nhưng thực hiện `0` thao tác ghi hệ thống tệp.

## 2. Binary Placement & Identity Separation

- **Thứ tự ưu tiên `--bin-dir`:** `--bin-dir <DIR>` > `JEV_BIN_DIR` > mặc định nền tảng (`~/.local/bin` trên macOS/Linux).
- **Tách biệt danh tính & xác minh nhị phân:** `jev` (`feature = "online"`) được định danh bởi target `jev` và `jev-offline` (`not(feature = "online")`) bởi target `jev-offline` ngay từ cấu hình build (không quét marker chuỗi trong binary, không thực thi binary lạ). Với file đích đã tồn tại cùng `SHA-256` nguồn + có quyền thực thi hợp lệ, installer chấp nhận dùng lại; `copied_by_installer` chỉ được bảo toàn (kể cả qua `--no-copy-bin`) khi durable manifest của đúng phạm vi xác nhận khớp chính xác đích, hash và danh tính (không bao giờ chuyển giao quyền sở hữu sang đường dẫn khác chỉ vì nội dung binary giống nhau). Nếu khác `SHA-256`, chỉ cho phép ghi đè nâng cấp khi manifest xác nhận đầy đủ quyền sở hữu (`copied_by_installer`, `scope`, `path`, `sha256` cũ, `identity`), còn lại fail-closed (`UNMANAGED_BINARY_CONFLICT`, `BINARY_IDENTITY_MISMATCH`).
- **Project mode:** Không sao chép binary vào thư mục repository (chặn `--bin-dir` nằm trong `<DIR>` bằng `IN_REPO_BINARY_BLOCKED`). Tham chiếu binary đã xác minh ngoài repo; trong P4-I1, `--no-copy-bin` kiểm tra binary đích tồn tại, có quyền thực thi, không trỏ tới đường dẫn build tạm `target/{debug,release}`, và **phải trùng khớp chính xác `SHA-256` với binary đang chạy** (`MISSING_BINARY_TARGET`, `UNSTABLE_BINARY_PATH`, `UNMANAGED_BINARY_CONFLICT`; chưa hỗ trợ `--no-copy-bin` chéo phiên bản trong checkpoint này).
- **Phạm vi nền tảng & giả định quiet-host:** Đã triển khai và kiểm chứng đầy đủ trên **macOS (Darwin arm64)** với ràng buộc POSIX single-quoting, từ chối symlink/hardlink (`nlink > 1`)/foreign-UID/bit đặc biệt/immutable flag, tạo temp độc quyền (`O_CREAT | O_EXCL`) quyền `0o600` từ lúc khởi tạo, bảo toàn group ownership (`GID` qua `fchown` + kiểm tra trước `rename`), và bảo toàn ACL + extended attributes qua `fcopyfile` (từ chối thay thế nếu không bảo toàn được). Lưu ý kiểm thử cross-GID bất đồng quyền không dùng `sudo` kết hợp kiểm thử nhóm phụ thực tế (khi host có >1 GID thuộc user) và unit control xác định cho trường hợp GID không thuộc quyền. Trình cài đặt giả định **quiet host** (không có tác nhân cạnh tranh độc hại chỉnh sửa thư mục đích đồng thời giữa preflight và apply, dù vẫn tái xác minh target trước khi backup/ghi). Linux và Windows chưa được kiểm thử runtime trực tiếp cho phần bảo toàn metadata bảo mật trong P4-I1.

## 3. Host Integrations (Antigravity, Claude Code, Codex, Devin)

- Sử dụng embedded native assets (`SKILL.md`, `agents/openai.yaml`, `references/*`, Antigravity `workflows/*.md`, `rules/locate.md`) với bản sao trực tiếp được quản lý và tệp `.jev_suite_managed` / `<!-- jev-suite-managed -->`.
- **Không phụ thuộc Python hoặc Graphify runtime:** Mọi lệnh trong skill, rule, workflow, và hook gọi trực tiếp native `jev`/`jev-offline`.
- **Giữ nguyên cấu hình hiện hữu & quyền sở hữu hook chính xác:** Không suy đoán quyền sở hữu chỉ theo tên tệp `jev`/`jev-offline`; mọi thao tác sửa/gỡ hook gắn chặt với `(config_path, flavor, event, entry chính xác)` trong durable manifest. Từ chối fail-closed với JSON lỗi hoặc object có duplicate key (`MALFORMED_HOST_CONFIG`, `AMBIGUOUS_HOST_CONFIG`), hoặc rule marker đứt/trùng; không tiếp quản hook người dùng có sẵn giống lệnh (`unverified_hook_preserved`), không xóa hoặc ghi đè `jev_anchor` khi thiếu quyền sở hữu từ manifest, và giữ nguyên key JSON, matcher, hook custom hoặc hook đã chỉnh sửa (`modified_managed_preserved`).
- **Global + Project coexistence:** Cài đặt `--project` và `--global` tách biệt không ghi đè lẫn nhau; báo thông tin cảnh báo khi phạm vi đối ứng đang có hook JEV (không giả định cơ chế dedup của host ngoài cửa sổ dedup 2.5s identical-stdin trong `jev hook`).

## 4. Ownership, Backups & Safe Preservation

- **Durable manifest:** Lưu tại `JEV_DATA_DIR/install_manifests/global.json` hoặc `project_<sha256_16>.json`, ghi nhận `scope`, `binary` (identity/path/sha256/copied_by_installer), `owned_files` (path + sha256), `owned_hooks`, `owned_rule_blocks` (block sha256), và `backups`. Cả `install` lẫn `uninstall` xác thực phạm vi và đối chiếu mọi đường dẫn record với danh sách đích hợp lệ trước khi thao tác (`INVALID_MANIFEST`), chỉ tỉa thư mục con do installer tạo.
- **Marker chỉ dùng để phát hiện, không làm căn cứ xóa:** Không bao giờ xóa đệ quy theo marker. Cả `install` lẫn `uninstall` chỉ cập nhật/xóa các tệp khớp `sha256` trong manifest, giữ nguyên các tệp do người dùng sửa (`modified_managed_preserved`) và các skill/workflow/rule không do JEV quản lý (`unmanaged_preserved`), báo cáo rõ trong `skipped`.
- **Backup trước đột biến & permissions:** Hoàn tất tái xác minh target + đọc + ghi toàn bộ bản sao lưu ở chế độ riêng tư (`0o600` cho `.jev-bak.<stamp>` và `backups/{bin,uninstall}-*` trong thư mục `0o700`) **trước khi** thực hiện bất kỳ thao tác ghi/xóa/tỉa nào; thất bại ở bước đọc hoặc backup dừng ngay với trạng thái đích không đổi (`BACKUP_FAILED`). Khi `uninstall` hoàn tất mà còn tài nguyên quản lý giữ lại (như bản sửa của người dùng), lưu manifest cập nhật kèm tham chiếu backup; khi `uninstall` lỗi giữa chừng, giữ nguyên **toàn bộ** tập sở hữu trước đó (`owned_files`, `owned_hooks`, `owned_rule_blocks`) kèm backup mới nếu lưu được, và báo cáo trung thực `partial_execution` (kể cả khi việc lưu manifest thất bại).
- **Không xóa dữ liệu được bảo vệ:** `uninstall` không xóa `api_key`, `policy.json`, `state.sqlite`, `cache.sqlite`, `graphs/`, `backups/`, `graphify-out/`, hay binary `priornoesis`/`priornoesis-offline` (trước đây `jev`/`jev-offline`).

## 5. Legacy Conflict, Graphify Boundary & Adaptive Routing

- **Legacy Python conflict (`CONFLICTING_LEGACY_INSTALL`):** Phát hiện thư mục skill v1 (`scripts/*.py`, `jev-suite-v1`), hook `anchor.py`, rule/workflow chứa `.py`, hoặc legacy `install_manifest.json` v1 -> fail closed với `0` thay đổi (không tự xóa Python, không tự migrate; dữ liệu lịch sử `~/.cache/jev-{memory,anchor}` chỉ nhận cảnh báo hướng dẫn dùng `jev migrate --from-v1`).
- **Graphify boundary (`IBC-08` / `P4-I2`):** `jev install` mặc định giữ nguyên toàn bộ Graphify standalone và `graphify-out/` (không tự retire, không tự cài Graphify, không có cờ cài Graphify legacy). Khi truyền tường minh `--retire-standalone-graphify`, `JEV_GRAPHIFY_BACKUP_DIR` (nếu đặt) bắt buộc phải là đường dẫn thư mục mới chưa tồn tại và không giao cắt với các đường dẫn bảo vệ, cây cấu hình/skill/rule của host, binary hoặc đích cài đặt (`BACKUP_FAILED`; tuyệt đối không ghi đè, `chmod`, hay xóa thư mục có sẵn của người dùng). Pha B tạo độc quyền cây backup, xác minh mã băm toàn bộ payload (kể cả `original_dirs` cho thư mục rỗng/quyền thư mục trong lưu trữ `move`), từ chối symlink, ký tự `\` trên Unix/tên không phải UTF-8, trùng đường dẫn tương đối, hoặc extended attributes/ACL không được hỗ trợ, đồng thời ghi và xác minh `restore_manifest.json` (`version: 1`) **trước** bất kỳ đột biến đích sống nào; lỗi Pha B chỉ dọn tệp/thư mục rỗng do chính Pha B tạo với `0` thay đổi live target, còn lỗi bán phần ở Pha C giữ nguyên toàn bộ bản sao lưu cùng `restore_manifest.json` và báo cáo `completed_mutations`, `remaining_targets`, `graphify_backup_dir`, và `restore_manifest_path`. Bộ nhận diện chỉ đối chiếu theo cấu trúc lệnh/cấu hình thực tế (không khớp chuỗi con tùy tiện), bảo toàn văn bản TOML/Markdown mơ hồ hoặc tệp không bị cắt section. `--restore-standalone-graphify <BACKUP_DIR>` xác thực lại toàn bộ đích trước Pha B/C, đối chiếu song ánh 1-1 thư mục lưu trữ với `original_files`/`original_dirs`, xác thực manifest cài đặt native bằng `validate_manifest_for_scope` trước khi đồng bộ rule (không fallback lỏng), báo cáo `partial_execution` khi lỗi ghi Pha C, và giữ `--force` chỉ cho trường hợp bản sao legacy thiếu `post_retire_sha256`. `graphify-out/`, `api_key`, `policy.json`, `state.sqlite`, `cache.sqlite`, và `graphs/` luôn được bảo toàn tuyệt đối.
- **Adaptive Skill Routing:** Phân biệt rõ 4 chế độ `SKIP` / `DIRECT` / `LOCATE` / `EXPAND`; đọc đủ mã nguồn và phụ thuộc xung quanh trước khi sửa; không bắt buộc đọc toàn tệp, không bắt buộc `locate` cho mọi tác vụ, không dùng ngưỡng số tệp tùy tiện, và giữ nguyên 100% ngữ nghĩa `Locate`, `Judgment`, `Anchor`, và `Memory`.
- **Cognitive Harness assets (`CH-FINAL`):** `SKILL_NAMES` gồm skill thứ năm `prepare` (`SKILL.md`, `agents/openai.yaml`) phân phối tới mọi skill root của Antigravity, Claude Code, Codex và Devin; workflow Antigravity `prepare.md`; khối always-on quản lý có mục `0. Pre-Deliberative Preparation (/prepare)` và rule Antigravity `locate.md` có mục `## 0.` tương ứng. Quy tắc sở hữu/nâng cấp/gỡ cài đặt giữ nguyên: khối chưa sửa được thay thế, khối người dùng đã sửa được bảo toàn. Không thay đổi đăng ký hook.
