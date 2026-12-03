# JEV Suite v2.0 — Native Rust Runtime: Final Engineering Blueprint (Architecture Frozen)

> **Trạng thái tài liệu:** **Architecture Frozen (`v2.0-final`) — GO Phase 0; GO Phase 1 sau Contract Freeze.**
>
> **Phạm vi:** Tài liệu thiết kế kỹ thuật chuẩn (Authoritative Development Blueprint) hợp nhất từ phân tích JEV Suite v1.3.3, đề xuất Native Rust, kiểm chứng trực tiếp mã nguồn `jev-suite-installer/` cùng `graphifyy==0.9.112`, và hai vòng phản biện kiến trúc từ [jev-suite-v2-blueprint-architecture-review.md](file:///Users/os_hanv/JEV_Suite/docs/jev-suite-v2-blueprint-architecture-review.md) & [jev-suite-v2-blueprint-revision-2-architecture-review.md](file:///Users/os_hanv/JEV_Suite/docs/jev-suite-v2-blueprint-revision-2-architecture-review.md).
>
> **Nguyên tắc minh bạch:** Mọi dẫn chứng về hành vi v1.3.3 đều đối chiếu trực tiếp từ mã nguồn hiện hữu (`file:line`). Mọi con số về độ trễ, hệ số tăng tốc, mức tiêu thụ RAM hay tần suất hook ước lượng (`50–300 hook/phiên` — sẽ đo thực tế qua `anchor.py telemetry` ở Phase 0) đều là **mục tiêu thiết kế / giả định cần hiệu chuẩn thực tế**. Không chứa API key hay secret.

### Lịch sử sửa đổi (Rev 1 -> Rev 2 -> v2.0-final)

- **Revision 1 -> Revision 2:** Tách 3 vùng lưu trữ (Config / Durable Data / Cache), bổ sung `jev-symbol` + `jev-judgment` (11 crates), AST-v2 structural fingerprint 128-bit (`grammar_epoch`), `memory_store_revisions` CAS, `i64` nano-USD budget reservation, immutable generation snapshots (`rkyv 0.8`), `HostSessionKey` vs `WorktreeSessionScope`, `resolution_fp` bảo thủ, 3-layer zero-network (`strace`), và 2-tier Go/No-Go.
- **Revision 2 -> `v2.0-final` (8 khóa hoàn thiện cuối cùng trước khi đóng băng):**
  1. **`LegacyV1Resolver` Hybrid Bridge:** Python `.py`/`.pyi` v1 anchors dùng CPython `ast.dump()` (`memory.py:279-334`) — dùng migration-only Python bridge một lần thay vì port mù CPython AST serializer sang Rust; non-Python dùng pure Rust.
  2. **Phân loại lại 79 test gốc:** 4 file test v1.3.3 có 133 `mock.patch` nên chuyển đổi theo **100% behavioral & invariant coverage** (black-box CLI/hook + Rust unit + fake-transport integration), kèm **Sổ đăng ký Intentional Behavior Changes**.
  3. **Budget Reservation State Machine:** Bổ sung `RESERVED` / `IN_FLIGHT` / `SETTLED` / `UNKNOWN` / `RELEASED` chống mất chi phí khi crash sau HTTP request.
  4. **Single-Builder `build.lock` & GC-Race Retry:** Khóa per-worktree cho writer generation snapshots + 5 crash recovery tests bắt buộc.
  5. **Phân loại Ephemeral Session State:** Công bố rõ `anchor_shadow_state` và `hook_pending_queue` trong `cache.sqlite` là **Best-Effort Ephemeral Session State**.
  6. **Migration Cutover vs Runtime Downgrade:** Vô hiệu hóa hook v1 trước cutover; downgrade sau khi có dữ liệu v2 bắt buộc dùng **SQLite Online Backup API** và export dữ liệu v2.
  7. **Hoàn thiện Symbol & AST-v2 Contract:** Đổi `#arity` sang `#sig_hash` cho overloaded methods; node boundaries + length prefixes; gặp `ERROR`/`MISSING` trong AST bắt buộc trả `VERIFICATION_UNAVAILABLE`.
  8. **Khôi phục đầy đủ các contract bị rút gọn** (7 exit codes, endpoints, retry/breaker TTL, decay formula, rich evidence rules, capsule audit thresholds, 4 host adapters, CLI mapping, parity gates 98%/95%) + Phase 0 (18 đầu việc) & Vertical Slice build order.

---

## Mục lục

1. [Tóm tắt điều hành, Tầm nhìn & Non-Goals](#1-tóm-tắt-điều-hành-tầm-nhìn--non-goals)
2. [Kiểm chứng thực địa v1.3.3 & Intentional Behavior Changes Register](#2-kiểm-chứng-thực-địa-v133--intentional-behavior-changes-register)
3. [Kiến trúc tổng thể, Cargo Workspace (11 Crates) & Tổ chức tài liệu](#3-kiến-trúc-tổng-thể-cargo-workspace-11-crates--tổ-chức-tài-liệu)
4. [Kiến trúc lưu trữ 3 tầng, Generation Snapshots (`rkyv 0.8`) & Split SQLite](#4-kiến-trúc-lưu-trữ-3-tầng-generation-snapshots-rkyv-08--split-sqlite)
5. [Unified Code Intelligence Engine (`jev-graph`), `jev-symbol` & AST-v2 Contract](#5-unified-code-intelligence-engine-jev-graph-jev-symbol--ast-v2-contract)
6. [Đặc tả Contract chi tiết 4 phân hệ & Hệ thống Lifecycle Hooks](#6-đặc-tả-contract-chi-tiết-4-phân-hệ--hệ-thống-lifecycle-hooks)
7. [Giao diện CLI thống nhất, Bảo mật & Zero-Network 3 lớp](#7-giao-diện-cli-thống-nhất-bảo-mật--zero-network-3-lớp)
8. [Chính sách Background Daemon (Standalone-First, Daemon-Later)](#8-chính-sách-background-daemon-standalone-first-daemon-later)
9. [Migration v1.3.x sang v2.0, `LegacyV1Resolver`, Cutover & Downgrade Safety](#9-migration-v13x-sang-v20-legacyv1resolver-cutover--downgrade-safety)
10. [Lộ trình triển khai chính thức (Phase 0–4) & 8 ADRs](#10-lộ-trình-triển-khai-chính-thức-phase-04--8-adrs)
11. [Khung kiểm thử, Ma trận 79 Test, Dual-Track Parity & Benchmark](#11-khung-kiểm-thử-ma-trận-79-test-dual-track-parity--benchmark)
12. [Quản trị rủi ro kỹ thuật & Tuân thủ giấy phép](#12-quản-trị-rủi-ro-kỹ-thuật--tuân-thủ-giấy-phép)
13. [Tiêu chí Go/No-Go (Engineering Preview vs GA) & Checklist Phase 0](#13-tiêu-chí-gono-go-engineering-preview-vs-ga--checklist-phase-0)

---

## 1. Tóm tắt điều hành, Tầm nhìn & Non-Goals

**Định vị hệ thống:** **JEV Suite v2.0 — Native Rust Cognitive Runtime for AI Coding Agents**.

Thứ tự ưu tiên phát triển bất biến: **Correctness → Consistency → Performance → Scalability**. Một runtime nhanh hơn nhưng ghi nhớ sai hoặc vượt ngân sách nguy hiểm hơn bản Python chậm nhưng đáng tin cậy.

### Đối chiếu v1.3.3 (Baseline đã kiểm chứng) vs v2.0-final (Architecture Frozen)

| Phương diện | JEV Suite v1.3.3 (Verified Baseline) | JEV Suite v2.0-final (Architecture Frozen) |
|---|---|---|
| **Runtime & Phân phối** | Python 3 + `uv`/`pipx`/`venv` + 4 script ~9,458 LOC + `graphifyy==0.9.112` (102 files / 104,442 LOC) | 1 binary `jev` (và `jev-offline`), zero Python runtime dependency |
| **Graph Engine** | Gọi private `graphify.watch._rebuild_code`, đọc/parse lại toàn bộ `graph.json` | Crate `jev-graph` nội bộ (Tree-sitter + Rayon + Pure-Rust Leiden) |
| **Lưu trữ Graph** | JSON thuần (`nodes` + `links`), quét `O(V+E)` mỗi truy vấn | Immutable `snapshots/gen-*.jev` (`rkyv 0.8` CSR + `memmap2`) + `manifest.json` + `build.lock` |
| **Lưu trữ Memory & Cache** | `shards.jsonl` trong `~/.cache/jev-memory/` + file JSON rời | Tách 3 vùng: Config vs Durable Data (`state.sqlite`, `FULL`) vs Cache (`cache.sqlite`, `NORMAL`) |
| **Concurrency & Locking** | `fcntl.flock` (chỉ POSIX), giữ lock khi gọi JEV API | SQLite WAL + `memory_store_revisions` CAS + `jev_budget_reservations` state machine |
| **Symbol & Fingerprint** | CPython `ast.dump()` + regex/brace (`sha1:`), tách rời giữa Locate/Memory/Anchor | `NodeId` / `SymbolKey` (`#sig_hash`) / `AnchorId` + `ast-v2` 128-bit structural walk |
| **Tương thích Windows** | Gãy do hard-import `fcntl` và gọi `os.getuid()` | Hỗ trợ đầy đủ macOS, Linux, Windows (`fd-lock`, `directories`, `/` norm paths) |
| **Chế độ Offline** | `--no-jev` vẫn có thể kích hoạt `uv tool run` trong probe | Kiểm chứng 3 lớp (Compile-time `gix` no-net + Runtime policy + `unshare -n`/`strace`) |

### Non-Goals cho v2.0 (Chống Scope Creep)

- **Không** bổ sung skill thứ 5; tập trung hoàn thiện 4 năng lực cốt lõi (`/jev`, `/locate`, `/anchor`, `/memory`).
- **Không** tích hợp vector database, embedding engine hay MCP server trong v2.0.
- **Không** bật background daemon mặc định hoặc CSR Delta Engine trước khi benchmark thực tế chứng minh cần thiết.

---

## 2. Kiểm chứng thực địa v1.3.3 & Intentional Behavior Changes Register

### 2.1. Các phát hiện đã xác minh (`CONFIRMED`) trên mã nguồn v1.3.3

| Hạng mục | Bằng chứng mã nguồn (`file:line`) | Giải pháp chốt trong v2.0-final |
|---|---|---|
| **Offline probe chạm mạng** | `locate.py:409-424` gọi `uv tool run --from graphifyy` trước khi check `auto_install`/policy (`442-454`). | Loại bỏ hoàn toàn probe/cài đặt ngoài. |
| **Thiếu version pin Graphify** | `locate.py:358-371` chỉ import thử, không kiểm `graphifyy==0.9.112`. | Không còn phụ thuộc gói ngoài. |
| **Private API Graphify** | `locate.py:809-814` gọi `graphify.watch._rebuild_code`. | Thay bằng `jev-graph` nội bộ. |
| **Quét `O(V+E)` mỗi truy vấn** | `locate.py:1128` (`harvest_from_graph`) & `1684` (`expand_ast_impact`). | `GraphIndexView` (`MmapCsrView`) + inverted index dựng sẵn. |
| **Multi-anchor deletion báo sai** | `memory.py:531-537` bỏ qua `missing` nếu còn 1 anchor -> trả sai `ANCHOR_UNCHANGED`. | Thêm `PARTIAL_ANCHOR_REMOVED` bắt buộc xác minh lại. |
| **Giữ lock khi gọi JEV API** | `memory.py:999-1023` giữ `fcntl.flock` khi gọi `_evaluate_supersedes_and_duplicates()`. | Optimistic Concurrency với `memory_store_revisions` CAS ngoài lock. |
| **Quét `O(N)` JSONL & thiếu write-gate** | `memory.py:1358` quét toàn bộ JSONL; `remember` thiếu durability gate như `distill`. | `state.sqlite` indexed query + Unified Write Gate. |
| **`read_choice` / `read_score` lỏng lẻo** | `jev_client.py:1189-1231` không đối chiếu `criteria` của request gốc. | Request-Aware Response Validator trong `jev-judgment`. |
| **Ngưỡng cứng 420k tokens** | `anchor.py:35` `HIGH_WATER_PROMPT_TOKENS = 420_000`. | 4-tier Adaptive Context Meter. |
| **Retire Graphify mặc định** | `install.sh:17` `RETIRE_STANDALONE_GRAPHIFY=1`. | Chuyển thành opt-in `--retire-standalone-graphify` kèm manifest. |

### 2.2. Sổ đăng ký Thay đổi Hành vi Có chủ đích (Intentional Behavior Changes)

Bản Rust v2.0 **cố ý không tái hiện** 8 hành vi lỗi/hạn chế của v1.3.3 sau đây (phải loại khỏi danh sách lỗi khi chạy đối chiếu tương thích):
1. Không bao giờ chạy `uv tool run` hoặc tự động tải gói khi `--no-jev` / `--offline`.
2. Shard có $\ge 2$ anchor bị mất một phần trả `PARTIAL_ANCHOR_REMOVED` thay vì `ANCHOR_UNCHANGED`.
3. `read_choice` trả `None` nếu option không thuộc `criteria`; `read_score` trả `None` nếu ngoài miền `criteria`.
4. `upsert_memory_shard` không chặn ghi đồng thời bằng file lock xuyên suốt HTTP call; cho phép retry theo CAS.
5. High-water warning không cố định ở `420,000` token cho mọi host/model.
6. Hỗ trợ đầy đủ Windows (không dùng `fcntl.flock` hay `os.getuid()`).
7. Loại bỏ các pattern cá nhân hardcode trong `locate.py` (`Bridge-v\d` dòng 274, `meeting-room/attachments` dòng 900, `_p`/`_json` dòng 305); thay bằng `.gitignore` + `.jevignore`.
8. `jev install` giữ Graphify standalone trừ khi truyền tường minh `--retire-standalone-graphify`.

---

## 3. Kiến trúc tổng thể, Cargo Workspace (11 Crates) & Tổ chức tài liệu

### 3.1. Sơ đồ kiến trúc 4 lớp (11 Crates)

```mermaid
flowchart TD
    H["4 Host Platforms: Antigravity, Claude Code, Codex, Devin"] --> CLI["jev-cli (jev / jev-offline) + Thin Shims"]
    CLI --> J["jev-client (Optional online transport)"]
    CLI --> L["jev-locate (Retrieval & Impact)"]
    CLI --> A["jev-anchor (Working Memory)"]
    CLI --> M["jev-memory (Long-Term Sidecar)"]
    CLI --> HK["jev-hooks (4-Host Lifecycle Adapters)"]

    J --> JG["jev-judgment (Always built: Linter, Validators, Bands)"]
    L --> JG
    A --> JG
    M --> JG

    L --> GE["jev-graph (Tree-sitter, Rayon, Leiden, CSR Builder)"]
    GE --> SYM["jev-symbol (SymbolKey, AnchorId, Fingerprint, Trait)"]
    A --> SYM
    M --> SYM

    GE --> IDX[("Immutable Generations: snapshots/gen-*.jev + manifest.json")]
    L --> IDX

    HK --> A
    HK --> M
    J --> CORE["jev-core (gix no-net, HostSessionKey, WorktreeScope, Policy, Secrecy)"]
    JG --> CORE
    SYM --> CORE
    GE --> CORE
    L --> CORE
    A --> CORE
    M --> CORE
    HK --> CORE

    J --> ST["jev-storage (Durable state.sqlite + Cache cache.sqlite + fd-lock)"]
    A --> ST
    M --> ST
    HK --> ST
    L --> ST
```

### 3.2. Cấu trúc Cargo Workspace & Hệ thống Tài liệu Dự án

```text
jev-suite/
├── Cargo.toml                  # Workspace definition, resolver = "2", pinned crates
├── Cargo.lock
├── deny.toml                   # cargo-deny license & advisory enforcement
├── LICENSE                     # Suite license + Apache-2.0 attribution
├── NOTICE                      # Attribution cho phần chuyển thể từ graphifyy==0.9.112
│
├── crates/
│   ├── jev-core/               # Git/worktree (gix no-net), HostSessionKey, WorktreeScope, policy, secrecy
│   ├── jev-storage/            # Split SQLite (state.sqlite FULL vs cache.sqlite NORMAL), rkyv 0.8 + memmap2, fd-lock
│   ├── jev-symbol/             # AnchorId, SymbolKey, Fingerprint, AnchorState, SymbolResolver trait, LegacyV1 (NO tree-sitter)
│   ├── jev-judgment/           # Always-built: 4 primitives, schema, request-aware validator, strict linter, bands
│   ├── jev-client/             # (feature = "online") HTTP transport, retry, breaker, atomic budget, response cache
│   ├── jev-graph/              # Tree-sitter Tier 1A/1B/2, resolution_fp, ast-v2, Pure-Rust Leiden, generation CSR
│   ├── jev-locate/             # GraphIndexView, BM25/IDF, adaptive shortlist, JEV rerank, 1-hop impact, expand
│   ├── jev-memory/             # Namespace CAS, unified write gate, dual-fingerprint, conflict preservation, decay
│   ├── jev-anchor/             # 5-slot capsule, symbol pins, 4-tier adaptive meter, Auto-Shadow
│   ├── jev-hooks/              # 4 host adapters, transcript offset scanner, pending queue, 2.5s dedup
│   └── jev-cli/                # Binary entrypoint (`jev` / `jev-offline`), doctor, migrate, install, bench
│
├── docs/
│   ├── jev-suite-native-rust-runtime-blueprint.md   # Blueprint này (Architecture Frozen)
│   ├── adr/                    # ADR-001 .. ADR-008 (Tại sao chọn kiến trúc này?)
│   └── contracts/              # Đặc tả chi tiết từng contract cho Coding Agent
│       ├── cli.md, judgment-api.md, memory.md, anchor.md
│       ├── locate.md, storage.md, graph-format.md, migration.md
│       └── hooks/{antigravity.md, claude.md, codex.md, devin.md}
│
├── shims/                      # Thin Python wrappers tùy chọn tương thích ngược
├── skills/                     # SKILL.md, workflows, rules cho 4 nền tảng
├── tests/
│   ├── golden_fixtures/        # Graphify 0.9.112 golden outputs + human ground truth
│   ├── contract_v1/            # Behavioral & invariant coverage cho 79 test gốc
│   └── integration/            # Concurrency, zero-network + strace, crash recovery, Windows locks
└── benchmarks/
    ├── differential/           # Dual-track parity benchmark
    └── ablation/               # Agent task ablation harness (Nhóm A -> F)
```

### 3.3. Ngăn xếp thư viện, Quy tắc DAG & Feature Flags

- **Quy tắc DAG bắt buộc:** `jev-symbol` **tuyệt đối không phụ thuộc `tree-sitter`**; `jev-judgment` **luôn được build** kể cả ở `jev-offline`; `gix` bắt buộc `default-features = false` (tắt sạch HTTP/SSH/git transport).
- **Ngăn xếp crate chính:** `tree-sitter` (chỉ trong `jev-graph`), `rayon`, `rkyv = "0.8"` (`rkyv::access`), `memmap2`, `rusqlite` (`bundled`, `modern_sqlite`), `gix` (`default-features = false`), `ignore`, `blake3`, `sha1` (chỉ cho legacy v1), `sha2`, `secrecy`, `zeroize`, `fd-lock`, `directories`, `tokio`, `reqwest` (`rustls-tls`, `default-features = false`, chỉ trong `jev-client`), `clap`, `serde`, `serde_json`, `tracing`.
- **Feature Flags (`crates/jev-cli/Cargo.toml`):**
  - `default = ["online", "tier1a-langs", "tier1b-langs"]` -> binary `jev`.
  - `--no-default-features --features tier1a-langs,tier1b-langs` -> binary `jev-offline` (giữ `jev-judgment`, 0 network code).
  - `tier2-langs` -> bật `.scm` queries Tier 2; `daemon-experimental` -> thử nghiệm v2.x (Mục 8).

---

## 4. Kiến trúc lưu trữ 3 tầng, Generation Snapshots (`rkyv 0.8`) & Split SQLite

### 4.1. Phân tách 3 vùng lưu trữ & Phân loại Ephemeral Session State

**Bất biến cốt lõi:** Xóa toàn bộ thư mục **Cache** không bao giờ được làm mất tri thức dài hạn, anchor chủ động hay evidence.

| Vùng lưu trữ | Vị trí mặc định (`directories` / env override) | Dữ liệu chứa bên trong | Mức bảo đảm |
|---|---|---|---|
| **1. Config** | `~/.config/jev/` (`JEV_CONFIG_DIR`) | `api_key` (`0600`), `policy.json`, `config.toml` | Durable (Cấu hình) |
| **2. Durable Data** | `$XDG_DATA_HOME/jev-suite/` / `~/Library/Application Support/jev-suite/` / `%LOCALAPPDATA%\jev-suite\data` (`JEV_DATA_DIR`) | `state.sqlite` (+ WAL): `memory_shards`, `memory_anchors`, `memory_links`, `memory_store_revisions`, `anchor_capsules` (manual), `jev_budget_ledger`, `jev_budget_reservations`, `migration_runs`; `backups/`, `migrations/` | **Durable (`FULL`)** — Không mất khi xóa cache |
| **3. Rebuildable Cache** | `$XDG_CACHE_HOME/jev-suite/` (`JEV_CACHE_DIR`; nếu workspace là `$HOME` thì chuyển sang temp dir riêng theo user) | `graphs/<worktree_id>/` (`manifest.json`, `snapshots/gen-*.jev`, `ir_cache.sqlite`); `cache.sqlite`: `jev_response_cache`, `locate_artifacts`, `jev_circuit_breaker`, `telemetry_events`, `silent_hook_hourly_buckets`, `memory_seen_deliveries`, `hook_dedup`, `anchor_meters` | **Rebuildable (`NORMAL`)** |
| **3b. Ephemeral Session State (trong `cache.sqlite`)** | Nằm trong `cache.sqlite` để bảo toàn hook p95 `< 30–50 ms` và tránh tranh chấp writer với `state.sqlite` | `hook_pending_queue`, `anchor_shadow_state` | **Best-Effort Ephemeral Session State** (có thể mất nếu xóa cache/crash; không thêm DB thứ 3) |

### 4.2. Immutable Generation Snapshot Protocol & Single-Builder Lock

```text
graphs/<worktree_id>/
├── build.lock              # fd-lock per-worktree cho writer; reader KHÔNG cần giữ lock
├── manifest.json           # Nhỏ (<1 KB), đọc/ghi atomic JSON, KHÔNG mmap
├── snapshots/
│   ├── gen-000041.jev      # Bất biến sau publish; reader cũ giữ mmap an toàn
│   ├── gen-000042.jev      # Generation hiện hành
│   └── gen-000043.tmp      # Đang build; dọn nếu crash
└── ir_cache.sqlite
```

**Quy trình Writer (7 bước có Single-Builder Lock):**
1. Acquire `build.lock` (per-worktree).
2. Đọc lại `manifest.json` hiện hành.
3. Kiểm tra worktree có thực sự cần rebuild không (nếu writer khác vừa build xong thì thoát sớm).
4. Build và validate `snapshots/gen-N.tmp` bằng `rkyv 0.8` (`rkyv::access::<ArchivedCsrGraphSnapshot, rancor::Error>()`).
5. Xác minh pre/post worktree snapshot không đổi trong lúc build.
6. Atomic rename `gen-N.tmp` -> `gen-N.jev`, rồi atomic commit `manifest.json` trỏ sang `gen-N`.
7. Release `build.lock` và chạy Safe GC các generation cũ (bỏ qua êm trên Windows nếu file đang bị reader giữ `ERROR_SHARING_VIOLATION`).

**Quy trình Reader (Lock-Free + GC-Race Retry):** Reader đọc `manifest.json` -> mở `mmap` `gen-N.jev`. Nếu file vừa bị GC đúng khe hở giữa đọc manifest và `open()`, reader đọc lại `manifest.json` và retry tối đa 3 lần trước khi báo lỗi.

**5 Kịch bản Crash Recovery Tests bắt buộc:**

| Thời điểm process bị kill | Kết quả mong đợi |
|---|---|
| Đang ghi file `.tmp` | Generation cũ vẫn dùng được; `.tmp` bị bỏ qua/dọn |
| Sau khi hoàn tất snapshot `.jev`, trước publish `manifest.json` | Generation mới chưa được sử dụng |
| Sau khi publish `manifest.json` | Generation mới hợp lệ và nhất quán |
| Reader đang `mmap` khi GC chạy | Reader không crash (POSIX giữ inode; Windows GC bỏ qua file đang mở) |
| Hai writer cùng build đồng thời | Tuần tự qua `build.lock`; không ghi đè hay publish snapshot stale |

**Cấu trúc CSR Binary (`rkyv 0.8`) & Giới hạn:**

```rust
#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
#[repr(C)]
pub struct IndexHeader {
    pub magic: [u8; 8],          // b"JEVIDX02"
    pub format_version: u32,     // 2
    pub abi_flags: u32,          // endianness + ptr_width + rkyv_08_align
    pub header_checksum: [u8; 8],
    pub payload_blake3: [u8; 32],
    pub generation_id: u64,
    pub git_oid_len: u8,         // 20 (SHA-1) hoặc 32 (SHA-256)
    pub git_head_oid: [u8; 32],
    pub dirty_sig: [u8; 16],
    pub built_at_unix: u64,
    pub ast_coverage_bps: u16,   // 0..10000
}

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Clone, Copy)]
#[repr(u8)]
pub enum RelationKind { Calls = 0, ImportsFrom = 1, Inherits = 2, References = 3, IndirectCall = 4, RationaleFor = 5 }

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Clone, Copy)]
#[repr(u8)]
pub enum Confidence { Extracted = 0, Inferred = 1 }

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct CompactEdge { pub target_node: u32, pub relation: RelationKind, pub confidence: Confidence, pub source_line: u32 }

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct NodeRecord {
    pub file_id: u32,
    pub canonical_key_off: u32, pub canonical_key_len: u16,
    pub label_off: u32,         pub label_len: u16,
    pub rationale_off: u32,     pub rationale_len: u16,
    pub start_line: u32,        pub end_line: u32,
    pub community_id: u32,
    pub ast_fp: [u8; 8],        // Fast pre-filter trong CSR (KHÔNG dùng xác minh Memory)
    pub is_file_node: bool,
}

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct FileRecord { pub path_off: u32, pub path_len: u16, pub kind: u8, pub community_id: u32, pub node_range: (u32, u32) }

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct CsrGraphSnapshot {
    pub header: IndexHeader,
    pub string_arena: Vec<u8>,
    pub files: Vec<FileRecord>,
    pub nodes: Vec<NodeRecord>,
    pub out_offsets: Vec<u32>, pub out_edges: Vec<CompactEdge>,
    pub in_offsets: Vec<u32>,  pub in_edges: Vec<CompactEdge>,
    pub terms: Vec<(u32, u16)>, pub term_idf_q16: Vec<u32>,
    pub posting_offsets: Vec<u32>, pub posting_file_ids: Vec<u32>, pub posting_scores_q16: Vec<u16>,
    pub community_names: Vec<(u32, u16)>,
}
```

- **Giới hạn & Checked Conversions:** `u32` offsets (`< 4 GiB`, kiểm tra `checked_add` -> lỗi `INDEX_LIMIT_EXCEEDED`); `u16` string lengths (`<= 65,535` bytes, cắt `rationale` theo ranh giới UTF-8); `posting_scores_q16 = round(clamp(score, 0.0, 16.0) * 4095.0)`.
- **Chi phí mở & `GraphIndexView`:** `mmap` + kiểm tra `IndexHeader` tốn `< 1 ms` (mục tiêu), còn `rkyv::access` / `payload_blake3` toàn file là $O(\text{file\_size})$ — không bỏ qua validation an toàn. `jev-locate` truy xuất qua `trait GraphIndexView` (`MmapCsrView` ở v2.0; mở đường cho `BasePlusDeltaView` ở v2.x).

### 4.3. Split SQLite DDL (`state.sqlite` vs `cache.sqlite`) & Lock-Wait Budgets

| Thao tác | Database | `synchronous` | Lock-Wait Budget | Khi timeout |
|---|---|---|---|---|
| Silent lifecycle hook | `cache.sqlite` | `NORMAL` | **10–30 ms** | Fail-open trả `{}` |
| Recall thông thường | `state.sqlite` + `cache.sqlite` | `FULL` / `NORMAL` | **30–100 ms** | Hạ cấp / cảnh báo |
| Explicit Memory / Anchor write | `state.sqlite` | `FULL` | **1–3 giây** | Trả lỗi tường minh, không báo OK giả |

**`state.sqlite` (Durable Data Dir):**

```sql
CREATE TABLE IF NOT EXISTS memory_store_revisions (
    store_key           TEXT PRIMARY KEY,
    revision            INTEGER NOT NULL DEFAULT 0,
    updated_at          REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_shards (
    id                  TEXT PRIMARY KEY,
    store_key           TEXT NOT NULL,
    kind                TEXT NOT NULL CHECK (kind IN ('OWNER_PREFERENCE','HIDDEN_INVARIANT','COSTLY_DEAD_END')),
    statement           TEXT NOT NULL,
    scope               TEXT NOT NULL CHECK (scope IN ('repository','revision_bound')),
    trust               TEXT NOT NULL CHECK (trust IN ('TENTATIVE','REFERENCE_CONFIRMED','OWNER_CONFIRMED','EVIDENCE_VERIFIED')),
    status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','superseded','archived','forgotten')),
    source_commit       TEXT,
    recorded_branch     TEXT,
    evidence_raw        TEXT,
    evidence_meta_json  TEXT NOT NULL DEFAULT '{}',
    corroboration_count INTEGER NOT NULL DEFAULT 1,
    version             INTEGER NOT NULL DEFAULT 1,
    created_at          REAL NOT NULL,
    updated_at          REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mem_store_status ON memory_shards(store_key, status, kind);

CREATE TABLE IF NOT EXISTS memory_anchors (
    anchor_id           TEXT PRIMARY KEY,
    shard_id            TEXT NOT NULL REFERENCES memory_shards(id) ON DELETE CASCADE,
    anchor_idx          INTEGER NOT NULL,
    file_path           TEXT NOT NULL,
    symbol_name         TEXT,
    canonical_key       TEXT,
    signature_hash      TEXT,
    fp_v1_legacy        TEXT,
    fp_v2_ast           TEXT,
    last_state          TEXT NOT NULL DEFAULT 'ANCHOR_UNCHANGED',
    UNIQUE(shard_id, anchor_idx)
);
CREATE INDEX IF NOT EXISTS idx_mem_anchor_file ON memory_anchors(file_path, symbol_name);
CREATE INDEX IF NOT EXISTS idx_mem_anchor_ckey ON memory_anchors(canonical_key);

CREATE TABLE IF NOT EXISTS memory_links (
    src_shard_id        TEXT NOT NULL REFERENCES memory_shards(id) ON DELETE CASCADE,
    dst_shard_id        TEXT NOT NULL REFERENCES memory_shards(id) ON DELETE CASCADE,
    link_type           TEXT NOT NULL CHECK (link_type IN ('conflicts_with','supersedes_candidate','superseded_by')),
    PRIMARY KEY (src_shard_id, dst_shard_id, link_type)
);

CREATE TABLE IF NOT EXISTS anchor_capsules (
    scope_key           TEXT PRIMARY KEY,              -- WorktreeSessionScope hash
    platform            TEXT NOT NULL,
    repo_root           TEXT NOT NULL,
    worktree_id         TEXT NOT NULL,
    branch              TEXT,
    task_id             TEXT,
    session_id          TEXT,
    role                TEXT,
    handoff             INTEGER NOT NULL DEFAULT 0,
    needs_reinject      INTEGER NOT NULL DEFAULT 0,
    capsule_json        TEXT NOT NULL,
    rendered_markdown   TEXT NOT NULL,
    git_snapshot_json   TEXT NOT NULL,
    injected_sessions   TEXT NOT NULL DEFAULT '[]',
    saved_at            REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS jev_budget_ledger (
    task_session_key    TEXT PRIMARY KEY,
    requests_used       INTEGER NOT NULL DEFAULT 0,
    input_tokens_used   INTEGER NOT NULL DEFAULT 0,
    cost_nano_usd_used  INTEGER NOT NULL DEFAULT 0,
    updated_at          REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS jev_budget_reservations (
    reservation_id      TEXT PRIMARY KEY,
    task_session_key    TEXT NOT NULL,
    state               TEXT NOT NULL CHECK (state IN ('RESERVED','IN_FLIGHT','SETTLED','UNKNOWN','RELEASED')),
    reserved_requests   INTEGER NOT NULL,
    reserved_tokens     INTEGER NOT NULL,
    reserved_nano_usd   INTEGER NOT NULL,
    actual_nano_usd     INTEGER,
    created_at          REAL NOT NULL,
    expires_at          REAL NOT NULL,
    settled_at          REAL
);

CREATE TABLE IF NOT EXISTS migration_runs (
    run_id              TEXT PRIMARY KEY,
    source_version      TEXT NOT NULL,
    backup_dir          TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('in_progress','completed','rolled_back')),
    summary_json        TEXT NOT NULL,
    started_at          REAL NOT NULL,
    finished_at         REAL
);

CREATE TABLE IF NOT EXISTS schema_migrations (
    version             INTEGER PRIMARY KEY,
    applied_at          REAL NOT NULL
);
```

**`cache.sqlite` (Rebuildable Cache Dir):** Gồm `anchor_meters` (PK `host_session_key`), `hook_pending_queue` (UNIQUE `(host_session_key, text_hash)` — *Best-Effort Ephemeral*), `anchor_shadow_state` (PK `scope_key` — *Best-Effort Ephemeral*), `memory_seen_deliveries` (PK `(delivery_scope_hash, shard_id)`), `hook_dedup`, `locate_artifacts`, `jev_response_cache` (kèm `policy_scope`), `jev_circuit_breaker`, `telemetry_events`, `silent_hook_hourly_buckets` (giữ tối đa 168 giờ UTC).

---

## 5. Unified Code Intelligence Engine (`jev-graph`), `jev-symbol` & AST-v2 Contract

### 5.1. Phần giữ lại từ `graphifyy==0.9.112` & Chiến lược ngôn ngữ

- **Giữ lại & chuyển thể:** Quy tắc trích xuất symbol/scope (`extract.py`, `extractors/*`), cross-file resolution & interface dispatch (`resolution.py`, `go_dispatch.py`, `cpp_resolution.py`), `rationale_for` docstring edges, incremental manifest & deletion reconciliation (`watch.py`, `cache.py`), và Pure-Rust Leiden thay `networkx`/`graspologic`.
- **Loại bỏ hoàn toàn:** HTML/SVG visualization, multimedia/PDF/office/video extractors, Neo4j/FalkorDB exporters, MCP server, standalone installer, LLM extraction backends.
- **Phân đợt ngôn ngữ:**
  - **Tier 1 — Phase 2A:** Python, TypeScript/TSX, JavaScript/JSX, Rust.
  - **Tier 1 — Phase 2B:** Go, Java, C#, C/C++, Bash/Shell (có thể đảo thứ tự theo codebase chính).
  - **Tier 2 (`tier2-langs`):** Ruby, PHP, Swift, Kotlin, Scala, SQL, Dart, Elixir, Lua, Zig, HCL, YAML/JSON/TOML, Markdown (`.scm` queries dùng chung).
  - **Tier 3 (Fallback):** `.command`, extensionless scripts, DSL (lexical/brace + literal scanner).

### 5.2. Resolution-Aware Incremental Dependency Invalidation

`ir_cache.sqlite` lưu cả `body_fp` (cập nhật local edges & kiểm tra Memory drift) và `resolution_fp` (exports, imports, re-exports, inferred return/type hints, inheritance/trait impls, macros, build manifests). Khi không chắc chắn một thay đổi có ảnh hưởng xuyên file hay không, engine chọn **invalidation bảo thủ** (*parse lại thừa tốt hơn graph sai*).

```mermaid
flowchart TD
    A["1. Quét thay đổi Git + mtime/blake3"] --> B["2. Parse song song bằng Rayon"]
    B --> C["Cập nhật body_fp -> Local edges & Memory drift"]
    B --> D{"3. resolution_fp hoặc manifest đổi?"}
    D -- Có hoặc Không chắc chắn --> E["4. Reverse dependency invalidation qua file_deps"]
    E --> F["Re-resolve các importer bị ảnh hưởng tới khi ổn định"]
    D -- Chắc chắn Không --> G["5. Giữ nguyên cross-file edges"]
    F --> H["6. Pure-Rust Leiden (khi edge delta > 5%)"]
    G --> H
    H --> I["7. Publish immutable gen-*.jev + manifest.json"]
```

### 5.3. Symbol Identity (`jev-symbol`) & AST-v2 Structural Fingerprint Contract

1. **Ba thực thể định danh tách biệt:**
   - `NodeId(u32)`: Địa chỉ tạm trong một generation CSR snapshot.
   - `SymbolKey`: Địa chỉ logic hiện tại: `<rel_path>::<container_chain>.<symbol_name>#<kind>[#<sig_hash>]`. Sử dụng **`sig_hash` / discriminator đặc thù theo ngôn ngữ** (thay cho `#arity`) để phân biệt overloaded methods cùng số tham số (ví dụ `void process(String)` vs `void process(Integer)` trong Java/C++/TS).
   - `AnchorId`: Danh tính bền vững (`anc_<blake3>`) của Memory Anchor.
2. **AST-v2 Canonical Serialization:**
   - Pre-order walk trên cây Tree-sitter với **explicit node boundaries & length-prefixed frames** (tránh 2 cây khác nhau nối chuỗi ra cùng byte stream).
   - Bảo toàn: `node_kind`, quan hệ cha–con, `field_name`, thứ tự node, identifier/operator/literal, decorator/attribute, và allowlist pragma/directive có nghĩa thực thi (`# type:`, `//go:`, `#[...]`, `@ts-`).
   - Định dạng: `ast-v2:<lang>:<normalizer_ver>:<grammar_epoch>:<blake3_128>`. Chỉ tăng `grammar_epoch` khi compatibility corpus chứng minh AST thay đổi.
3. **Bất biến Parse Error & Ranh giới nhận thức:**
   - Nếu subtree của symbol hoặc scope chứa nó có node Tree-sitter **`ERROR` hoặc `MISSING`**, tuyệt đối **không** xác nhận `ANCHOR_UNCHANGED`; trả về `VERIFICATION_UNAVAILABLE` (lý do `parse_error`).
   - `ANCHOR_UNCHANGED` chỉ chứng minh *local AST stability*, không chứng minh callee ở file khác giữ nguyên hành vi runtime.
4. **7 Trạng thái `AnchorState` & Hot-Path Rule:** `ANCHOR_UNCHANGED`, `CODE_MODIFIED_SINCE_SAVED`, `PARTIAL_ANCHOR_REMOVED`, `TARGET_REMOVED`, `RELOCATION_CANDIDATE`, `AMBIGUOUS_TARGET`, `VERIFICATION_UNAVAILABLE`. Tìm kiếm `RELOCATION_CANDIDATE` chỉ chạy ở lệnh chủ động (`jev memory doctor` / `jev locate`), **không bao giờ chạy trên hook hot path**.

### 5.4. Per-File Capability Metadata & Deterministic Leiden

Output `jev locate` trả metadata năng lực theo từng file (`language`, `analysis_tier`, `parse_status`, `symbol_resolution`, `call_graph`, `unresolved_references`). Pure-Rust Leiden chạy sau bước resolution, không dùng parallel floating-point reductions để bảo đảm determinism.

---

## 6. Đặc tả Contract chi tiết 4 phân hệ & Hệ thống Lifecycle Hooks

### 6.1. `jev-judgment` & `jev-client`

- **`jev-judgment` (luôn build):** 4 primitives (`noul`, `choice`, `score`, `box`), `noul_band(low=0.30, high=0.70)`, `ValidationMode::Strict|Warn|Off`, và **Request-Aware Response Validator** (đối chiếu `picked` / `score` với `criteria` của request gốc).
- **Provider Endpoints, Retry, Circuit Breaker & 7 Exit Codes (`jev-client`):**
  - `openrouter`: `https://openrouter.ai/api/alpha/decisions` (verify `/api/v1/auth/key`, default `typesafe/jev-1.14`).
  - `typesafe`: `https://api.typesafe.ai/v1/systemone` (verify `/v1/models`, default `jev-1.14.0`, danger-zone headers cho images/long-context).
  - Retry: `max_retries = 2`, exponential backoff (`1s`, `2s`), `Retry-After` cap `15s`. HTTP `401/402/403` và `429` cạn quota/credit kích hoạt Circuit Breaker (TTL `900s`, tự xóa khi `verify` thành công hoặc file key thay đổi).
  - 7 Exit Codes: `0 (OK)`, `2 (KEY_MISSING)`, `10 (KEY_UNAVAILABLE)`, `11 (RATE_LIMITED)`, `12 (BAD_REQUEST)`, `13 (TRANSIENT_ERROR)`, `14 (POLICY_BLOCKED)`.
- **Atomic Budget Reservation State Machine (`i64` nano-USD):**

```mermaid
stateDiagram-v2
    [*] --> Reserved
    Reserved --> Released: "Chua gui request / huy truoc mang"
    Reserved --> InFlight: "Bat dau gui HTTP request"
    InFlight --> Settled: "Nhan response va chot actual usage (idempotent)"
    InFlight --> Unknown: "Process crash hoac network timeout"
    Unknown --> Settled: "Reconcile usage hoac giu chi phi du phong"
    Settled --> [*]
    Released --> [*]
```

  - Khi hết TTL: chỉ `RESERVED` mới được tự động hoàn trả toàn bộ; `IN_FLIGHT` chuyển sang `UNKNOWN` và **không tự động hoàn trả toàn bộ budget** để tránh vượt hạn mức khi server đã xử lý request trước lúc client crash. Mọi HTTP retry có tính phí đều hạch toán vào ngân sách; settlement phải idempotent.
- **Policy-Before-Cache:** Chạy `evaluate_outbound_policy()` trước khi tra cache; cache key là canonical hash của `(provider, endpoint, model_revision, protocol_version, validator_version, canonical_request, policy_scope)` và chỉ cache response đã qua validator.

### 6.2. `jev-locate`

- **CLI Flags & Mặc định:** `--goal`, `--terms`, `--check` (repeatable), `--repo .`, `--scope`, `--top 6`, `--wide-limit 40`, `--deep-limit 10`, `--threshold 0.32`, `--workers 8`, `--include-docs`, `--sync-graph`, `--no-jev`, `--offline`, `--no-memory`, `--detail brief|compact|impact|full` (mặc định `compact`), `--json`, và `jev locate expand <result_id> --section impact|callers|deps|tests|peers|memory|full` (TTL 24h, `STALE_RESULT`).
- **Pipeline Stage 0–3 trên `GraphIndexView`:** Inverted/BM25/IDF harvest + dirty merge -> JEV 2-pass rerank + Adaptive Shortlist Expansion khi `any_candidate_relevant < 0.15` -> 1-hop CSR impact $O(\text{deg})$ + SQLite Memory join. Công thức relevance:

$$
R = 0.50 \cdot P(\text{implements\_goal}) + 0.30 \cdot P(\text{must\_read}) + 0.20 \cdot \bigl(1 - P(\text{unrelated\_noise})\bigr)
$$

  *(cộng custom checks trọng số 40% nếu có, và low-confidence fallback khi không candidate nào đạt ngưỡng).*

### 6.3. `jev-memory`

- **Optimistic Concurrency với Namespace Revision CAS:** Read `(store_revision, candidates)` -> Unified Write Gate + JEV semantic evaluation **bên ngoài** lock -> `BEGIN IMMEDIATE` kiểm tra `memory_store_revisions.revision == expected_rev` -> commit & tăng `revision`.
- **Rich Evidence & Authority Ranks:** `OWNER_CONFIRMED` / `EVIDENCE_VERIFIED` = 3, `REFERENCE_CONFIRMED` = 2, `TENTATIVE` = 1. Commit verification (`git rev-parse --verify <sha>^{commit}`, merge commit diff `^1`, `--root -M -z`) chỉ nâng `REFERENCE_CONFIRMED` khi `commit_exists && touches_anchor` (không dùng keyword heuristics).
- **Công thức Decay:**

$$
\text{weight}(t) = \min\Bigl(1.2,\; \min\bigl(1.35,\; 1.0 + 0.08 \cdot (c - 1)\bigr) \cdot 2^{-t / H}\Bigr)
$$

  *(trong đó $c$ là `corroboration_count`, $H = 90$ ngày cho trust mạnh và $H = 14$ ngày cho `TENTATIVE`)*.
- **Multi-Anchor & Purge:** Trả `PARTIAL_ANCHOR_REMOVED` khi mất một phần anchor; bảo toàn `[UNRESOLVED_CONFLICT]`; phân biệt `forget` (soft delete), `purge` (xóa active DB), `purge --secure` (`secure_delete` + `WAL checkpoint(TRUNCATE)` + `VACUUM` + cảnh báo SSD/backup).

### 6.4. `jev-anchor` & `jev-hooks`

- **Anchor Capsule Contract:** 5 slots (`user_constraints`, `pinned_locations`, `dead_ends`, `completed_evicted`, `next_atomic_steps`), trần `2,200` ký tự (~550 token), `MAX_EVICTED_ITEM_CHARS = 160`, `AUTO_EXPIRE_SECONDS = 18h`, **JEV Quality-Audit Thresholds** (`concrete_anchors >= 0.35`, `resumable_handoff >= 0.35`, `concise_eviction >= 0.30`), và deterministic pre-save pin verification.
- **Session Keys & 4-Tier Adaptive Meter:** `HostSessionKey(platform, session_id)` cho `anchor_meters`/`hook_pending_queue`; `WorktreeSessionScope` cho `anchor_capsules`/`anchor_shadow_state`. Adaptive meter theo thứ tự: (1) Host usage + window -> (2) Configured model window -> (3) Transcript delta có độ tin cậy -> (4) Milestone/tool-call checkpoint khi không rõ window.
- **Delivery Semantics & 4 Host Adapters:** Cam kết **best-effort at-least-once trong phạm vi kiểm soát của suite** + dedup ID/`state_sig` (commit `delivered` sau khi emit stdout).
  - **Antigravity (`~/.gemini/config/hooks.json`, key `jev_anchor`):** `SessionStart`, `PreInvocation`, `PostToolUse`; trả `injectSteps`; `PostToolUse` in `{}` và đẩy vào `hook_pending_queue` (*Best-Effort Ephemeral*); quét transcript JSONL theo byte offset + inode (`SYSTEM/CHECKPOINT`, `PLANNER_RESPONSE`).
  - **Claude Code (`~/.claude/settings.json`):** `SessionStart`, `UserPromptSubmit`, `PostToolUse`, `PreCompact` -> `hookSpecificOutput.additionalContext`.
  - **OpenAI Codex `0.167+` (`~/.codex/hooks.json`):** `SessionStart`, `UserPromptSubmit`, `PostToolUse`, `PreCompact`, `PostCompact` (5s dedup giữa Pre/PostCompact).
  - **Devin CLI (`~/.config/devin/config.json`, `.devin/hooks.v1.json`):** `SessionStart`, `UserPromptSubmit`, `PostToolUse`, `PostCompaction` (2.5s stdin hash dedup).

---

## 7. Giao diện CLI thống nhất, Bảo mật & Zero-Network 3 lớp

| Lệnh v1.3.3 | Lệnh Native `jev` v2.0 | Ghi chú |
|---|---|---|
| `python3 locate.py ...` / `expand` | `jev locate ...` / `jev locate expand <id>` | Giữ nguyên cờ & JSON/Markdown contracts |
| `python3 anchor.py save\|quick-save\|show\|status\|clear\|telemetry\|hook` | `jev anchor save\|quick-save\|show\|status\|clear\|telemetry` & `jev hook` | Thêm `--verify-pins` |
| `python3 memory.py remember\|distill\|recall\|list\|status\|forget\|prune\|export\|import` | `jev memory ...` + `purge [--secure]` | Thêm `jev memory doctor` cho relocation |
| `python3 jev_client.py verify\|lint\|decide\|batch\|policy` | `jev verify\|lint\|decide\|batch\|policy` | `lint` chạy được cả trên `jev-offline` |
| *(Mới)* | `jev index build\|update\|status\|inspect`, `jev doctor`, `jev migrate`, `jev benchmark`, `jev install\|uninstall` | Thay thế `install.sh` và quản trị engine |

- **Zero-Network 3 lớp (`jev-offline` giữ lại `jev-judgment`):**
  1. *Compile-time:* Loại `jev-client`; `gix` `default-features = false`; check `cargo tree` toàn workspace chống feature unification.
  2. *Runtime:* `evaluate_outbound_policy()` + `--offline` chặn mọi network capability.
  3. *Behavioral:* `unshare -n` + `strace -f -e trace=network` (syscall allowlist) + test installer offline trên Linux CI.
- **Bảo mật:** `secrecy::SecretString` + `zeroize`, file key `0600`, secret scrubbing, zero-repo-footprint.

---

## 8. Chính sách Background Daemon (Standalone-First, Daemon-Later)

Giữ **Standalone CLI + `memmap2` Generation Snapshots + SQLite WAL** làm mặc định. Chỉ cân nhắc `jev-daemon` (`daemon-experimental`) ở v2.x khi benchmark trên monorepo `> 50,000` files chứng minh warm open + query p95 `> 80 ms`, hoặc có $\ge 4$ agent song song liên tục gây chi phí quét dirty worktree đáng kể.

---

## 9. Migration v1.3.x sang v2.0, `LegacyV1Resolver`, Cutover & Downgrade Safety

1. **Giải pháp `LegacyV1Resolver` Hybrid Bridge (vá rủi ro CPython `ast.dump()`):**
   - Trong `memory.py:279-334`, fingerprint Python `.py`/`.pyi` băm trực tiếp `ast.dump(matched_node, annotate_fields=True, include_attributes=False)` của CPython — không nên port mù serializer của CPython sang Rust.
   - **Non-Python v1 anchors:** Tái hiện 100% thuần Rust trong `jev-symbol` (brace normalizer, regex fallback, `file_sha1:`).
   - **Python v1 anchors:** Dùng **migration-only Python compatibility bridge** tùy chọn (chỉ gọi `python3` 1 lần trong `jev migrate --from-v1` trên cùng buffer `&[u8]` để xác minh `fp_v1_legacy` -> ghi nhận snapshot đã xác minh -> nâng cấp sang `ast-v2` khi có `jev-graph`). Nếu không có Python lúc migrate -> giữ nguyên shard ở trạng thái `VERIFICATION_UNAVAILABLE`. (*Zero-Python runtime không cấm dùng Python cho công cụ migration/test một lần*).
2. **Same-Bytes Dual-Fingerprint & Idempotency:** Đọc 1 lần vào buffer `&[u8]` cho cả v1 & `ast-v2`; nâng cấp độc lập từng anchor; ghi vết vào `migration_runs`.
3. **Cutover & Downgrade Safety (2 tình huống tách biệt):**
   - **Trước cutover:** Chạy trong maintenance mode và **vô hiệu hóa hook v1 trước khi cutover** để ngăn hai runtime ghi song song vào 2 bộ storage. Nếu lỗi -> `jev migrate --rollback <run_id>` khôi phục nguyên trạng v1.
   - **Sau cutover (đã phát sinh dữ liệu v2 mới):** Tuyệt đối không rollback phá hủy âm thầm. Bắt buộc chụp snapshot bằng **SQLite Online Backup API** (không copy thô file `.sqlite` đang mở WAL) và export dữ liệu mới (`jev memory export`) trước khi downgrade.

---

## 10. Lộ trình triển khai chính thức (Phase 0–4) & 8 ADRs

### 10.1. Phase 0 — Engineering Readiness (18 Đầu việc)

- **Foundation:** [ ] Cài Rust toolchain & pin version; [ ] Khởi tạo Git repo & Cargo workspace; [ ] Lưu baseline v1.3.3 bất biến; [ ] Đo baseline telemetry (`anchor.py telemetry`) & hiệu năng Python.
- **Contract Freeze:** [ ] Tạo 8 ADR (`docs/adr/`); [ ] Trích xuất `docs/contracts/` (CLI, JSON, 4 host hooks); [ ] Ghi Intentional Behavior Changes Register; [ ] Lập ma trận bao phủ 79 test gốc.
- **Correctness Contracts:** [ ] Chốt `LegacyV1Resolver` hybrid bridge; [ ] Chốt budget reservation state machine; [ ] Chốt single-builder generation protocol; [ ] Chốt durability `hook_pending_queue`/`anchor_shadow_state`; [ ] Chốt migration rollback & post-cutover downgrade semantics.
- **Golden Harness:** [ ] Xuất Graphify 0.9.112 golden fixtures; [ ] Tạo human-verified ground truth; [ ] Tạo mutation & adversarial fixtures; [ ] Chuẩn hóa differential comparison; [ ] Định nghĩa performance benchmark protocol.
- **Exit Gate Phase 0:** Trả lời chính xác 3 câu hỏi: (1) Hành vi nào cần bảo toàn? (2) Hành vi nào cố ý thay đổi? (3) Kiểm chứng bằng harness nào?

### 10.2. Thứ tự triển khai Vertical Slice cho Phase 1

```mermaid
flowchart TD
    C["jev-core: Identity, Paths, Policy"] --> S["jev-storage: Split SQLite, Transactions"]
    C --> J["jev-judgment: Schema, Validation, Linter"]
    S --> Y["jev-symbol: Identity, Legacy Contract"]
    J --> T["jev-client: Transport, Budget State Machine"]
    Y --> M["jev-memory: Evidence, Namespace CAS"]
    T --> A["jev-anchor: Capsule, 4-Tier Meter"]
    M --> H["jev-hooks: 4 Host Adapters, Delivery"]
    A --> H
    H --> CLI["jev-cli: Integrated Vertical-Slice Runtime"]
```

*(Tạo `jev-cli` skeleton sớm để test từng vertical slice ngay khi `jev-core` + `jev-storage` + `jev-judgment` ổn định.)*

### 10.3. Phases 1–4 & 8 Architecture Decision Records (`docs/adr/`)

- **Phase 1 (Native Cognitive Core):** `jev-core`/`jev-storage`/`jev-symbol` -> `jev-judgment`/`jev-client` -> Memory/Anchor/Hooks -> Hybrid LegacyV1 -> Migration/Rollback -> Hook latency & concurrency soak tests.
- **Phase 2 (Native Code Intelligence):** Tier 1A (Py/TS/JS/Rust) -> Resolution-aware invalidation -> Validated `rkyv 0.8` CSR + `GraphIndexView` -> Tier 1B (Go/Java/C#/C/C++/Bash) -> Deterministic Leiden + per-file capability -> Dual-track parity & mutation tests.
- **Phase 3 (Native Locate & Integration):** Inverted index + BM25/IDF -> JEV rerank + adaptive shortlist -> CSR 1-hop impact -> Kết nối `jev-graph` vào `jev-symbol` cho Memory/Anchor -> Progressive disclosure -> Gỡ bỏ Graphify runtime.
- **Phase 4 (Production Readiness):** Cross-platform packaging + Installer v2.0 -> 3-layer zero-network + `strace` -> Crash recovery tests -> Agent ablation benchmark -> Calibrate performance budgets -> Go/No-Go gate.

| ADR | Nội dung |
|---|---|
| **ADR-001** | Native Rust Runtime & Standalone-First (`GraphIndexView`, điều kiện daemon v2.x) |
| **ADR-002** | 3-Tier Storage, Split SQLite (`FULL` vs `NORMAL`) & Ephemeral Session State |
| **ADR-003** | Immutable Graph Generations, Single-Builder `build.lock` & `rkyv 0.8` Limits |
| **ADR-004** | Symbol Identity (`#sig_hash`), `ast-v2` (`ERROR`/`MISSING`), Hybrid Migration & Downgrade |
| **ADR-005** | Optimistic Namespace CAS (`memory_store_revisions`) & Budget Reservation State Machine |
| **ADR-006** | Zero-Network 3-Layer Enforcement (`gix` no-net, `strace`) & `jev-judgment` Split |
| **ADR-007** | Host Lifecycle Contracts, `HostSessionKey` vs `WorktreeSessionScope`, Delivery Semantics |
| **ADR-008** | Language Tiers (2A/2B), Resolution-Aware Invalidation & Dual-Track Parity |

---

## 11. Khung kiểm thử, Ma trận 79 Test, Dual-Track Parity & Benchmark

1. **Chuyển đổi bộ 79 test gốc (`test_anchor_and_hooks.py` 35, `test_jev_client.py` 11, `test_locate.py` 13, `test_memory_sidecar.py` 20):** Vì 4 file có tổng cộng **133 `mock.patch`** và gọi trực tiếp hàm nội bộ Python, không thể bọc nguyên trạng làm black-box test. Chuyển đổi theo nguyên tắc **100% behavioral & invariant coverage**:
   - CLI & hook behavior -> Black-box contract tests trên binary `jev`.
   - Logic nội bộ -> Rust unit tests tương đương.
   - HTTP, Graphify & fault injection -> Integration tests với fake transport, fixtures và test doubles.
2. **Dual-Track Parity (không coi Graphify là chân lý tuyệt đối):**
   - *Track 1 (Regression vs Graphify 0.9.112):* Chuẩn hóa graph trước khi so (bỏ timestamp/duration/result_id/abs_path); **Symbol recall/precision $\ge 98\%$** và **cross-file link parity $\ge 95\%$** đo **riêng từng loại edge** (`calls`, `imports_from`, `inherits`, `references`) theo từng ngôn ngữ Tier 1; so community theo **partition membership** thay vì raw ID.
   - *Track 2 (Ground Truth & Mutation):* Human-verified fixtures (không phạt khi Rust sửa lỗi Graphify), mutation tests, adversarial fixtures, real-repo E2E tests.
3. **Mục tiêu hiệu năng (Design Targets — chưa đo thực tế):** Cold indexing 2–5×; Incremental indexing 5–20×; Warm offline Locate 5–20×; CSR traversal 3–10×; Memory recall 5–20×; CLI `< 30 ms`; Hook p95 `< 50 ms`; RAM graph giảm 30–60%; Offline network: **0 tuyệt đối**. Tuân theo Định luật Amdahl:

$$
S = \frac{1}{(1 - p) + \frac{p}{s}}
$$

4. **Agent Ablation Benchmark (Nhóm A → F):** Đo 12 metrics qua nhiều phiên liên tiếp và forced compaction, trọng tâm là **Task Success Rate**, **Regression Rate**, **Memory-Induced Error Rate**, **Anchor Retention Rate**, **JEV Brier Score**, và **Total Cost per Successful Task**.

---

## 12. Quản trị rủi ro kỹ thuật & Tuân thủ giấy phép

- **Rủi ro trọng yếu:** CPython `ast.dump()` mismatch -> Hybrid migration bridge; Concurrent builders -> `build.lock`; Crash sau HTTP request -> `IN_FLIGHT`/`UNKNOWN` budget state machine; Dual-write v1/v2 khi cutover -> vô hiệu hóa hook v1 trước cutover + SQLite Online Backup API khi downgrade; Parse-error AST -> `VERIFICATION_UNAVAILABLE`; Rò rỉ mạng -> `gix` no-net + `strace` CI.
- **Giấy phép:** Bảo toàn bản quyền, `LICENSE` và `NOTICE` cho phần chuyển thể từ `graphifyy==0.9.112` (**Apache-2.0**); kiểm soát toàn bộ dependency bằng `cargo-deny` trong CI.

---

## 13. Tiêu chí Go/No-Go (Engineering Preview vs GA) & Checklist Phase 0

| Cấp phát hành | Điều kiện bắt buộc (Go/No-Go Gate) |
|---|---|
| **Engineering Preview (EP)** | 100% behavioral coverage của 79 test gốc (trừ Intentional Behavior Changes) + regression mới; Dual-Track Parity Gate ($\ge 98\%$ symbol, $\ge 95\%$ per-edge-type) cho Tier 1A/1B; 5 crash recovery tests generation snapshots + budget `IN_FLIGHT` crash test pass; `jev-offline` pass trong `unshare -n` + `strace` 0 network syscalls; `jev migrate` idempotent + `--rollback` / Online Backup pass; Cross-Platform CI (macOS/Linux/Windows) + `cargo-deny` sạch. |
| **General Availability (GA)** | Toàn bộ tiêu chí **EP**; đạt performance & memory budgets đã hiệu chuẩn (hook p95 `< 50 ms`, warm locate, memory recall); Agent Ablation Benchmark xác nhận **không suy giảm Task Success Rate** và cải thiện **Total Cost per Successful Task**. |

### Checklist khởi động Tuần 1 (Phase 0 trên máy hiện tại)

1. [ ] Cài đặt Rust toolchain qua `rustup` (`rustc`, `cargo`, `clippy`, `rustfmt`, `cargo-deny`).
2. [ ] Khởi tạo Git repository tại `/Users/os_hanv/JEV_Suite` (kèm `.gitignore` chuẩn Rust `target/`).
3. [ ] Chạy `anchor.py telemetry` và script đo baseline hiệu năng Python v1.3.3 trên `jev-suite-installer/`.
4. [ ] Tạo `docs/adr/` (8 ADR) và `docs/contracts/` (CLI, JSON, Storage, Symbol, Migration, 4 Host Hooks), đồng thời dùng `graphifyy==0.9.112` tại `~/.local/share/uv/tools/graphifyy/bin/python` xuất bộ Golden Fixtures.
