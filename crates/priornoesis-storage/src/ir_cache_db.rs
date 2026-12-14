use crate::graph_store::{GraphWorktreeLayout, WorktreeDirHandle};
use crate::locks::{WorktreeBuildGuard, WorktreeBuildLock, WorktreeBuildLockHandle};
use crate::StorageError;
use priornoesis_core::now_unix_secs;
use rusqlite::{params, Connection, OpenFlags};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::Duration;
use thiserror::Error;

pub const IR_CACHE_SCHEMA_VERSION: i64 = 3;
pub const IR_CACHE_BUSY_TIMEOUT_MS: u64 = 25;

pub const MAX_IR_CACHE_DB_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_IR_CACHE_WAL_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_IR_CACHE_SHM_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_CACHED_FILES: usize = 250_000;
pub const MAX_CACHED_MANIFESTS: usize = 10_000;
pub const MAX_FILE_DEPS: usize = 2_000_000;
pub const MAX_UNRESOLVED_WAITERS: usize = 1_000_000;
pub const MAX_BLOB_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_TOTAL_HYDRATED_BYTES: usize = 512 * 1024 * 1024;

const DB_FILE_NAME: &str = "ir_cache.sqlite";
const WAL_FILE_NAME: &str = "ir_cache.sqlite-wal";
const SHM_FILE_NAME: &str = "ir_cache.sqlite-shm";
const LOCK_FILE_NAME: &str = "build.lock";
const MAX_BUILD_LOCK_BYTES: u64 = 1024 * 1024;

const IR_CACHE_SCHEMA_V3: &str = r#"
CREATE TABLE IF NOT EXISTS cache_meta (
    id                      INTEGER PRIMARY KEY CHECK (id = 1),
    worktree_id             TEXT NOT NULL,
    builder_semantics_ver   INTEGER NOT NULL,
    ir_codec_version        INTEGER NOT NULL,
    normalizer_ver          INTEGER NOT NULL,
    py_grammar_epoch        INTEGER NOT NULL,
    ts_grammar_epoch        INTEGER NOT NULL,
    js_grammar_epoch        INTEGER NOT NULL,
    rs_grammar_epoch        INTEGER NOT NULL,
    grammar_epochs_json     TEXT NOT NULL,
    grammar_epochs_blake3   TEXT NOT NULL,
    enabled_langs_mask      INTEGER NOT NULL,
    resolution_profile_id   INTEGER NOT NULL,
    last_generation_id      INTEGER NOT NULL DEFAULT 0,
    last_dirty_sig_hex      TEXT NOT NULL DEFAULT '',
    community_state_blake3  TEXT NOT NULL DEFAULT '',
    community_state_blob    BLOB,
    updated_at_unix         INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS cached_manifests (
    rel_path                TEXT PRIMARY KEY,
    partition               TEXT NOT NULL CHECK (length(partition) > 0 AND partition NOT GLOB '*[^a-z0-9_]*'),
    content_blake3          TEXT NOT NULL,
    raw_bytes               BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS cached_files (
    rel_path                TEXT PRIMARY KEY,
    partition               TEXT NOT NULL CHECK (length(partition) > 0 AND partition NOT GLOB '*[^a-z0-9_]*'),
    content_blake3          TEXT NOT NULL,
    body_fp                 TEXT NOT NULL,
    file_resolution_fp      TEXT NOT NULL,
    resolution_fp           TEXT NOT NULL,
    resolution_completeness TEXT NOT NULL CHECK (resolution_completeness IN ('complete','conservative_approximate')),
    parse_status            TEXT NOT NULL,
    parse_error_count       INTEGER NOT NULL,
    has_wildcard_import     INTEGER NOT NULL,
    parsed_payload_blake3   TEXT NOT NULL,
    parsed_payload          BLOB NOT NULL,
    resolved_payload_blake3 TEXT NOT NULL,
    resolved_payload        BLOB NOT NULL,
    updated_at_unix         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cached_files_partition ON cached_files(partition);

CREATE TABLE IF NOT EXISTS file_deps (
    src_file                TEXT NOT NULL REFERENCES cached_files(rel_path) ON DELETE CASCADE,
    dst_file                TEXT NOT NULL REFERENCES cached_files(rel_path) ON DELETE CASCADE,
    PRIMARY KEY (src_file, dst_file)
);
CREATE INDEX IF NOT EXISTS idx_file_deps_dst ON file_deps(dst_file, src_file);

CREATE TABLE IF NOT EXISTS cached_dep_groups (
    rel_path                TEXT NOT NULL REFERENCES cached_files(rel_path) ON DELETE CASCADE,
    group_kind              TEXT NOT NULL,
    group_key               TEXT NOT NULL,
    role                    TEXT NOT NULL,
    PRIMARY KEY (rel_path, group_kind)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_cached_dep_groups_lookup ON cached_dep_groups(group_kind, group_key, role);

CREATE TABLE IF NOT EXISTS unresolved_waiters (
    waiter_key              TEXT NOT NULL,
    waiting_file            TEXT NOT NULL REFERENCES cached_files(rel_path) ON DELETE CASCADE,
    PRIMARY KEY (waiter_key, waiting_file)
);
CREATE INDEX IF NOT EXISTS idx_waiters_file ON unresolved_waiters(waiting_file);
"#;

#[cfg(unix)]
#[derive(Debug, Default)]
struct LifecycleState {
    active_handles: usize,
    resetting: bool,
}

#[cfg(unix)]
static IR_CACHE_LIFECYCLE: LazyLock<Mutex<HashMap<(u64, u64), LifecycleState>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrCacheLimits {
    pub max_db_bytes: u64,
    pub max_wal_bytes: u64,
    pub max_shm_bytes: u64,
    pub max_cached_files: usize,
    pub max_cached_manifests: usize,
    pub max_file_deps: usize,
    pub max_unresolved_waiters: usize,
    pub max_blob_bytes: usize,
    pub max_total_hydrated_bytes: usize,
}

impl Default for IrCacheLimits {
    fn default() -> Self {
        Self {
            max_db_bytes: MAX_IR_CACHE_DB_BYTES,
            max_wal_bytes: MAX_IR_CACHE_WAL_BYTES,
            max_shm_bytes: MAX_IR_CACHE_SHM_BYTES,
            max_cached_files: MAX_CACHED_FILES,
            max_cached_manifests: MAX_CACHED_MANIFESTS,
            max_file_deps: MAX_FILE_DEPS,
            max_unresolved_waiters: MAX_UNRESOLVED_WAITERS,
            max_blob_bytes: MAX_BLOB_BYTES,
            max_total_hydrated_bytes: MAX_TOTAL_HYDRATED_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrCacheMetaRow {
    pub worktree_id: String,
    pub builder_semantics_ver: u32,
    pub ir_codec_version: u32,
    pub normalizer_ver: u16,
    pub py_grammar_epoch: u32,
    pub ts_grammar_epoch: u32,
    pub js_grammar_epoch: u32,
    pub rs_grammar_epoch: u32,
    pub enabled_langs_mask: u32,
    pub resolution_profile_id: u32,
    pub last_generation_id: u64,
    pub last_dirty_sig_hex: String,
    pub community_state_blake3: String,
    pub community_state_blob: Option<Vec<u8>>,
    pub updated_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedManifestRow {
    pub rel_path: String,
    pub partition: String,
    pub content_blake3: String,
    pub raw_bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedFileRow {
    pub rel_path: String,
    pub partition: String,
    pub content_blake3: String,
    pub body_fp: String,
    pub file_resolution_fp: String,
    pub resolution_fp: String,
    pub resolution_completeness: String,
    pub parse_status: String,
    pub parse_error_count: u32,
    pub has_wildcard_import: bool,
    pub parsed_payload_blake3: String,
    pub parsed_payload: Vec<u8>,
    pub resolved_payload_blake3: String,
    pub resolved_payload: Vec<u8>,
    pub updated_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrCacheSnapshotData {
    pub meta: IrCacheMetaRow,
    pub manifests: Vec<CachedManifestRow>,
    pub files: Vec<CachedFileRow>,
    pub file_deps: Vec<(String, String)>,
    pub unresolved_waiters: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrCacheMetaV2 {
    pub legacy: IrCacheMetaRow,
    pub grammar_epochs: BTreeMap<String, u32>,
    pub grammar_epochs_json: String,
    pub grammar_epochs_blake3: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrCacheSnapshotV2 {
    pub meta: IrCacheMetaV2,
    pub manifests: Vec<CachedManifestRow>,
    pub files: Vec<CachedFileRow>,
    pub file_deps: Vec<(String, String)>,
    pub unresolved_waiters: Vec<(String, String)>,
}

/// Row counts from the checked V2 read transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrCacheSnapshotV2Counts {
    pub manifests: usize,
    pub files: usize,
    pub file_deps: usize,
    pub unresolved_waiters: usize,
}

/// Compact dependency group membership row (Schema V3).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CachedDepGroupRow {
    pub rel_path: String,
    pub group_kind: String,
    pub group_key: String,
    pub role: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrCacheSnapshotV3 {
    pub meta: IrCacheMetaV2,
    pub manifests: Vec<CachedManifestRow>,
    pub files: Vec<CachedFileRow>,
    pub file_deps: Vec<(String, String)>,
    pub dep_groups: Vec<CachedDepGroupRow>,
    pub unresolved_waiters: Vec<(String, String)>,
}

/// Row counts from the checked V3 read transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrCacheSnapshotV3Counts {
    pub manifests: usize,
    pub files: usize,
    pub file_deps: usize,
    pub dep_groups: usize,
    pub unresolved_waiters: usize,
}

/// A V3 read yields metadata first, then each table in its canonical order.
pub enum IrCacheSnapshotV3Row {
    Metadata(IrCacheMetaV2, IrCacheSnapshotV3Counts),
    Manifest(CachedManifestRow),
    File(CachedFileRow),
    Dependency(String, String),
    DepGroup(CachedDepGroupRow),
    Waiter(String, String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IrCacheDeltaWriteStats {
    pub files_inserted: usize,
    pub files_updated: usize,
    pub files_deleted: usize,
    pub files_unchanged: usize,
    pub dep_rows_inserted: usize,
    pub dep_rows_deleted: usize,
    pub group_rows_inserted: usize,
    pub group_rows_updated: usize,
    pub group_rows_deleted: usize,
    pub waiter_rows_inserted: usize,
    pub waiter_rows_deleted: usize,
    pub manifests_inserted: usize,
    pub manifests_updated: usize,
    pub manifests_deleted: usize,
    pub wal_checkpoint_busy: i64,
    pub wal_checkpoint_log: i64,
    pub wal_checkpoint_checkpointed: i64,
    pub wal_checkpoint_error: Option<String>,
}

impl IrCacheDeltaWriteStats {
    pub fn wal_checkpoint_completed(&self) -> bool {
        self.wal_checkpoint_busy == 0 && self.wal_checkpoint_error.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrCacheConnectionPragmas {
    pub journal_mode: String,
    pub synchronous: i64,
    pub foreign_keys: i64,
    pub cache_size: i64,
    pub mmap_size: i64,
    pub journal_size_limit: i64,
    pub max_page_count: i64,
}

/// A V2 read yields metadata first, then each table in its canonical order.
pub enum IrCacheSnapshotV2Row {
    Metadata(IrCacheMetaV2, IrCacheSnapshotV2Counts),
    Manifest(CachedManifestRow),
    File(CachedFileRow),
    Dependency(String, String),
    Waiter(String, String),
}

pub fn encode_canonical_grammar_epochs(
    epochs: &BTreeMap<String, u32>,
) -> Result<String, IrCacheDbError> {
    for k in epochs.keys() {
        if k.is_empty()
            || !k
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(IrCacheDbError::InvalidMetadata(format!(
                "invalid grammar_epochs language key '{k}'"
            )));
        }
    }
    serde_json::to_string(epochs)
        .map_err(|e| IrCacheDbError::InvalidMetadata(format!("grammar_epochs serialize: {e}")))
}

pub fn parse_canonical_grammar_epochs(raw: &str) -> Result<BTreeMap<String, u32>, IrCacheDbError> {
    let val: serde_json::Value = serde_json::from_str(raw).map_err(|e| {
        IrCacheDbError::InvalidMetadata(format!("invalid grammar_epochs_json: {e}"))
    })?;
    let Some(obj) = val.as_object() else {
        return Err(IrCacheDbError::InvalidMetadata(
            "grammar_epochs_json must be a JSON object".to_string(),
        ));
    };
    let mut map = BTreeMap::new();
    for (k, v) in obj {
        let Some(u) = v.as_u64().and_then(|n| u32::try_from(n).ok()) else {
            return Err(IrCacheDbError::InvalidMetadata(format!(
                "grammar_epochs_json['{k}'] is not a valid u32"
            )));
        };
        map.insert(k.clone(), u);
    }
    let canonical = encode_canonical_grammar_epochs(&map)?;
    if canonical != raw {
        return Err(IrCacheDbError::InvalidMetadata(
            "grammar_epochs_json is not canonical".to_string(),
        ));
    }
    Ok(map)
}

fn validate_legacy_grammar_columns(
    py_grammar_epoch: u32,
    ts_grammar_epoch: u32,
    js_grammar_epoch: u32,
    rs_grammar_epoch: u32,
    epochs: &BTreeMap<String, u32>,
) -> Result<(), IrCacheDbError> {
    for (lang, legacy_val) in [
        ("python", py_grammar_epoch),
        ("typescript", ts_grammar_epoch),
        ("javascript", js_grammar_epoch),
        ("rust", rs_grammar_epoch),
    ] {
        if let Some(&mapped) = epochs.get(lang) {
            if mapped != legacy_val {
                return Err(IrCacheDbError::InvalidMetadata(format!(
                    "grammar_epochs['{lang}'] ({mapped}) != legacy column ({legacy_val})"
                )));
            }
        }
    }
    Ok(())
}

fn validate_legacy_vs_grammar_epochs(
    legacy: &IrCacheMetaRow,
    epochs: &BTreeMap<String, u32>,
) -> Result<(), IrCacheDbError> {
    validate_legacy_grammar_columns(
        legacy.py_grammar_epoch,
        legacy.ts_grammar_epoch,
        legacy.js_grammar_epoch,
        legacy.rs_grammar_epoch,
        epochs,
    )
}

/// Authoritative Schema v2 grammar-epoch metadata consistency digest (lowercase 64-char BLAKE3-256 hex).
///
/// Note: BLAKE3 provides deterministic metadata consistency checking against drift or
/// corruption, not cryptographic authentication against coordinated malicious modification.
pub fn compute_grammar_epochs_blake3(worktree_id: &str, canonical_json: &str) -> String {
    priornoesis_core::framed_blake3_hex(&[
        (b"KIND", b"GRAMMAR_EPOCHS_V2"),
        (b"WT", worktree_id.as_bytes()),
        (b"DATA", canonical_json.as_bytes()),
    ])
}

fn validate_grammar_epochs_digest(
    worktree_id: &str,
    canonical_json: &str,
    digest: &str,
    field: &str,
) -> Result<(), IrCacheDbError> {
    if digest.len() != 64 || !digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(IrCacheDbError::InvalidMetadata(format!(
            "{field} must be canonical 64-char lowercase hex"
        )));
    }
    let expected = compute_grammar_epochs_blake3(worktree_id, canonical_json);
    if digest != expected {
        return Err(IrCacheDbError::InvalidMetadata(format!(
            "{field} mismatch vs canonical (worktree_id, grammar_epochs_json)"
        )));
    }
    Ok(())
}

fn default_legacy_grammar_epochs_map(meta: &IrCacheMetaRow) -> BTreeMap<String, u32> {
    let mut m = BTreeMap::new();
    m.insert("javascript".to_string(), meta.js_grammar_epoch);
    m.insert("python".to_string(), meta.py_grammar_epoch);
    m.insert("rust".to_string(), meta.rs_grammar_epoch);
    m.insert("typescript".to_string(), meta.ts_grammar_epoch);
    m
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrCacheResetOutcome {
    Reset,
    Bypassed { reason: String },
}

#[derive(Debug, Error)]
pub enum IrCacheDbError {
    #[error("unsafe IR cache path: {0}")]
    UnsafePath(String),
    #[error("unsupported platform for fail-closed IR cache: {0}")]
    UnsupportedPlatform(String),
    #[error("IR cache SQLite lock wait budget exceeded ({budget_ms} ms): {message}")]
    BusyTimeout { budget_ms: u64, message: String },
    #[error("IR cache transient I/O or read-only error: {0}")]
    TransientIo(String),
    #[error("IR cache cap exceeded: {0}")]
    CapExceeded(String),
    #[error("IR cache schema user_version mismatch: actual={actual}, expected={expected}")]
    SchemaVersionMismatch { actual: i64, expected: i64 },
    #[error("IR cache invalid metadata value: {0}")]
    InvalidMetadata(String),
    #[error("IR cache corruption or invalid schema: {0}")]
    Corrupt(String),
}

impl IrCacheDbError {
    pub fn is_busy(&self) -> bool {
        matches!(self, Self::BusyTimeout { .. })
    }

    pub fn is_unsafe_path(&self) -> bool {
        matches!(self, Self::UnsafePath(_))
    }

    pub fn is_corrupt_or_incompatible(&self) -> bool {
        matches!(
            self,
            Self::SchemaVersionMismatch { .. } | Self::InvalidMetadata(_) | Self::Corrupt(_)
        )
    }

    pub fn into_storage_error(self) -> StorageError {
        match self {
            Self::UnsafePath(msg) => StorageError::UnsafePath(msg),
            Self::UnsupportedPlatform(msg) => StorageError::UnsupportedPlatform(msg),
            Self::BusyTimeout { budget_ms, message } => {
                StorageError::BusyTimeout { budget_ms, message }
            }
            Self::TransientIo(msg) => StorageError::Io(std::io::Error::other(msg)),
            Self::CapExceeded(msg) | Self::InvalidMetadata(msg) | Self::Corrupt(msg) => {
                StorageError::InvalidInput(msg)
            }
            Self::SchemaVersionMismatch { actual, expected } => StorageError::InvalidInput(format!(
                "IR cache user_version {actual} != {expected}"
            )),
        }
    }
}

impl From<StorageError> for IrCacheDbError {
    fn from(err: StorageError) -> Self {
        match err {
            StorageError::UnsafePath(m) => Self::UnsafePath(m),
            StorageError::UnsupportedPlatform(m) => Self::UnsupportedPlatform(m),
            StorageError::BusyTimeout { budget_ms, message } => {
                Self::BusyTimeout { budget_ms, message }
            }
            other => Self::TransientIo(other.to_string()),
        }
    }
}

fn map_sqlite_err(err: rusqlite::Error, budget_ms: u64) -> IrCacheDbError {
    match &err {
        rusqlite::Error::SqliteFailure(ffi, _) => match ffi.code {
            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked => {
                IrCacheDbError::BusyTimeout {
                    budget_ms,
                    message: err.to_string(),
                }
            }
            rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt => {
                IrCacheDbError::Corrupt(err.to_string())
            }
            rusqlite::ErrorCode::DiskFull | rusqlite::ErrorCode::TooBig => {
                IrCacheDbError::CapExceeded(err.to_string())
            }
            rusqlite::ErrorCode::ReadOnly
            | rusqlite::ErrorCode::CannotOpen
            | rusqlite::ErrorCode::SystemIoFailure => IrCacheDbError::TransientIo(err.to_string()),
            _ => {
                let msg = err.to_string();
                let low = msg.to_ascii_lowercase();
                if low.contains("no such table") || low.contains("malformed") {
                    IrCacheDbError::Corrupt(msg)
                } else {
                    IrCacheDbError::TransientIo(msg)
                }
            }
        },
        _ => IrCacheDbError::Corrupt(err.to_string()),
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ValidatedStat {
    dev: u64,
    ino: u64,
    size: u64,
}

#[cfg(unix)]
fn validate_entry_fstatat(
    wt_fd: std::os::unix::io::RawFd,
    name: &str,
    max_bytes: u64,
) -> Result<Option<ValidatedStat>, IrCacheDbError> {
    use std::ffi::CString;

    let name_c = CString::new(name.as_bytes())
        .map_err(|_| IrCacheDbError::UnsafePath(format!("invalid cache entry name '{name}'")))?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatat(wt_fd, name_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(IrCacheDbError::TransientIo(format!(
            "fstatat({name}) failed: {err}"
        )));
    }

    let file_type = st.st_mode & libc::S_IFMT;
    if file_type != libc::S_IFREG {
        return Err(IrCacheDbError::UnsafePath(format!(
            "IR cache entry '{name}' is not a regular file (mode={:o})",
            st.st_mode
        )));
    }
    let uid = unsafe { libc::geteuid() };
    if st.st_uid != uid {
        return Err(IrCacheDbError::UnsafePath(format!(
            "IR cache entry '{name}' is not owned by current UID"
        )));
    }
    if (st.st_mode & 0o077) != 0 {
        return Err(IrCacheDbError::UnsafePath(format!(
            "IR cache entry '{name}' has unsafe permissions {:04o}",
            st.st_mode & 0o777
        )));
    }
    if st.st_nlink != 1 {
        return Err(IrCacheDbError::UnsafePath(format!(
            "IR cache entry '{name}' has unsafe link count {} (expected 1)",
            st.st_nlink
        )));
    }
    if st.st_size < 0 || (st.st_size as u64) > max_bytes {
        return Err(IrCacheDbError::CapExceeded(format!(
            "IR cache entry '{name}' size {} exceeds max {max_bytes} bytes",
            st.st_size
        )));
    }
    Ok(Some(ValidatedStat {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        size: st.st_size as u64,
    }))
}

#[cfg(unix)]
mod quota_vfs {
    use super::*;
    #[cfg(test)]
    use std::ffi::CStr;
    use std::ffi::{c_char, c_int, c_void, CString};
    use std::ptr;

    const QUOTA_VFS_PREFIX: &str = "priornoesis_ir_cache_quota_vfs_";

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum QuotaFileKind {
        MainDb,
        Wal,
        Other,
    }

    #[derive(Debug)]
    pub(super) struct QuotaCap {
        pub(super) max_db_bytes: u64,
        pub(super) max_wal_bytes: u64,
        pub(super) page_size: AtomicU64,
        pub(super) wal_cap_hit: AtomicBool,
        pub(super) db_cap_hit: AtomicBool,
        pub(super) wal_rejected_end: AtomicU64,
        pub(super) db_rejected_end: AtomicU64,
    }

    impl QuotaCap {
        pub(super) fn new(max_db_bytes: u64, max_wal_bytes: u64) -> Self {
            Self {
                max_db_bytes,
                max_wal_bytes,
                page_size: AtomicU64::new(4096),
                wal_cap_hit: AtomicBool::new(false),
                db_cap_hit: AtomicBool::new(false),
                wal_rejected_end: AtomicU64::new(0),
                db_rejected_end: AtomicU64::new(0),
            }
        }

        pub(super) fn clear_flags(&self) {
            self.wal_cap_hit.store(false, Ordering::SeqCst);
            self.db_cap_hit.store(false, Ordering::SeqCst);
            self.wal_rejected_end.store(0, Ordering::SeqCst);
            self.db_rejected_end.store(0, Ordering::SeqCst);
        }

        pub(super) fn take_cap_error(&self) -> Option<IrCacheDbError> {
            if self.wal_cap_hit.load(Ordering::SeqCst) {
                let end = self.wal_rejected_end.load(Ordering::SeqCst);
                return Some(IrCacheDbError::CapExceeded(format!(
                    "IR cache WAL quota exceeded during transaction: attempted end {end} exceeds max_wal_bytes {}",
                    self.max_wal_bytes
                )));
            }
            if self.db_cap_hit.load(Ordering::SeqCst) {
                let end = self.db_rejected_end.load(Ordering::SeqCst);
                return Some(IrCacheDbError::CapExceeded(format!(
                    "IR cache DB quota exceeded during transaction: attempted end {end} exceeds max_db_bytes {}",
                    self.max_db_bytes
                )));
            }
            None
        }

        fn check_write(&self, kind: QuotaFileKind, offset: i64, len: i32) -> Result<(), c_int> {
            if offset < 0 || len < 0 {
                return Err(rusqlite::ffi::SQLITE_ERROR);
            }
            if len == 0 {
                return Ok(());
            }
            let end = (offset as u64)
                .checked_add(len as u64)
                .ok_or(rusqlite::ffi::SQLITE_FULL)?;
            match kind {
                QuotaFileKind::MainDb => {
                    if end > self.max_db_bytes {
                        self.db_cap_hit.store(true, Ordering::SeqCst);
                        self.db_rejected_end.store(end, Ordering::SeqCst);
                        return Err(rusqlite::ffi::SQLITE_FULL);
                    }
                }
                QuotaFileKind::Wal => {
                    let page_sz = self.page_size.load(Ordering::SeqCst).max(512);
                    let frame_sz = page_sz.checked_add(24).ok_or(rusqlite::ffi::SQLITE_FULL)?;
                    let required_end = if end <= 32 {
                        32u64
                            .checked_add(frame_sz)
                            .ok_or(rusqlite::ffi::SQLITE_FULL)?
                    } else {
                        let end_rel = (end - 1) - 32;
                        let frame_idx = end_rel / frame_sz;
                        let frames_span = frame_idx
                            .checked_add(1)
                            .and_then(|n| n.checked_mul(frame_sz))
                            .ok_or(rusqlite::ffi::SQLITE_FULL)?;
                        32u64
                            .checked_add(frames_span)
                            .ok_or(rusqlite::ffi::SQLITE_FULL)?
                    };
                    if required_end > self.max_wal_bytes {
                        self.wal_cap_hit.store(true, Ordering::SeqCst);
                        self.wal_rejected_end.store(required_end, Ordering::SeqCst);
                        return Err(rusqlite::ffi::SQLITE_FULL);
                    }
                }
                QuotaFileKind::Other => {}
            }
            Ok(())
        }

        fn check_truncate(&self, kind: QuotaFileKind, size: i64) -> Result<(), c_int> {
            if size < 0 {
                return Err(rusqlite::ffi::SQLITE_ERROR);
            }
            let size_u64 = size as u64;
            match kind {
                QuotaFileKind::MainDb => {
                    if size_u64 > self.max_db_bytes {
                        self.db_cap_hit.store(true, Ordering::SeqCst);
                        self.db_rejected_end.store(size_u64, Ordering::SeqCst);
                        return Err(rusqlite::ffi::SQLITE_FULL);
                    }
                }
                QuotaFileKind::Wal => {
                    if size_u64 > self.max_wal_bytes {
                        self.wal_cap_hit.store(true, Ordering::SeqCst);
                        self.wal_rejected_end.store(size_u64, Ordering::SeqCst);
                        return Err(rusqlite::ffi::SQLITE_FULL);
                    }
                }
                QuotaFileKind::Other => {}
            }
            Ok(())
        }
    }

    static NEXT_QUOTA_VFS_ID: AtomicU64 = AtomicU64::new(1);
    static PARENT_DEFAULT_VFS: OnceLock<Result<usize, String>> = OnceLock::new();

    struct QuotaVfsContext {
        parent: *mut rusqlite::ffi::sqlite3_vfs,
        cap: Arc<QuotaCap>,
        open_files: AtomicUsize,
    }

    // Parent default sqlite3_vfs is a process-static SQLite singleton; QuotaCap is Arc/atomic.
    unsafe impl Send for QuotaVfsContext {}
    unsafe impl Sync for QuotaVfsContext {}

    fn parent_default_vfs() -> Result<*mut rusqlite::ffi::sqlite3_vfs, IrCacheDbError> {
        let res = PARENT_DEFAULT_VFS.get_or_init(|| unsafe {
            let init_rc = rusqlite::ffi::sqlite3_initialize();
            if init_rc != rusqlite::ffi::SQLITE_OK {
                return Err(format!("sqlite3_initialize failed with rc={init_rc}"));
            }
            let parent = rusqlite::ffi::sqlite3_vfs_find(ptr::null());
            if parent.is_null() {
                return Err("sqlite3_vfs_find(NULL) returned null".to_string());
            }
            if (*parent).szOsFile < 0 {
                return Err(format!("invalid parent sqlite3_vfs szOsFile={}", (*parent).szOsFile));
            }
            Ok(parent as usize)
        });
        match res {
            Ok(addr) => Ok((*addr) as *mut rusqlite::ffi::sqlite3_vfs),
            Err(msg) => Err(IrCacheDbError::TransientIo(msg.clone())),
        }
    }

    #[inline]
    unsafe fn vfs_ctx<'a>(p_vfs: *mut rusqlite::ffi::sqlite3_vfs) -> &'a QuotaVfsContext {
        &*((*p_vfs).pAppData.cast::<QuotaVfsContext>())
    }

    #[repr(C)]
    struct QuotaFileHead {
        base: rusqlite::ffi::sqlite3_file,
        inner_methods: *const rusqlite::ffi::sqlite3_io_methods,
        cap: Option<Arc<QuotaCap>>,
        vfs_ctx: Option<Arc<QuotaVfsContext>>,
        kind: QuotaFileKind,
    }

    const QUOTA_FILE_INNER_OFFSET: usize =
        std::mem::size_of::<QuotaFileHead>().div_ceil(16) * 16;

    const _: () = assert!(std::mem::align_of::<QuotaFileHead>() <= 8);
    const _: () = assert!(QUOTA_FILE_INNER_OFFSET % 8 == 0);

    #[inline]
    unsafe fn quota_parts(
        p_file: *mut rusqlite::ffi::sqlite3_file,
    ) -> (
        *mut QuotaFileHead,
        *mut rusqlite::ffi::sqlite3_file,
        *const rusqlite::ffi::sqlite3_io_methods,
    ) {
        let head = p_file.cast::<QuotaFileHead>();
        let inner = p_file
            .cast::<u8>()
            .add(QUOTA_FILE_INNER_OFFSET)
            .cast::<rusqlite::ffi::sqlite3_file>();
        (head, inner, (*head).inner_methods)
    }

    unsafe extern "C" fn quota_x_close(p_file: *mut rusqlite::ffi::sqlite3_file) -> c_int {
        let (head, inner, methods) = quota_parts(p_file);
        let rc = if !methods.is_null() {
            if let Some(f) = (*methods).xClose {
                f(inner)
            } else {
                rusqlite::ffi::SQLITE_OK
            }
        } else {
            rusqlite::ffi::SQLITE_OK
        };
        drop((*head).cap.take());
        if let Some(ctx_arc) = (*head).vfs_ctx.take() {
            ctx_arc.open_files.fetch_sub(1, Ordering::SeqCst);
            drop(ctx_arc);
        }
        (*head).base.pMethods = ptr::null();
        (*head).inner_methods = ptr::null();
        rc
    }

    unsafe extern "C" fn quota_x_read(
        p_file: *mut rusqlite::ffi::sqlite3_file,
        buf: *mut c_void,
        amt: c_int,
        ofst: rusqlite::ffi::sqlite3_int64,
    ) -> c_int {
        let (_, inner, methods) = quota_parts(p_file);
        ((*methods).xRead.expect("xRead"))(inner, buf, amt, ofst)
    }

    unsafe extern "C" fn quota_x_write(
        p_file: *mut rusqlite::ffi::sqlite3_file,
        buf: *const c_void,
        amt: c_int,
        ofst: rusqlite::ffi::sqlite3_int64,
    ) -> c_int {
        let (head, inner, methods) = quota_parts(p_file);
        if let Some(ref cap) = (*head).cap {
            if let Err(rc) = cap.check_write((*head).kind, ofst, amt) {
                return rc;
            }
        }
        ((*methods).xWrite.expect("xWrite"))(inner, buf, amt, ofst)
    }

    unsafe extern "C" fn quota_x_truncate(
        p_file: *mut rusqlite::ffi::sqlite3_file,
        size: rusqlite::ffi::sqlite3_int64,
    ) -> c_int {
        let (head, inner, methods) = quota_parts(p_file);
        if let Some(ref cap) = (*head).cap {
            if let Err(rc) = cap.check_truncate((*head).kind, size) {
                return rc;
            }
        }
        ((*methods).xTruncate.expect("xTruncate"))(inner, size)
    }

    unsafe extern "C" fn quota_x_sync(
        p_file: *mut rusqlite::ffi::sqlite3_file,
        flags: c_int,
    ) -> c_int {
        let (_, inner, methods) = quota_parts(p_file);
        ((*methods).xSync.expect("xSync"))(inner, flags)
    }

    unsafe extern "C" fn quota_x_file_size(
        p_file: *mut rusqlite::ffi::sqlite3_file,
        p_size: *mut rusqlite::ffi::sqlite3_int64,
    ) -> c_int {
        let (_, inner, methods) = quota_parts(p_file);
        ((*methods).xFileSize.expect("xFileSize"))(inner, p_size)
    }

    unsafe extern "C" fn quota_x_lock(
        p_file: *mut rusqlite::ffi::sqlite3_file,
        lock: c_int,
    ) -> c_int {
        let (_, inner, methods) = quota_parts(p_file);
        ((*methods).xLock.expect("xLock"))(inner, lock)
    }

    unsafe extern "C" fn quota_x_unlock(
        p_file: *mut rusqlite::ffi::sqlite3_file,
        lock: c_int,
    ) -> c_int {
        let (_, inner, methods) = quota_parts(p_file);
        ((*methods).xUnlock.expect("xUnlock"))(inner, lock)
    }

    unsafe extern "C" fn quota_x_check_reserved_lock(
        p_file: *mut rusqlite::ffi::sqlite3_file,
        p_res_out: *mut c_int,
    ) -> c_int {
        let (_, inner, methods) = quota_parts(p_file);
        ((*methods).xCheckReservedLock.expect("xCheckReservedLock"))(inner, p_res_out)
    }

    unsafe extern "C" fn quota_x_file_control(
        p_file: *mut rusqlite::ffi::sqlite3_file,
        op: c_int,
        p_arg: *mut c_void,
    ) -> c_int {
        let (head, inner, methods) = quota_parts(p_file);
        if op == rusqlite::ffi::SQLITE_FCNTL_SIZE_HINT && !p_arg.is_null() {
            if let Some(ref cap) = (*head).cap {
                let hint = *p_arg.cast::<rusqlite::ffi::sqlite3_int64>();
                let limit = match (*head).kind {
                    QuotaFileKind::MainDb => cap.max_db_bytes,
                    QuotaFileKind::Wal => cap.max_wal_bytes,
                    QuotaFileKind::Other => u64::MAX,
                };
                if hint < 0 || (hint as u64) > limit {
                    return rusqlite::ffi::SQLITE_OK;
                }
            }
        }
        ((*methods).xFileControl.expect("xFileControl"))(inner, op, p_arg)
    }

    unsafe extern "C" fn quota_x_sector_size(p_file: *mut rusqlite::ffi::sqlite3_file) -> c_int {
        let (_, inner, methods) = quota_parts(p_file);
        ((*methods).xSectorSize.expect("xSectorSize"))(inner)
    }

    unsafe extern "C" fn quota_x_device_characteristics(
        p_file: *mut rusqlite::ffi::sqlite3_file,
    ) -> c_int {
        let (_, inner, methods) = quota_parts(p_file);
        ((*methods)
            .xDeviceCharacteristics
            .expect("xDeviceCharacteristics"))(inner)
    }

    unsafe extern "C" fn quota_x_shm_map(
        p_file: *mut rusqlite::ffi::sqlite3_file,
        i_pg: c_int,
        pgsz: c_int,
        b_extend: c_int,
        pp: *mut *mut c_void,
    ) -> c_int {
        let (_, inner, methods) = quota_parts(p_file);
        ((*methods).xShmMap.expect("xShmMap"))(inner, i_pg, pgsz, b_extend, pp)
    }

    unsafe extern "C" fn quota_x_shm_lock(
        p_file: *mut rusqlite::ffi::sqlite3_file,
        offset: c_int,
        n: c_int,
        flags: c_int,
    ) -> c_int {
        let (_, inner, methods) = quota_parts(p_file);
        ((*methods).xShmLock.expect("xShmLock"))(inner, offset, n, flags)
    }

    unsafe extern "C" fn quota_x_shm_barrier(p_file: *mut rusqlite::ffi::sqlite3_file) {
        let (_, inner, methods) = quota_parts(p_file);
        ((*methods).xShmBarrier.expect("xShmBarrier"))(inner);
    }

    unsafe extern "C" fn quota_x_shm_unmap(
        p_file: *mut rusqlite::ffi::sqlite3_file,
        delete_flag: c_int,
    ) -> c_int {
        let (_, inner, methods) = quota_parts(p_file);
        ((*methods).xShmUnmap.expect("xShmUnmap"))(inner, delete_flag)
    }

    unsafe extern "C" fn quota_x_fetch(
        p_file: *mut rusqlite::ffi::sqlite3_file,
        i_ofst: rusqlite::ffi::sqlite3_int64,
        i_amt: c_int,
        pp: *mut *mut c_void,
    ) -> c_int {
        let (_, inner, methods) = quota_parts(p_file);
        ((*methods).xFetch.expect("xFetch"))(inner, i_ofst, i_amt, pp)
    }

    unsafe extern "C" fn quota_x_unfetch(
        p_file: *mut rusqlite::ffi::sqlite3_file,
        i_ofst: rusqlite::ffi::sqlite3_int64,
        p: *mut c_void,
    ) -> c_int {
        let (_, inner, methods) = quota_parts(p_file);
        ((*methods).xUnfetch.expect("xUnfetch"))(inner, i_ofst, p)
    }

    const fn make_io_methods(version: c_int) -> rusqlite::ffi::sqlite3_io_methods {
        rusqlite::ffi::sqlite3_io_methods {
            iVersion: version,
            xClose: Some(quota_x_close),
            xRead: Some(quota_x_read),
            xWrite: Some(quota_x_write),
            xTruncate: Some(quota_x_truncate),
            xSync: Some(quota_x_sync),
            xFileSize: Some(quota_x_file_size),
            xLock: Some(quota_x_lock),
            xUnlock: Some(quota_x_unlock),
            xCheckReservedLock: Some(quota_x_check_reserved_lock),
            xFileControl: Some(quota_x_file_control),
            xSectorSize: Some(quota_x_sector_size),
            xDeviceCharacteristics: Some(quota_x_device_characteristics),
            xShmMap: if version >= 2 { Some(quota_x_shm_map) } else { None },
            xShmLock: if version >= 2 { Some(quota_x_shm_lock) } else { None },
            xShmBarrier: if version >= 2 { Some(quota_x_shm_barrier) } else { None },
            xShmUnmap: if version >= 2 { Some(quota_x_shm_unmap) } else { None },
            xFetch: if version >= 3 { Some(quota_x_fetch) } else { None },
            xUnfetch: if version >= 3 { Some(quota_x_unfetch) } else { None },
        }
    }

    struct SyncIoMethods(rusqlite::ffi::sqlite3_io_methods);
    unsafe impl Sync for SyncIoMethods {}

    static QUOTA_IO_METHODS_V1: SyncIoMethods = SyncIoMethods(make_io_methods(1));
    static QUOTA_IO_METHODS_V2: SyncIoMethods = SyncIoMethods(make_io_methods(2));
    static QUOTA_IO_METHODS_V3: SyncIoMethods = SyncIoMethods(make_io_methods(3));

    unsafe extern "C" fn quota_x_open(
        p_vfs: *mut rusqlite::ffi::sqlite3_vfs,
        z_name: rusqlite::ffi::sqlite3_filename,
        p_file: *mut rusqlite::ffi::sqlite3_file,
        flags: c_int,
        p_out_flags: *mut c_int,
    ) -> c_int {
        let ctx_ptr = (*p_vfs).pAppData.cast::<QuotaVfsContext>();
        let ctx = &*ctx_ptr;
        let parent = ctx.parent;
        (*p_file).pMethods = ptr::null();
        let inner = p_file
            .cast::<u8>()
            .add(QUOTA_FILE_INNER_OFFSET)
            .cast::<rusqlite::ffi::sqlite3_file>();
        ptr::write_bytes(inner.cast::<u8>(), 0, (*parent).szOsFile as usize);

        let rc = ((*parent).xOpen.expect("parent xOpen"))(parent, z_name, inner, flags, p_out_flags);
        if rc != rusqlite::ffi::SQLITE_OK {
            let im = (*inner).pMethods;
            if !im.is_null() {
                if let Some(close_fn) = (*im).xClose {
                    let _ = close_fn(inner);
                }
            }
            return rc;
        }
        let inner_methods = (*inner).pMethods;
        if inner_methods.is_null() {
            return rusqlite::ffi::SQLITE_CANTOPEN;
        }

        let kind = if (flags & rusqlite::ffi::SQLITE_OPEN_MAIN_DB) != 0 {
            QuotaFileKind::MainDb
        } else if (flags & rusqlite::ffi::SQLITE_OPEN_WAL) != 0 {
            QuotaFileKind::Wal
        } else {
            QuotaFileKind::Other
        };
        let cap = match kind {
            QuotaFileKind::MainDb | QuotaFileKind::Wal => Some(Arc::clone(&ctx.cap)),
            QuotaFileKind::Other => None,
        };
        Arc::increment_strong_count(ctx_ptr);
        let vfs_ctx_arc = Arc::from_raw(ctx_ptr);
        ctx.open_files.fetch_add(1, Ordering::SeqCst);

        let vtable = match (*inner_methods).iVersion {
            v if v >= 3 => &QUOTA_IO_METHODS_V3.0,
            2 => &QUOTA_IO_METHODS_V2.0,
            _ => &QUOTA_IO_METHODS_V1.0,
        };
        ptr::write(
            p_file.cast::<QuotaFileHead>(),
            QuotaFileHead {
                base: rusqlite::ffi::sqlite3_file { pMethods: vtable },
                inner_methods,
                cap,
                vfs_ctx: Some(vfs_ctx_arc),
                kind,
            },
        );
        rusqlite::ffi::SQLITE_OK
    }

    unsafe extern "C" fn quota_x_delete(
        p_vfs: *mut rusqlite::ffi::sqlite3_vfs,
        z_name: *const c_char,
        sync_dir: c_int,
    ) -> c_int {
        let parent = vfs_ctx(p_vfs).parent;
        ((*parent).xDelete.expect("parent xDelete"))(parent, z_name, sync_dir)
    }

    unsafe extern "C" fn quota_x_access(
        p_vfs: *mut rusqlite::ffi::sqlite3_vfs,
        z_name: *const c_char,
        flags: c_int,
        p_res_out: *mut c_int,
    ) -> c_int {
        let parent = vfs_ctx(p_vfs).parent;
        ((*parent).xAccess.expect("parent xAccess"))(parent, z_name, flags, p_res_out)
    }

    unsafe extern "C" fn quota_x_full_pathname(
        p_vfs: *mut rusqlite::ffi::sqlite3_vfs,
        z_name: *const c_char,
        n_out: c_int,
        z_out: *mut c_char,
    ) -> c_int {
        let parent = vfs_ctx(p_vfs).parent;
        ((*parent).xFullPathname.expect("parent xFullPathname"))(parent, z_name, n_out, z_out)
    }

    unsafe extern "C" fn quota_x_dl_open(
        p_vfs: *mut rusqlite::ffi::sqlite3_vfs,
        z_filename: *const c_char,
    ) -> *mut c_void {
        let parent = vfs_ctx(p_vfs).parent;
        match (*parent).xDlOpen {
            Some(f) => f(parent, z_filename),
            None => ptr::null_mut(),
        }
    }

    unsafe extern "C" fn quota_x_dl_error(
        p_vfs: *mut rusqlite::ffi::sqlite3_vfs,
        n_byte: c_int,
        z_err_msg: *mut c_char,
    ) {
        let parent = vfs_ctx(p_vfs).parent;
        if let Some(f) = (*parent).xDlError {
            f(parent, n_byte, z_err_msg);
        }
    }

    unsafe extern "C" fn quota_x_dl_sym(
        p_vfs: *mut rusqlite::ffi::sqlite3_vfs,
        handle: *mut c_void,
        z_symbol: *const c_char,
    ) -> Option<unsafe extern "C" fn(*mut rusqlite::ffi::sqlite3_vfs, *mut c_void, *const c_char)> {
        let parent = vfs_ctx(p_vfs).parent;
        match (*parent).xDlSym {
            Some(f) => f(parent, handle, z_symbol),
            None => None,
        }
    }

    unsafe extern "C" fn quota_x_dl_close(p_vfs: *mut rusqlite::ffi::sqlite3_vfs, handle: *mut c_void) {
        let parent = vfs_ctx(p_vfs).parent;
        if let Some(f) = (*parent).xDlClose {
            f(parent, handle);
        }
    }

    unsafe extern "C" fn quota_x_randomness(
        p_vfs: *mut rusqlite::ffi::sqlite3_vfs,
        n_byte: c_int,
        z_out: *mut c_char,
    ) -> c_int {
        let parent = vfs_ctx(p_vfs).parent;
        ((*parent).xRandomness.expect("parent xRandomness"))(parent, n_byte, z_out)
    }

    unsafe extern "C" fn quota_x_sleep(
        p_vfs: *mut rusqlite::ffi::sqlite3_vfs,
        microseconds: c_int,
    ) -> c_int {
        let parent = vfs_ctx(p_vfs).parent;
        ((*parent).xSleep.expect("parent xSleep"))(parent, microseconds)
    }

    unsafe extern "C" fn quota_x_current_time(
        p_vfs: *mut rusqlite::ffi::sqlite3_vfs,
        pr_now: *mut f64,
    ) -> c_int {
        let parent = vfs_ctx(p_vfs).parent;
        ((*parent).xCurrentTime.expect("parent xCurrentTime"))(parent, pr_now)
    }

    unsafe extern "C" fn quota_x_get_last_error(
        p_vfs: *mut rusqlite::ffi::sqlite3_vfs,
        n_buf: c_int,
        z_buf: *mut c_char,
    ) -> c_int {
        let parent = vfs_ctx(p_vfs).parent;
        ((*parent).xGetLastError.expect("parent xGetLastError"))(parent, n_buf, z_buf)
    }

    unsafe extern "C" fn quota_x_current_time_int64(
        p_vfs: *mut rusqlite::ffi::sqlite3_vfs,
        pi_now: *mut rusqlite::ffi::sqlite3_int64,
    ) -> c_int {
        let parent = vfs_ctx(p_vfs).parent;
        ((*parent).xCurrentTimeInt64.expect("parent xCurrentTimeInt64"))(parent, pi_now)
    }

    unsafe extern "C" fn quota_x_set_system_call(
        p_vfs: *mut rusqlite::ffi::sqlite3_vfs,
        z_name: *const c_char,
        p_new_func: rusqlite::ffi::sqlite3_syscall_ptr,
    ) -> c_int {
        let parent = vfs_ctx(p_vfs).parent;
        match (*parent).xSetSystemCall {
            Some(f) => f(parent, z_name, p_new_func),
            None => rusqlite::ffi::SQLITE_ERROR,
        }
    }

    unsafe extern "C" fn quota_x_get_system_call(
        p_vfs: *mut rusqlite::ffi::sqlite3_vfs,
        z_name: *const c_char,
    ) -> rusqlite::ffi::sqlite3_syscall_ptr {
        let parent = vfs_ctx(p_vfs).parent;
        match (*parent).xGetSystemCall {
            Some(f) => f(parent, z_name),
            None => None,
        }
    }

    unsafe extern "C" fn quota_x_next_system_call(
        p_vfs: *mut rusqlite::ffi::sqlite3_vfs,
        z_name: *const c_char,
    ) -> *const c_char {
        let parent = vfs_ctx(p_vfs).parent;
        match (*parent).xNextSystemCall {
            Some(f) => f(parent, z_name),
            None => ptr::null(),
        }
    }

    pub(super) struct QuotaVfsRegistration {
        vfs_ptr: *mut rusqlite::ffi::sqlite3_vfs,
        app_data_ptr: *const QuotaVfsContext,
        ctx: Arc<QuotaVfsContext>,
        name: Option<CString>,
        name_str: String,
        released: bool,
    }

    unsafe impl Send for QuotaVfsRegistration {}

    impl QuotaVfsRegistration {
        pub(super) fn register(cap: Arc<QuotaCap>) -> Result<Self, IrCacheDbError> {
            let parent = parent_default_vfs()?;
            let parent_sz = unsafe { (*parent).szOsFile };
            let sz_os_file = i32::try_from(QUOTA_FILE_INNER_OFFSET)
                .ok()
                .and_then(|hdr| hdr.checked_add(parent_sz))
                .ok_or_else(|| IrCacheDbError::TransientIo("quota VFS szOsFile overflow".to_string()))?;
            let id = NEXT_QUOTA_VFS_ID.fetch_add(1, Ordering::SeqCst);
            let name_str = format!("{QUOTA_VFS_PREFIX}{id}");
            let name = CString::new(name_str.as_str())
                .map_err(|_| IrCacheDbError::TransientIo("invalid quota VFS name".to_string()))?;
            let name_ptr = name.as_ptr();
            let ctx = Arc::new(QuotaVfsContext {
                parent,
                cap,
                open_files: AtomicUsize::new(0),
            });
            let app_data_ptr = Arc::into_raw(Arc::clone(&ctx));
            let wrapped = unsafe {
                Box::new(rusqlite::ffi::sqlite3_vfs {
                    iVersion: (*parent).iVersion.clamp(1, 3),
                    szOsFile: sz_os_file,
                    mxPathname: (*parent).mxPathname,
                    pNext: ptr::null_mut(),
                    zName: name_ptr,
                    pAppData: app_data_ptr as *mut c_void,
                    xOpen: Some(quota_x_open),
                    xDelete: (*parent).xDelete.map(|_| quota_x_delete as _),
                    xAccess: (*parent).xAccess.map(|_| quota_x_access as _),
                    xFullPathname: (*parent).xFullPathname.map(|_| quota_x_full_pathname as _),
                    xDlOpen: (*parent).xDlOpen.map(|_| quota_x_dl_open as _),
                    xDlError: (*parent).xDlError.map(|_| quota_x_dl_error as _),
                    xDlSym: (*parent).xDlSym.map(|_| quota_x_dl_sym as _),
                    xDlClose: (*parent).xDlClose.map(|_| quota_x_dl_close as _),
                    xRandomness: (*parent).xRandomness.map(|_| quota_x_randomness as _),
                    xSleep: (*parent).xSleep.map(|_| quota_x_sleep as _),
                    xCurrentTime: (*parent).xCurrentTime.map(|_| quota_x_current_time as _),
                    xGetLastError: (*parent).xGetLastError.map(|_| quota_x_get_last_error as _),
                    xCurrentTimeInt64: (*parent)
                        .xCurrentTimeInt64
                        .map(|_| quota_x_current_time_int64 as _),
                    xSetSystemCall: (*parent).xSetSystemCall.map(|_| quota_x_set_system_call as _),
                    xGetSystemCall: (*parent).xGetSystemCall.map(|_| quota_x_get_system_call as _),
                    xNextSystemCall: (*parent).xNextSystemCall.map(|_| quota_x_next_system_call as _),
                })
            };
            let vfs_ptr = Box::into_raw(wrapped);
            let reg_rc = unsafe { rusqlite::ffi::sqlite3_vfs_register(vfs_ptr, 0) };
            if reg_rc != rusqlite::ffi::SQLITE_OK {
                unsafe {
                    drop(Box::from_raw(vfs_ptr));
                    drop(Arc::from_raw(app_data_ptr));
                }
                return Err(IrCacheDbError::TransientIo(format!(
                    "sqlite3_vfs_register failed with rc={reg_rc}"
                )));
            }
            Ok(Self {
                vfs_ptr,
                app_data_ptr,
                ctx,
                name: Some(name),
                name_str,
                released: false,
            })
        }

        pub(super) fn name(&self) -> &str {
            &self.name_str
        }

        pub(super) fn unregister_and_release(&mut self, conn_closed_cleanly: bool) {
            if self.released {
                return;
            }
            self.released = true;
            if !self.vfs_ptr.is_null() {
                unsafe {
                    let _ = rusqlite::ffi::sqlite3_vfs_unregister(self.vfs_ptr);
                }
            }
            let open_files = self.ctx.open_files.load(Ordering::SeqCst);
            if conn_closed_cleanly && open_files == 0 {
                if !self.vfs_ptr.is_null() {
                    unsafe {
                        drop(Box::from_raw(self.vfs_ptr));
                    }
                    self.vfs_ptr = ptr::null_mut();
                }
                if !self.app_data_ptr.is_null() {
                    unsafe {
                        drop(Arc::from_raw(self.app_data_ptr));
                    }
                    self.app_data_ptr = ptr::null();
                }
            } else {
                // Keep unregistered sqlite3_vfs, pAppData Arc, and CString alive rather than risking UAF.
                if let Some(c_name) = self.name.take() {
                    std::mem::forget(c_name);
                }
                self.vfs_ptr = ptr::null_mut();
                self.app_data_ptr = ptr::null();
            }
        }

        #[cfg(test)]
        pub(super) fn vfs_name_cstring(&self) -> CString {
            CString::new(self.name_str.as_str()).expect("VFS name has no interior NUL")
        }

        #[cfg(test)]
        pub(super) fn open_files(&self) -> usize {
            self.ctx.open_files.load(Ordering::SeqCst)
        }
    }

    impl Drop for QuotaVfsRegistration {
        fn drop(&mut self) {
            self.unregister_and_release(false);
        }
    }

    #[cfg(test)]
    pub(super) fn is_vfs_registered(name: &CStr) -> bool {
        unsafe { !rusqlite::ffi::sqlite3_vfs_find(name.as_ptr()).is_null() }
    }

    #[cfg(test)]
    pub(super) fn default_vfs_name() -> String {
        unsafe {
            let vfs = rusqlite::ffi::sqlite3_vfs_find(ptr::null());
            if vfs.is_null() || (*vfs).zName.is_null() {
                return String::new();
            }
            CStr::from_ptr((*vfs).zName).to_string_lossy().into_owned()
        }
    }
}

#[cfg(unix)]
fn check_sqlite_has_moved(conn: &Connection) -> Result<(), IrCacheDbError> {
    let mut moved: libc::c_int = 1;
    let rc = unsafe {
        rusqlite::ffi::sqlite3_file_control(
            conn.handle(),
            c"main".as_ptr(),
            rusqlite::ffi::SQLITE_FCNTL_HAS_MOVED,
            (&mut moved as *mut libc::c_int).cast::<libc::c_void>(),
        )
    };
    if rc != rusqlite::ffi::SQLITE_OK || moved != 0 {
        return Err(IrCacheDbError::UnsafePath(format!(
            "SQLITE_FCNTL_HAS_MOVED check failed (rc={rc}, moved={moved})"
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn create_db_exclusive_and_close(
    wt_fd: std::os::unix::io::RawFd,
    max_db_bytes: u64,
) -> Result<ValidatedStat, IrCacheDbError> {
    use std::ffi::CString;
    use std::os::unix::io::{FromRawFd, OwnedFd};

    let name_c = CString::new(DB_FILE_NAME).expect("static db filename");
    let raw = unsafe {
        libc::openat(
            wt_fd,
            name_c.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if raw < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            return validate_entry_fstatat(wt_fd, DB_FILE_NAME, max_db_bytes)?.ok_or_else(|| {
                IrCacheDbError::TransientIo("ir_cache.sqlite vanished after EEXIST".to_string())
            });
        }
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(IrCacheDbError::UnsafePath(
                "ir_cache.sqlite is a symlink".to_string(),
            ));
        }
        return Err(IrCacheDbError::TransientIo(format!(
            "openat(O_CREAT|O_EXCL) for ir_cache.sqlite failed: {err}"
        )));
    }
    // Wrap in OwnedFd, fstat, and close strictly BEFORE any SQLite connection opens/locks the inode.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let fstat_rc = unsafe {
        use std::os::unix::io::AsRawFd;
        libc::fstat(fd.as_raw_fd(), &mut st)
    };
    drop(fd);
    if fstat_rc != 0 {
        return Err(IrCacheDbError::TransientIo(format!(
            "fstat(created ir_cache.sqlite) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let uid = unsafe { libc::geteuid() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || st.st_uid != uid
        || (st.st_mode & 0o077) != 0
        || st.st_nlink != 1
    {
        return Err(IrCacheDbError::UnsafePath(
            "newly created ir_cache.sqlite failed fstat security checks".to_string(),
        ));
    }
    Ok(ValidatedStat {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        size: u64::try_from(st.st_size).map_err(|_| {
            IrCacheDbError::Corrupt(format!("negative created ir_cache.sqlite size {}", st.st_size))
        })?,
    })
}

/// Worktree-bound `build.lock` handle that pins `build.lock` to the target worktree's `(dev, ino)`
/// and validates it via `fstatat(AT_SYMLINK_NOFOLLOW)` without adding extra lockfiles.
pub struct WorktreeCacheBuildLock {
    #[cfg(unix)]
    inner: WorktreeBuildLockHandle,
    #[cfg(unix)]
    wt_dev_ino: (u64, u64),
    #[cfg(not(unix))]
    _not_unix: std::marker::PhantomData<()>,
}

/// Exclusive worktree-bound guard required for all cooperating `IrCacheDb` lifecycle operations.
pub struct WorktreeCacheBuildGuard<'a> {
    #[cfg(unix)]
    _guard: WorktreeBuildGuard<'a>,
    #[cfg(unix)]
    wt_dev_ino: (u64, u64),
    #[cfg(not(unix))]
    _phantom: std::marker::PhantomData<&'a ()>,
}

impl WorktreeCacheBuildLock {
    #[cfg(unix)]
    fn open_with_wt_handle(wt: &crate::graph_store::WorktreeDirHandle) -> Result<Self, StorageError> {
        let wt_fd = wt.as_raw_fd();
        let wt_dev_ino = wt.dev_ino();
        let _ = validate_entry_fstatat(wt_fd, LOCK_FILE_NAME, MAX_BUILD_LOCK_BYTES)
            .map_err(IrCacheDbError::into_storage_error)?;
        let (inner, opened_dev_ino) = WorktreeBuildLock::open_in_dir(
            wt_fd,
            wt_dev_ino,
            std::ffi::OsStr::new(LOCK_FILE_NAME),
            true,
            Some(MAX_BUILD_LOCK_BYTES),
        )?;
        let post_st = validate_entry_fstatat(wt_fd, LOCK_FILE_NAME, MAX_BUILD_LOCK_BYTES)
            .map_err(IrCacheDbError::into_storage_error)?
            .ok_or_else(|| StorageError::UnsafePath("build.lock missing after open".to_string()))?;
        if (post_st.dev, post_st.ino) != opened_dev_ino {
            return Err(StorageError::UnsafePath(
                "build.lock changed identity during open".to_string(),
            ));
        }
        Ok(Self { inner, wt_dev_ino })
    }

    pub fn open_anchored(
        anchored: &crate::graph_store::AnchoredWorktreeLayout,
    ) -> Result<Self, StorageError> {
        #[cfg(not(unix))]
        {
            let _ = anchored;
            Err(StorageError::UnsupportedPlatform(
                "IR cache requires Unix".to_string(),
            ))
        }
        #[cfg(unix)]
        {
            Self::open_with_wt_handle(anchored.worktree_handle())
        }
    }

    pub fn open(layout: &GraphWorktreeLayout) -> Result<Self, StorageError> {
        #[cfg(not(unix))]
        {
            let _ = layout;
            Err(StorageError::UnsupportedPlatform(
                "IR cache requires Unix".to_string(),
            ))
        }
        #[cfg(unix)]
        {
            if layout.lock_file != layout.worktree_dir.join(LOCK_FILE_NAME) {
                return Err(StorageError::UnsafePath(format!(
                    "unexpected build.lock path {}",
                    layout.lock_file.display()
                )));
            }
            let wt = WorktreeDirHandle::open(&layout.worktree_dir)?;
            Self::open_with_wt_handle(&wt)
        }
    }

    #[cfg(test)]
    pub(crate) fn process_mutex_ptr(&self) -> usize {
        #[cfg(unix)]
        {
            self.inner.process_mutex_ptr()
        }
        #[cfg(not(unix))]
        {
            0
        }
    }

    pub fn acquire(&mut self) -> Result<WorktreeCacheBuildGuard<'_>, StorageError> {
        #[cfg(not(unix))]
        {
            Err(StorageError::UnsupportedPlatform(
                "IR cache requires Unix".to_string(),
            ))
        }
        #[cfg(unix)]
        {
            let guard = self.inner.acquire()?;
            Ok(WorktreeCacheBuildGuard {
                _guard: guard,
                wt_dev_ino: self.wt_dev_ino,
            })
        }
    }
}

impl<'a> WorktreeCacheBuildGuard<'a> {
    #[cfg(unix)]
    pub fn wt_dev_ino(&self) -> (u64, u64) {
        self.wt_dev_ino
    }
}

#[cfg(unix)]
fn verify_guard_worktree(
    guard: &WorktreeCacheBuildGuard<'_>,
    wt_dev_ino: (u64, u64),
) -> Result<(), IrCacheDbError> {
    if guard.wt_dev_ino() != wt_dev_ino {
        return Err(IrCacheDbError::UnsafePath(
            "WorktreeCacheBuildGuard does not belong to target worktree".to_string(),
        ));
    }
    Ok(())
}

#[cfg(unix)]
struct OpenLifecycleToken {
    wt_dev_ino: (u64, u64),
}

#[cfg(unix)]
impl Drop for OpenLifecycleToken {
    fn drop(&mut self) {
        let mut map = IR_CACHE_LIFECYCLE
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(st) = map.get_mut(&self.wt_dev_ino) {
            st.active_handles = st.active_handles.saturating_sub(1);
            if st.active_handles == 0 && !st.resetting {
                map.remove(&self.wt_dev_ino);
            }
        }
    }
}

#[cfg(unix)]
struct ResetLifecycleToken {
    wt_dev_ino: (u64, u64),
}

#[cfg(unix)]
impl Drop for ResetLifecycleToken {
    fn drop(&mut self) {
        let mut map = IR_CACHE_LIFECYCLE
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(st) = map.get_mut(&self.wt_dev_ino) {
            st.resetting = false;
            if st.active_handles == 0 {
                map.remove(&self.wt_dev_ino);
            }
        }
    }
}

#[cfg(unix)]
fn try_enter_open(wt_dev_ino: (u64, u64)) -> Result<OpenLifecycleToken, IrCacheDbError> {
    let mut map = IR_CACHE_LIFECYCLE
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let st = map.entry(wt_dev_ino).or_default();
    if st.resetting {
        return Err(IrCacheDbError::BusyTimeout {
            budget_ms: 0,
            message: "IR cache destructive reset in progress for worktree".to_string(),
        });
    }
    st.active_handles += 1;
    Ok(OpenLifecycleToken { wt_dev_ino })
}

#[cfg(unix)]
fn try_enter_reset(wt_dev_ino: (u64, u64)) -> Option<ResetLifecycleToken> {
    let mut map = IR_CACHE_LIFECYCLE
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let st = map.entry(wt_dev_ino).or_default();
    if st.resetting || st.active_handles > 0 {
        return None;
    }
    st.resetting = true;
    Some(ResetLifecycleToken { wt_dev_ino })
}

#[cfg(unix)]
fn checked_u32(val: i64, field: &str, as_invalid_meta: bool) -> Result<u32, IrCacheDbError> {
    u32::try_from(val).map_err(|_| {
        let msg = format!("{field} out of u32 range: {val}");
        if as_invalid_meta {
            IrCacheDbError::InvalidMetadata(msg)
        } else {
            IrCacheDbError::Corrupt(msg)
        }
    })
}

#[cfg(unix)]
fn checked_u16(val: i64, field: &str, as_invalid_meta: bool) -> Result<u16, IrCacheDbError> {
    u16::try_from(val).map_err(|_| {
        let msg = format!("{field} out of u16 range: {val}");
        if as_invalid_meta {
            IrCacheDbError::InvalidMetadata(msg)
        } else {
            IrCacheDbError::Corrupt(msg)
        }
    })
}

#[cfg(unix)]
fn checked_u64(val: i64, field: &str, as_invalid_meta: bool) -> Result<u64, IrCacheDbError> {
    u64::try_from(val).map_err(|_| {
        let msg = format!("{field} out of u64 range: {val}");
        if as_invalid_meta {
            IrCacheDbError::InvalidMetadata(msg)
        } else {
            IrCacheDbError::Corrupt(msg)
        }
    })
}

#[cfg(unix)]
fn checked_bool_01(val: i64, field: &str) -> Result<bool, IrCacheDbError> {
    match val {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(IrCacheDbError::Corrupt(format!(
            "{field} must be 0 or 1, got {val}"
        ))),
    }
}

/// Persistent SQLite IR cache connection anchored via `WorktreeDirHandle` (POSIX-safe Option R2-A)
/// and lifetime-bound to `&'g WorktreeCacheBuildGuard<'_>`.
///
/// Compile-time invariant: an `IrCacheDb<'g>` cannot outlive the `WorktreeCacheBuildGuard` that
/// proves cross-process `build.lock` ownership.
///
/// ```compile_fail,E0505
/// use priornoesis_storage::{GraphWorktreeLayout, IrCacheDb, IrCacheLimits, WorktreeCacheBuildLock};
///
/// fn guard_cannot_drop_while_db_in_use(layout: &GraphWorktreeLayout) {
///     let mut lock = WorktreeCacheBuildLock::open(layout).unwrap();
///     let guard = lock.acquire().unwrap();
///     let db = IrCacheDb::open_or_create(layout, IrCacheLimits::default(), &guard).unwrap();
///     drop(guard);
///     let _ = db.load_snapshot();
/// }
/// ```
///
/// ```compile_fail,E0597
/// use priornoesis_storage::{GraphWorktreeLayout, IrCacheDb, IrCacheLimits, WorktreeCacheBuildLock};
///
/// fn db_cannot_escape_guard_scope(layout: &GraphWorktreeLayout) {
///     let _escaped = {
///         let mut lock = WorktreeCacheBuildLock::open(layout).unwrap();
///         let guard = lock.acquire().unwrap();
///         IrCacheDb::open_existing(layout, IrCacheLimits::default(), &guard)
///             .unwrap()
///             .unwrap()
///     };
/// }
/// ```
///
/// ```compile_fail,E0505
/// use priornoesis_storage::{GraphWorktreeLayout, IrCacheDb, IrCacheLimits, WorktreeCacheBuildLock};
///
/// fn guard_cannot_drop_before_db_drop(layout: &GraphWorktreeLayout) {
///     let mut lock = WorktreeCacheBuildLock::open(layout).unwrap();
///     let guard = lock.acquire().unwrap();
///     let _db = IrCacheDb::open_or_create(layout, IrCacheLimits::default(), &guard).unwrap();
///     drop(guard);
/// }
/// ```
///
/// ```no_run
/// use priornoesis_storage::{GraphWorktreeLayout, IrCacheDb, IrCacheLimits, WorktreeCacheBuildLock};
///
/// fn db_dropped_before_guard_compiles(layout: &GraphWorktreeLayout) {
///     let mut lock = WorktreeCacheBuildLock::open(layout).unwrap();
///     let guard = lock.acquire().unwrap();
///     let db = IrCacheDb::open_or_create(layout, IrCacheLimits::default(), &guard).unwrap();
///     drop(db);
///     drop(guard);
/// }
/// ```
///
/// Concurrency & Threat boundary (Stage D `R2` Option R2-A + C1 closure):
/// - All cooperating lifecycle operations (`open_existing`, `open_or_create`, `write_snapshot`,
///   `try_safe_reset_under_lock`) require `&WorktreeCacheBuildGuard`, binding `build.lock` to the
///   target worktree's `(dev, ino)` for cross-process exclusion with zero extra lockfiles.
/// - Same-process lifecycle state (`IR_CACHE_LIFECYCLE`) serializes opening, closing, and reset
///   from before `fstatat`/open until after `Connection` drop or `unlinkat`.
/// - External WAL readers (active or idle) are detected via `PRAGMA locking_mode = EXCLUSIVE` +
///   `BEGIN EXCLUSIVE; ROLLBACK;` + `PRAGMA journal_mode = DELETE;` before any reset.
/// - Protects against symlink/hardlink/FIFO/foreign-UID/unsafe-mode entries on `ir_cache.sqlite`,
///   `-wal`, and `-shm` using `fstatat(wt_fd, ..., AT_SYMLINK_NOFOLLOW)` without opening/closing
///   auxiliary descriptors on existing SQLite or `-shm` inodes (preserving POSIX `fcntl(F_SETLK)` locks).
/// - `SQLITE_FCNTL_HAS_MOVED == 0` is a best-effort public-API check and does not prove complete
///   pre-open inode identity or eliminate hostile same-UID double-swap TOCTOU inside `$JEV_CACHE_DIR`.
#[cfg(unix)]
fn close_connection_strict(conn: Connection) -> bool {
    match conn.close() {
        Ok(()) => true,
        Err((c, _)) => {
            drop(c);
            false
        }
    }
}

pub struct IrCacheDb<'g> {
    #[cfg(unix)]
    conn: Option<Connection>,
    #[cfg(unix)]
    wt: WorktreeDirHandle,
    #[cfg(unix)]
    db_dev_ino: (u64, u64),
    #[cfg(unix)]
    limits: IrCacheLimits,
    #[cfg(unix)]
    quota_cap: Arc<quota_vfs::QuotaCap>,
    #[cfg(unix)]
    quota_vfs: Option<quota_vfs::QuotaVfsRegistration>,
    #[cfg(unix)]
    _open_token: Option<OpenLifecycleToken>,
    _guard_borrow: std::marker::PhantomData<&'g ()>,
}

impl Drop for IrCacheDb<'_> {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            // Explicitly close SQLite connection BEFORE unregistering and releasing its VFS
            // and open lifecycle token.
            let closed = match self.conn.take() {
                Some(conn) => close_connection_strict(conn),
                None => true,
            };
            if let Some(mut vfs) = self.quota_vfs.take() {
                vfs.unregister_and_release(closed);
            }
            let _ = self._open_token.take();
        }
    }
}

impl<'g> IrCacheDb<'g> {
    pub fn db_dev_ino(&self) -> Option<(u64, u64)> {
        #[cfg(unix)]
        {
            Some(self.db_dev_ino)
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    /// Open an existing `ir_cache.sqlite` read-write with POSIX-safe R2-A validation.
    /// Returns `Ok(None)` if `ir_cache.sqlite` does not exist yet.
    pub fn open_existing(
        layout: &GraphWorktreeLayout,
        limits: IrCacheLimits,
        guard: &'g WorktreeCacheBuildGuard<'_>,
    ) -> Result<Option<Self>, IrCacheDbError> {
        Self::open_impl(layout, limits, false, guard, || {})
    }

    #[doc(hidden)]
    pub fn open_existing_with_hook<F: FnOnce()>(
        layout: &GraphWorktreeLayout,
        limits: IrCacheLimits,
        guard: &'g WorktreeCacheBuildGuard<'_>,
        after_enter_before_open: F,
    ) -> Result<Option<Self>, IrCacheDbError> {
        Self::open_impl(layout, limits, false, guard, after_enter_before_open)
    }

    /// Open or exclusively create `ir_cache.sqlite` with POSIX-safe R2-A validation.
    pub fn open_or_create(
        layout: &GraphWorktreeLayout,
        limits: IrCacheLimits,
        guard: &'g WorktreeCacheBuildGuard<'_>,
    ) -> Result<Self, IrCacheDbError> {
        Self::open_impl(layout, limits, true, guard, || {})?
            .ok_or_else(|| IrCacheDbError::TransientIo("failed to create ir_cache.sqlite".to_string()))
    }

    fn open_impl<F: FnOnce()>(
        layout: &GraphWorktreeLayout,
        limits: IrCacheLimits,
        create_if_missing: bool,
        guard: &'g WorktreeCacheBuildGuard<'_>,
        after_enter_before_open: F,
    ) -> Result<Option<Self>, IrCacheDbError> {
        #[cfg(not(unix))]
        {
            let _ = (layout, limits, create_if_missing, guard);
            after_enter_before_open();
            Err(IrCacheDbError::UnsupportedPlatform(
                "IR cache requires Unix".to_string(),
            ))
        }
        #[cfg(unix)]
        {
            let wt = WorktreeDirHandle::open(&layout.worktree_dir)?;
            verify_guard_worktree(guard, wt.dev_ino())?;
            let open_token = try_enter_open(wt.dev_ino())?;
            after_enter_before_open();

            let wt_fd = wt.as_raw_fd();
            let canon_dir = wt.canonical_path()?;
            let db_path = canon_dir.join(DB_FILE_NAME);

            // Validate existing sidecars BEFORE opening SQLite (fstatat only; never open/close fds).
            if let Some(wal_st) = validate_entry_fstatat(wt_fd, WAL_FILE_NAME, limits.max_wal_bytes)? {
                if wal_st.size > 0 && wal_st.size < 32 && !create_if_missing {
                    return Err(IrCacheDbError::Corrupt(format!(
                        "truncated {WAL_FILE_NAME} header ({} bytes)",
                        wal_st.size
                    )));
                }
            }
            let _ = validate_entry_fstatat(wt_fd, SHM_FILE_NAME, limits.max_shm_bytes)?;

            let mut created_fresh = false;
            let pre_stat = match validate_entry_fstatat(wt_fd, DB_FILE_NAME, limits.max_db_bytes)? {
                Some(st) => {
                    if st.size == 0 && !create_if_missing {
                        return Err(IrCacheDbError::Corrupt(
                            "ir_cache.sqlite is zero-byte".to_string(),
                        ));
                    }
                    st
                }
                None => {
                    if !create_if_missing {
                        return Ok(None);
                    }
                    if limits.max_db_bytes < 4096 {
                        return Err(IrCacheDbError::CapExceeded(format!(
                            "ir_cache.sqlite minimum SQLite page size 4096 exceeds max_db_bytes {}",
                            limits.max_db_bytes
                        )));
                    }
                    if limits.max_wal_bytes < 4152 {
                        return Err(IrCacheDbError::CapExceeded(format!(
                            "ir_cache.sqlite minimum single-frame WAL size 4152 exceeds max_wal_bytes {}",
                            limits.max_wal_bytes
                        )));
                    }
                    created_fresh = true;
                    create_db_exclusive_and_close(wt_fd, limits.max_db_bytes)?
                }
            };

            let quota_cap =
                Arc::new(quota_vfs::QuotaCap::new(limits.max_db_bytes, limits.max_wal_bytes));
            let mut quota_vfs = quota_vfs::QuotaVfsRegistration::register(Arc::clone(&quota_cap))?;

            let cleanup_fresh_on_cap = |err: &IrCacheDbError| {
                if created_fresh && matches!(err, IrCacheDbError::CapExceeded(_)) {
                    for name in [
                        "ir_cache.sqlite-journal",
                        WAL_FILE_NAME,
                        SHM_FILE_NAME,
                        DB_FILE_NAME,
                    ] {
                        if let Ok(name_c) = std::ffi::CString::new(name) {
                            let _ = unsafe { libc::unlinkat(wt_fd, name_c.as_ptr(), 0) };
                        }
                    }
                }
            };

            let conn = match Connection::open_with_flags_and_vfs(
                &db_path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
                quota_vfs.name(),
            )
            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))
            {
                Ok(c) => c,
                Err(mut e) => {
                    if let Some(cap_err) = quota_cap.take_cap_error() {
                        e = cap_err;
                    }
                    quota_vfs.unregister_and_release(true);
                    cleanup_fresh_on_cap(&e);
                    return Err(e);
                }
            };

            let init_res = (|| -> Result<(), IrCacheDbError> {
                conn.busy_timeout(Duration::from_millis(IR_CACHE_BUSY_TIMEOUT_MS))
                    .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;

                // Post-open verification: fstatat inode match + SQLITE_FCNTL_HAS_MOVED == 0.
                let post_stat =
                    validate_entry_fstatat(wt_fd, DB_FILE_NAME, limits.max_db_bytes)?.ok_or_else(
                        || IrCacheDbError::UnsafePath("ir_cache.sqlite disappeared during open".to_string()),
                    )?;
                if post_stat.dev != pre_stat.dev || post_stat.ino != pre_stat.ino {
                    return Err(IrCacheDbError::UnsafePath(
                        "ir_cache.sqlite inode changed across open".to_string(),
                    ));
                }
                check_sqlite_has_moved(&conn)?;

                let page_sz_i64: i64 = conn
                    .query_row("PRAGMA page_size", [], |r| r.get(0))
                    .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                let page_sz = u64::try_from(page_sz_i64)
                    .ok()
                    .filter(|&v| v >= 512)
                    .unwrap_or(4096);
                quota_cap.page_size.store(page_sz, Ordering::SeqCst);

                let wal_limit_i64 =
                    i64::try_from(limits.max_wal_bytes.min(33_554_432)).unwrap_or(33_554_432);
                let max_pages_i64 =
                    i64::try_from((limits.max_db_bytes / page_sz).max(1)).unwrap_or(i64::MAX);
                conn.execute_batch(
                    "PRAGMA synchronous = NORMAL;
                     PRAGMA foreign_keys = ON;
                     PRAGMA cache_size = -16384;
                     PRAGMA mmap_size = 0;
                     PRAGMA wal_autocheckpoint = 0;",
                )
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                let actual_max_pages: i64 = conn
                    .query_row(&format!("PRAGMA max_page_count = {max_pages_i64}"), [], |r| {
                        r.get(0)
                    })
                    .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                if actual_max_pages > max_pages_i64 {
                    return Err(IrCacheDbError::CapExceeded(format!(
                        "existing logical IR cache page count {actual_max_pages} exceeds max_page_count {max_pages_i64} for max_db_bytes {}",
                        limits.max_db_bytes
                    )));
                }

                if created_fresh {
                    Self::validate_or_init_schema(&conn, true)?;
                }

                // Initialize WAL / pragmas cleanly without unnecessary write locks if already WAL.
                let current_mode: String = conn
                    .query_row("PRAGMA journal_mode", [], |r| r.get(0))
                    .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                if !current_mode.eq_ignore_ascii_case("wal") {
                    let new_mode: String = conn
                        .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    if !new_mode.eq_ignore_ascii_case("wal") {
                        return Err(IrCacheDbError::TransientIo(format!(
                            "failed to enable WAL mode (got '{new_mode}')"
                        )));
                    }
                }
                let _: i64 = conn
                    .query_row(&format!("PRAGMA journal_size_limit = {wal_limit_i64}"), [], |r| {
                        r.get(0)
                    })
                    .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;

                // Post-WAL sidecar re-validation via fstatat (zero openat+close).
                let post_wal_db =
                    validate_entry_fstatat(wt_fd, DB_FILE_NAME, limits.max_db_bytes)?.ok_or_else(
                        || IrCacheDbError::UnsafePath("ir_cache.sqlite missing post-WAL".to_string()),
                    )?;
                if post_wal_db.dev != pre_stat.dev || post_wal_db.ino != pre_stat.ino {
                    return Err(IrCacheDbError::UnsafePath(
                        "ir_cache.sqlite inode changed during WAL init".to_string(),
                    ));
                }
                let _ = validate_entry_fstatat(wt_fd, WAL_FILE_NAME, limits.max_wal_bytes)?;
                let _ = validate_entry_fstatat(wt_fd, SHM_FILE_NAME, limits.max_shm_bytes)?;

                if !created_fresh {
                    Self::validate_or_init_schema(&conn, false)?;
                }
                Ok(())
            })();

            if let Err(mut e) = init_res {
                if let Some(cap_err) = quota_cap.take_cap_error() {
                    e = cap_err;
                }
                let closed = close_connection_strict(conn);
                quota_vfs.unregister_and_release(closed);
                cleanup_fresh_on_cap(&e);
                return Err(e);
            }

            Ok(Some(Self {
                conn: Some(conn),
                wt,
                db_dev_ino: (pre_stat.dev, pre_stat.ino),
                limits,
                quota_cap,
                quota_vfs: Some(quota_vfs),
                _open_token: Some(open_token),
                _guard_borrow: std::marker::PhantomData,
            }))
        }
    }

    #[cfg(unix)]
    fn validate_or_init_schema(
        conn: &Connection,
        create_if_missing: bool,
    ) -> Result<(), IrCacheDbError> {
        let user_ver: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
        if user_ver == 0 {
            let table_count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('cache_meta','cached_manifests','cached_files','file_deps','cached_dep_groups','unresolved_waiters')",
                    [],
                    |r| r.get(0),
                )
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
            if table_count == 0 && create_if_missing {
                conn.execute_batch("BEGIN IMMEDIATE;")
                    .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                let res = (|| -> Result<(), IrCacheDbError> {
                    conn.execute_batch(IR_CACHE_SCHEMA_V3)
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    conn.execute_batch("PRAGMA user_version = 3;")
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    Ok(())
                })();
                match res {
                    Ok(()) => conn
                        .execute_batch("COMMIT;")
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    Err(e) => {
                        let _ = conn.execute_batch("ROLLBACK;");
                        return Err(e);
                    }
                }
            } else {
                return Err(IrCacheDbError::SchemaVersionMismatch {
                    actual: user_ver,
                    expected: IR_CACHE_SCHEMA_VERSION,
                });
            }
        } else if user_ver != IR_CACHE_SCHEMA_VERSION {
            return Err(IrCacheDbError::SchemaVersionMismatch {
                actual: user_ver,
                expected: IR_CACHE_SCHEMA_VERSION,
            });
        }

        let present_tables: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('cache_meta','cached_manifests','cached_files','file_deps','cached_dep_groups','unresolved_waiters')",
                [],
                |r| r.get(0),
            )
            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
        if present_tables != 6 {
            return Err(IrCacheDbError::Corrupt(format!(
                "IR cache missing required tables (found {present_tables}/6)"
            )));
        }
        Ok(())
    }

    pub fn query_connection_pragmas(&self) -> Result<IrCacheConnectionPragmas, IrCacheDbError> {
        #[cfg(not(unix))]
        {
            Err(IrCacheDbError::UnsupportedPlatform(
                "IR cache requires Unix".to_string(),
            ))
        }
        #[cfg(unix)]
        {
            let conn = self
                .conn
                .as_ref()
                .ok_or_else(|| IrCacheDbError::TransientIo("connection closed".to_string()))?;
            let journal_mode: String = conn
                .query_row("PRAGMA journal_mode", [], |r| r.get(0))
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
            let synchronous: i64 = conn
                .query_row("PRAGMA synchronous", [], |r| r.get(0))
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
            let foreign_keys: i64 = conn
                .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
            let cache_size: i64 = conn
                .query_row("PRAGMA cache_size", [], |r| r.get(0))
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
            let mmap_size: i64 = conn
                .query_row("PRAGMA mmap_size", [], |r| r.get(0))
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
            let journal_size_limit: i64 = conn
                .query_row("PRAGMA journal_size_limit", [], |r| r.get(0))
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
            let max_page_count: i64 = conn
                .query_row("PRAGMA max_page_count", [], |r| r.get(0))
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
            Ok(IrCacheConnectionPragmas {
                journal_mode,
                synchronous,
                foreign_keys,
                cache_size,
                mmap_size,
                journal_size_limit,
                max_page_count,
            })
        }
    }

    /// Legacy compatibility projection returning `IrCacheSnapshotData` for existing callers/tests.
    /// Not the authoritative representation for multi-language partitions; use `load_snapshot_v2`.
    pub fn load_snapshot(&self) -> Result<Option<IrCacheSnapshotData>, IrCacheDbError> {
        Ok(self.load_snapshot_v2()?.map(|v2| IrCacheSnapshotData {
            meta: v2.meta.legacy,
            manifests: v2.manifests,
            files: v2.files,
            file_deps: v2.file_deps,
            unresolved_waiters: v2.unresolved_waiters,
        }))
    }

    pub fn load_snapshot_v2(&self) -> Result<Option<IrCacheSnapshotV2>, IrCacheDbError> {
        let mut snapshot = None;
        self.visit_snapshot_v2(|row| {
            let Some(snap) = &mut snapshot else {
                let IrCacheSnapshotV2Row::Metadata(meta, counts) = row else {
                    unreachable!("V2 metadata precedes all data rows");
                };
                snapshot = Some(IrCacheSnapshotV2 {
                    meta,
                    manifests: Vec::with_capacity(counts.manifests),
                    files: Vec::with_capacity(counts.files),
                    file_deps: Vec::with_capacity(counts.file_deps),
                    unresolved_waiters: Vec::with_capacity(counts.unresolved_waiters),
                });
                return Ok(());
            };
            match row {
                IrCacheSnapshotV2Row::Metadata(..) => unreachable!("V2 metadata is unique"),
                IrCacheSnapshotV2Row::Manifest(row) => snap.manifests.push(row),
                IrCacheSnapshotV2Row::File(row) => snap.files.push(row),
                IrCacheSnapshotV2Row::Dependency(src, dst) => snap.file_deps.push((src, dst)),
                IrCacheSnapshotV2Row::Waiter(key, file) => snap.unresolved_waiters.push((key, file)),
            }
            Ok(())
        })?;
        Ok(snapshot)
    }

    pub fn load_snapshot_v3(&self) -> Result<Option<IrCacheSnapshotV3>, IrCacheDbError> {
        let mut snapshot = None;
        self.visit_snapshot_v3(|row| {
            let Some(snap) = &mut snapshot else {
                let IrCacheSnapshotV3Row::Metadata(meta, counts) = row else {
                    unreachable!("V3 metadata precedes all data rows");
                };
                snapshot = Some(IrCacheSnapshotV3 {
                    meta,
                    manifests: Vec::with_capacity(counts.manifests),
                    files: Vec::with_capacity(counts.files),
                    file_deps: Vec::with_capacity(counts.file_deps),
                    dep_groups: Vec::with_capacity(counts.dep_groups),
                    unresolved_waiters: Vec::with_capacity(counts.unresolved_waiters),
                });
                return Ok(());
            };
            match row {
                IrCacheSnapshotV3Row::Metadata(..) => unreachable!("V3 metadata is unique"),
                IrCacheSnapshotV3Row::Manifest(row) => snap.manifests.push(row),
                IrCacheSnapshotV3Row::File(row) => snap.files.push(row),
                IrCacheSnapshotV3Row::Dependency(src, dst) => snap.file_deps.push((src, dst)),
                IrCacheSnapshotV3Row::DepGroup(grp) => snap.dep_groups.push(grp),
                IrCacheSnapshotV3Row::Waiter(key, file) => snap.unresolved_waiters.push((key, file)),
            }
            Ok(())
        })?;
        Ok(snapshot)
    }

    /// Visit rows from one read transaction after the existing V2 cap checks.
    /// A missing metadata row yields no events. Callers own their staging and
    /// commit it only after the full visit succeeds.
    pub fn visit_snapshot_v2(
        &self,
        mut visit: impl FnMut(IrCacheSnapshotV2Row) -> Result<(), IrCacheDbError>,
    ) -> Result<(), IrCacheDbError> {
        self.visit_snapshot_v3(|row| match row {
            IrCacheSnapshotV3Row::Metadata(meta, counts) => visit(IrCacheSnapshotV2Row::Metadata(
                meta,
                IrCacheSnapshotV2Counts {
                    manifests: counts.manifests,
                    files: counts.files,
                    file_deps: counts.file_deps,
                    unresolved_waiters: counts.unresolved_waiters,
                },
            )),
            IrCacheSnapshotV3Row::Manifest(m) => visit(IrCacheSnapshotV2Row::Manifest(m)),
            IrCacheSnapshotV3Row::File(f) => visit(IrCacheSnapshotV2Row::File(f)),
            IrCacheSnapshotV3Row::Dependency(s, d) => visit(IrCacheSnapshotV2Row::Dependency(s, d)),
            IrCacheSnapshotV3Row::DepGroup(_) => Ok(()),
            IrCacheSnapshotV3Row::Waiter(k, f) => visit(IrCacheSnapshotV2Row::Waiter(k, f)),
        })
    }

    /// Visit rows from one checked V3 read transaction (including `cached_dep_groups`).
    pub fn visit_snapshot_v3(
        &self,
        visit: impl FnMut(IrCacheSnapshotV3Row) -> Result<(), IrCacheDbError>,
    ) -> Result<(), IrCacheDbError> {
        self.visit_snapshot_v3_with_admission(|_, _| Ok(()), visit)
    }

    /// Visit rows from one checked V3 read transaction, calling `before_row`
    /// with zero-copy column byte sizes before allocating row buffers.
    pub fn visit_snapshot_v3_with_admission(
        &self,
        before_row: impl FnMut(&'static str, usize) -> Result<(), IrCacheDbError>,
        visit: impl FnMut(IrCacheSnapshotV3Row) -> Result<(), IrCacheDbError>,
    ) -> Result<(), IrCacheDbError> {
        #[cfg(not(unix))]
        {
            let _ = (before_row, visit);
            Err(IrCacheDbError::UnsupportedPlatform(
                "IR cache requires Unix".to_string(),
            ))
        }
        #[cfg(unix)]
        {
            let conn = self
                .conn
                .as_ref()
                .ok_or_else(|| IrCacheDbError::TransientIo("connection closed".to_string()))?;

            conn.execute_batch("BEGIN DEFERRED;")
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
            let res = self.visit_snapshot_v3_tx(conn, before_row, visit);
            let _ = conn.execute_batch("ROLLBACK;");
            res
        }
    }

    #[cfg(unix)]
    fn row_ref_len(row: &rusqlite::Row<'_>, idx: usize) -> Result<usize, IrCacheDbError> {
        match row
            .get_ref(idx)
            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?
        {
            rusqlite::types::ValueRef::Null => Ok(0),
            rusqlite::types::ValueRef::Text(b) | rusqlite::types::ValueRef::Blob(b) => Ok(b.len()),
            rusqlite::types::ValueRef::Integer(_) | rusqlite::types::ValueRef::Real(_) => Ok(0),
        }
    }

    #[cfg(unix)]
    fn visit_snapshot_v3_tx(
        &self,
        conn: &Connection,
        mut before_row: impl FnMut(&'static str, usize) -> Result<(), IrCacheDbError>,
        mut visit: impl FnMut(IrCacheSnapshotV3Row) -> Result<(), IrCacheDbError>,
    ) -> Result<(), IrCacheDbError> {
        let mut meta_stmt = conn
            .prepare(
                "SELECT worktree_id, builder_semantics_ver, ir_codec_version, normalizer_ver,
                        py_grammar_epoch, ts_grammar_epoch, js_grammar_epoch, rs_grammar_epoch,
                        enabled_langs_mask, resolution_profile_id, last_generation_id,
                        last_dirty_sig_hex, community_state_blake3, length(community_state_blob),
                        community_state_blob, updated_at_unix,
                        grammar_epochs_json, grammar_epochs_blake3
                 FROM cache_meta WHERE id = 1",
            )
            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;

        let mut meta_rows = meta_stmt
            .query([])
            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
        let Some(row) = meta_rows
            .next()
            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?
        else {
            return Ok(());
        };

        let worktree_id: String = row
            .get(0)
            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
        let py_grammar_epoch = checked_u32(
            row.get::<_, i64>(4)
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
            "cache_meta.py_grammar_epoch",
            true,
        )?;
        let ts_grammar_epoch = checked_u32(
            row.get::<_, i64>(5)
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
            "cache_meta.ts_grammar_epoch",
            true,
        )?;
        let js_grammar_epoch = checked_u32(
            row.get::<_, i64>(6)
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
            "cache_meta.js_grammar_epoch",
            true,
        )?;
        let rs_grammar_epoch = checked_u32(
            row.get::<_, i64>(7)
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
            "cache_meta.rs_grammar_epoch",
            true,
        )?;
        let grammar_epochs_json: String = row
            .get(16)
            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
        let grammar_epochs_blake3: String = row
            .get(17)
            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;

        // Validate canonical grammar-epoch metadata, digest, and legacy column consistency
        // strictly BEFORE community_state_blob cap checks or BLOB materialization.
        let grammar_epochs = parse_canonical_grammar_epochs(&grammar_epochs_json)?;
        validate_grammar_epochs_digest(
            &worktree_id,
            &grammar_epochs_json,
            &grammar_epochs_blake3,
            "cache_meta.grammar_epochs_blake3",
        )?;
        validate_legacy_grammar_columns(
            py_grammar_epoch,
            ts_grammar_epoch,
            js_grammar_epoch,
            rs_grammar_epoch,
            &grammar_epochs,
        )?;

        let comm_len: Option<i64> = row
            .get(13)
            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
        let comm_len_usize = if let Some(len) = comm_len {
            let len_u = usize::try_from(len).map_err(|_| {
                IrCacheDbError::CapExceeded(format!(
                    "community_state_blob size {len} out of usize range"
                ))
            })?;
            if len_u > self.limits.max_blob_bytes {
                return Err(IrCacheDbError::CapExceeded(format!(
                    "community_state_blob size {len} exceeds {}",
                    self.limits.max_blob_bytes
                )));
            }
            len_u
        } else {
            0
        };

        let meta_pre_bytes = comm_len_usize
            .saturating_add(Self::row_ref_len(row, 11)?)
            .saturating_add(Self::row_ref_len(row, 12)?);
        before_row("verified-cache-meta", meta_pre_bytes)?;

        let meta = IrCacheMetaRow {
            worktree_id,
            builder_semantics_ver: checked_u32(
                row.get::<_, i64>(1)
                    .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                "cache_meta.builder_semantics_ver",
                true,
            )?,
            ir_codec_version: checked_u32(
                row.get::<_, i64>(2)
                    .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                "cache_meta.ir_codec_version",
                true,
            )?,
            normalizer_ver: checked_u16(
                row.get::<_, i64>(3)
                    .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                "cache_meta.normalizer_ver",
                true,
            )?,
            py_grammar_epoch,
            ts_grammar_epoch,
            js_grammar_epoch,
            rs_grammar_epoch,
            enabled_langs_mask: checked_u32(
                row.get::<_, i64>(8)
                    .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                "cache_meta.enabled_langs_mask",
                true,
            )?,
            resolution_profile_id: checked_u32(
                row.get::<_, i64>(9)
                    .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                "cache_meta.resolution_profile_id",
                true,
            )?,
            last_generation_id: checked_u64(
                row.get::<_, i64>(10)
                    .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                "cache_meta.last_generation_id",
                false,
            )?,
            last_dirty_sig_hex: row
                .get(11)
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
            community_state_blake3: row
                .get(12)
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
            community_state_blob: row
                .get(14)
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
            updated_at_unix: checked_u64(
                row.get::<_, i64>(15)
                    .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                "cache_meta.updated_at_unix",
                false,
            )?,
        };
        drop(meta_rows);
        drop(meta_stmt);

        let meta_v2 = IrCacheMetaV2 {
            legacy: meta,
            grammar_epochs,
            grammar_epochs_json,
            grammar_epochs_blake3,
        };

        // Pre-allocation cap checks BEFORE reading any BLOBs into memory.
        let file_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM cached_files", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
        let file_cnt_usize = usize::try_from(file_cnt)
            .ok()
            .filter(|&c| c <= self.limits.max_cached_files)
            .ok_or_else(|| {
                IrCacheDbError::CapExceeded(format!(
                    "cached_files count {file_cnt} exceeds {}",
                    self.limits.max_cached_files
                ))
            })?;
        let man_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM cached_manifests", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
        let man_cnt_usize = usize::try_from(man_cnt)
            .ok()
            .filter(|&c| c <= self.limits.max_cached_manifests)
            .ok_or_else(|| {
                IrCacheDbError::CapExceeded(format!(
                    "cached_manifests count {man_cnt} exceeds {}",
                    self.limits.max_cached_manifests
                ))
            })?;
        let dep_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM file_deps", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
        let dep_cnt_usize = usize::try_from(dep_cnt)
            .ok()
            .filter(|&c| c <= self.limits.max_file_deps)
            .ok_or_else(|| {
                IrCacheDbError::CapExceeded(format!(
                    "file_deps count {dep_cnt} exceeds {}",
                    self.limits.max_file_deps
                ))
            })?;
        let wait_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM unresolved_waiters", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
        let wait_cnt_usize = usize::try_from(wait_cnt)
            .ok()
            .filter(|&c| c <= self.limits.max_unresolved_waiters)
            .ok_or_else(|| {
                IrCacheDbError::CapExceeded(format!(
                    "unresolved_waiters count {wait_cnt} exceeds {}",
                    self.limits.max_unresolved_waiters
                ))
            })?;
        let grp_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM cached_dep_groups", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
        let max_groups = self
            .limits
            .max_file_deps
            .max(self.limits.max_cached_files.saturating_mul(4));
        let grp_cnt_usize = usize::try_from(grp_cnt)
            .ok()
            .filter(|&c| c <= max_groups)
            .ok_or_else(|| {
                IrCacheDbError::CapExceeded(format!(
                    "cached_dep_groups count {grp_cnt} exceeds {max_groups}"
                ))
            })?;

        let (max_parsed, max_resolved, sum_file_blobs): (i64, i64, i64) = conn
            .query_row(
                "SELECT COALESCE(MAX(length(parsed_payload)), 0),
                        COALESCE(MAX(length(resolved_payload)), 0),
                        COALESCE(SUM(length(parsed_payload) + length(resolved_payload)), 0)
                 FROM cached_files",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
        let (max_man_blob, sum_man_blobs): (i64, i64) = conn
            .query_row(
                "SELECT COALESCE(MAX(length(raw_bytes)), 0),
                        COALESCE(SUM(length(raw_bytes)), 0)
                 FROM cached_manifests",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;

        let max_b = self.limits.max_blob_bytes;
        let max_parsed_u = usize::try_from(max_parsed).unwrap_or(usize::MAX);
        let max_resolved_u = usize::try_from(max_resolved).unwrap_or(usize::MAX);
        let max_man_u = usize::try_from(max_man_blob).unwrap_or(usize::MAX);
        if max_parsed_u > max_b || max_resolved_u > max_b || max_man_u > max_b {
            return Err(IrCacheDbError::CapExceeded(format!(
                "blob size exceeds max_blob_bytes ({})",
                self.limits.max_blob_bytes
            )));
        }
        let sum_file_u = usize::try_from(sum_file_blobs).map_err(|_| {
            IrCacheDbError::CapExceeded("sum of file blob bytes out of range".to_string())
        })?;
        let sum_man_u = usize::try_from(sum_man_blobs).map_err(|_| {
            IrCacheDbError::CapExceeded("sum of manifest blob bytes out of range".to_string())
        })?;
        let total_blob_bytes = sum_file_u
            .saturating_add(sum_man_u)
            .saturating_add(comm_len_usize);
        if total_blob_bytes > self.limits.max_total_hydrated_bytes {
            return Err(IrCacheDbError::CapExceeded(format!(
                "total hydrated blob bytes {total_blob_bytes} exceeds {}",
                self.limits.max_total_hydrated_bytes
            )));
        }

        visit(IrCacheSnapshotV3Row::Metadata(
            meta_v2,
            IrCacheSnapshotV3Counts {
                manifests: man_cnt_usize,
                files: file_cnt_usize,
                file_deps: dep_cnt_usize,
                dep_groups: grp_cnt_usize,
                unresolved_waiters: wait_cnt_usize,
            },
        ))?;
        {
            let mut stmt = conn
                .prepare(
                    "SELECT rel_path, partition, content_blake3, raw_bytes
                     FROM cached_manifests ORDER BY rel_path",
                )
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
            let mut rows = stmt
                .query([])
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
            while let Some(r) = rows
                .next()
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?
            {
                let pre_bytes = Self::row_ref_len(r, 0)?
                    .saturating_add(Self::row_ref_len(r, 3)?)
                    .saturating_add(64);
                before_row("verified-cache-manifest", pre_bytes)?;
                visit(IrCacheSnapshotV3Row::Manifest(CachedManifestRow {
                    rel_path: r.get(0).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    partition: r.get(1).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    content_blake3: r
                        .get(2)
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    raw_bytes: r.get(3).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                }))?;
            }
        }

        {
            let mut stmt = conn
                .prepare(
                    "SELECT rel_path, partition, content_blake3, body_fp, file_resolution_fp,
                            resolution_fp, resolution_completeness, parse_status,
                            parse_error_count, has_wildcard_import, parsed_payload_blake3,
                            parsed_payload, resolved_payload_blake3, resolved_payload,
                            updated_at_unix
                     FROM cached_files ORDER BY rel_path",
                )
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
            let mut rows = stmt
                .query([])
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
            while let Some(r) = rows
                .next()
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?
            {
                let pre_bytes = Self::row_ref_len(r, 0)?
                    .saturating_add(Self::row_ref_len(r, 1)?)
                    .saturating_add(Self::row_ref_len(r, 2)?)
                    .saturating_add(Self::row_ref_len(r, 3)?)
                    .saturating_add(Self::row_ref_len(r, 4)?)
                    .saturating_add(Self::row_ref_len(r, 5)?)
                    .saturating_add(Self::row_ref_len(r, 6)?)
                    .saturating_add(Self::row_ref_len(r, 7)?)
                    .saturating_add(Self::row_ref_len(r, 11)?)
                    .saturating_add(Self::row_ref_len(r, 13)?);
                before_row("verified-cache-row", pre_bytes)?;
                visit(IrCacheSnapshotV3Row::File(CachedFileRow {
                    rel_path: r.get(0).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    partition: r.get(1).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    content_blake3: r
                        .get(2)
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    body_fp: r.get(3).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    file_resolution_fp: r
                        .get(4)
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    resolution_fp: r
                        .get(5)
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    resolution_completeness: r
                        .get(6)
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    parse_status: r
                        .get(7)
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    parse_error_count: checked_u32(
                        r.get::<_, i64>(8)
                            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                        "cached_files.parse_error_count",
                        false,
                    )?,
                    has_wildcard_import: checked_bool_01(
                        r.get::<_, i64>(9)
                            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                        "cached_files.has_wildcard_import",
                    )?,
                    parsed_payload_blake3: r
                        .get(10)
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    parsed_payload: r
                        .get(11)
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    resolved_payload_blake3: r
                        .get(12)
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    resolved_payload: r
                        .get(13)
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    updated_at_unix: checked_u64(
                        r.get::<_, i64>(14)
                            .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                        "cached_files.updated_at_unix",
                        false,
                    )?,
                }))?;
            }
        }

        {
            let mut stmt = conn
                .prepare("SELECT src_file, dst_file FROM file_deps ORDER BY src_file, dst_file")
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
            let mut rows = stmt
                .query([])
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
            while let Some(r) = rows
                .next()
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?
            {
                let pre_bytes = Self::row_ref_len(r, 1)?.saturating_add(48);
                before_row("verified-cache-dep", pre_bytes)?;
                visit(IrCacheSnapshotV3Row::Dependency(
                    r.get(0).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    r.get(1).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                ))?;
            }
        }

        {
            let mut stmt = conn
                .prepare(
                    "SELECT rel_path, group_kind, group_key, role
                     FROM cached_dep_groups ORDER BY rel_path, group_kind",
                )
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
            let mut rows = stmt
                .query([])
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
            while let Some(r) = rows
                .next()
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?
            {
                let pre_bytes = std::mem::size_of::<CachedDepGroupRow>()
                    .saturating_add(Self::row_ref_len(r, 0)?)
                    .saturating_add(Self::row_ref_len(r, 1)?)
                    .saturating_add(Self::row_ref_len(r, 2)?)
                    .saturating_add(Self::row_ref_len(r, 3)?);
                before_row("verified-cache-dep-group", pre_bytes)?;
                visit(IrCacheSnapshotV3Row::DepGroup(CachedDepGroupRow {
                    rel_path: r.get(0).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    group_kind: r.get(1).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    group_key: r.get(2).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    role: r.get(3).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                }))?;
            }
        }

        {
            let mut stmt = conn
                .prepare(
                    "SELECT waiter_key, waiting_file FROM unresolved_waiters ORDER BY waiter_key, waiting_file",
                )
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
            let mut rows = stmt
                .query([])
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
            while let Some(r) = rows
                .next()
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?
            {
                let pre_bytes = Self::row_ref_len(r, 0)?.saturating_add(48);
                before_row("verified-cache-waiter", pre_bytes)?;
                visit(IrCacheSnapshotV3Row::Waiter(
                    r.get(0).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                    r.get(1).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                ))?;
            }
        }

        Ok(())
    }

    /// Legacy compatibility projection accepting `IrCacheSnapshotData` for existing callers/tests.
    /// Not the authoritative representation for future language partitions; use `write_snapshot_v2`.
    pub fn write_snapshot(
        &mut self,
        snap: &IrCacheSnapshotData,
        guard: &WorktreeCacheBuildGuard<'_>,
    ) -> Result<(), IrCacheDbError> {
        let epochs = default_legacy_grammar_epochs_map(&snap.meta);
        let epochs_json = encode_canonical_grammar_epochs(&epochs)?;
        let digest = compute_grammar_epochs_blake3(&snap.meta.worktree_id, &epochs_json);
        let v2 = IrCacheSnapshotV2 {
            meta: IrCacheMetaV2 {
                legacy: snap.meta.clone(),
                grammar_epochs: epochs,
                grammar_epochs_json: epochs_json,
                grammar_epochs_blake3: digest,
            },
            manifests: snap.manifests.clone(),
            files: snap.files.clone(),
            file_deps: snap.file_deps.clone(),
            unresolved_waiters: snap.unresolved_waiters.clone(),
        };
        self.write_snapshot_v2(&v2, guard)
    }

    pub fn write_snapshot_v2(
        &mut self,
        snap: &IrCacheSnapshotV2,
        guard: &WorktreeCacheBuildGuard<'_>,
    ) -> Result<(), IrCacheDbError> {
        let v3 = IrCacheSnapshotV3 {
            meta: snap.meta.clone(),
            manifests: snap.manifests.clone(),
            files: snap.files.clone(),
            file_deps: snap.file_deps.clone(),
            dep_groups: Vec::new(),
            unresolved_waiters: snap.unresolved_waiters.clone(),
        };
        self.write_snapshot_v3_with_stats(&v3, guard).map(|_| ())
    }

    pub fn write_snapshot_v3_with_stats(
        &mut self,
        snap: &IrCacheSnapshotV3,
        guard: &WorktreeCacheBuildGuard<'_>,
    ) -> Result<IrCacheDeltaWriteStats, IrCacheDbError> {
        #[cfg(not(unix))]
        {
            let _ = (snap, guard);
            Err(IrCacheDbError::UnsupportedPlatform(
                "IR cache requires Unix".to_string(),
            ))
        }
        #[cfg(unix)]
        {
            use std::collections::{BTreeSet, HashSet};

            let canonical_json = encode_canonical_grammar_epochs(&snap.meta.grammar_epochs)?;
            if canonical_json != snap.meta.grammar_epochs_json {
                return Err(IrCacheDbError::InvalidMetadata(
                    "IrCacheMetaV2.grammar_epochs_json does not match canonical map".to_string(),
                ));
            }
            validate_legacy_vs_grammar_epochs(&snap.meta.legacy, &snap.meta.grammar_epochs)?;
            validate_grammar_epochs_digest(
                &snap.meta.legacy.worktree_id,
                &canonical_json,
                &snap.meta.grammar_epochs_blake3,
                "IrCacheMetaV2.grammar_epochs_blake3",
            )?;

            if snap.files.len() > self.limits.max_cached_files {
                return Err(IrCacheDbError::CapExceeded(format!(
                    "cached_files count {} exceeds {}",
                    snap.files.len(),
                    self.limits.max_cached_files
                )));
            }
            if snap.manifests.len() > self.limits.max_cached_manifests {
                return Err(IrCacheDbError::CapExceeded(format!(
                    "cached_manifests count {} exceeds {}",
                    snap.manifests.len(),
                    self.limits.max_cached_manifests
                )));
            }
            if snap.file_deps.len() > self.limits.max_file_deps {
                return Err(IrCacheDbError::CapExceeded(format!(
                    "file_deps count {} exceeds {}",
                    snap.file_deps.len(),
                    self.limits.max_file_deps
                )));
            }
            if snap.unresolved_waiters.len() > self.limits.max_unresolved_waiters {
                return Err(IrCacheDbError::CapExceeded(format!(
                    "unresolved_waiters count {} exceeds {}",
                    snap.unresolved_waiters.len(),
                    self.limits.max_unresolved_waiters
                )));
            }
            let max_groups = self
                .limits
                .max_file_deps
                .max(self.limits.max_cached_files.saturating_mul(4));
            if snap.dep_groups.len() > max_groups {
                return Err(IrCacheDbError::CapExceeded(format!(
                    "cached_dep_groups count {} exceeds {max_groups}",
                    snap.dep_groups.len()
                )));
            }
            let comm_len = snap
                .meta
                .legacy
                .community_state_blob
                .as_ref()
                .map_or(0, Vec::len);
            if comm_len > self.limits.max_blob_bytes {
                return Err(IrCacheDbError::CapExceeded(format!(
                    "community_state_blob size {comm_len} exceeds {}",
                    self.limits.max_blob_bytes
                )));
            }
            let mut total_blobs = comm_len;
            for m in &snap.manifests {
                if m.raw_bytes.len() > self.limits.max_blob_bytes {
                    return Err(IrCacheDbError::CapExceeded(format!(
                        "manifest '{}' size {} exceeds {}",
                        m.rel_path,
                        m.raw_bytes.len(),
                        self.limits.max_blob_bytes
                    )));
                }
                total_blobs = total_blobs.saturating_add(m.raw_bytes.len());
            }
            for f in &snap.files {
                if f.parsed_payload.len() > self.limits.max_blob_bytes
                    || f.resolved_payload.len() > self.limits.max_blob_bytes
                {
                    return Err(IrCacheDbError::CapExceeded(format!(
                        "file '{}' blob size exceeds {}",
                        f.rel_path, self.limits.max_blob_bytes
                    )));
                }
                total_blobs = total_blobs
                    .saturating_add(f.parsed_payload.len())
                    .saturating_add(f.resolved_payload.len());
            }
            if (total_blobs as u64) > self.limits.max_db_bytes {
                return Err(IrCacheDbError::CapExceeded(format!(
                    "total payload blob bytes {total_blobs} exceeds max_db_bytes {}",
                    self.limits.max_db_bytes
                )));
            }
            if total_blobs > MAX_TOTAL_HYDRATED_BYTES {
                return Err(IrCacheDbError::CapExceeded(format!(
                    "total payload blob bytes {total_blobs} exceeds MAX_TOTAL_HYDRATED_BYTES {MAX_TOTAL_HYDRATED_BYTES}"
                )));
            }

            verify_guard_worktree(guard, self.wt.dev_ino())?;
            let wt_fd = self.wt.as_raw_fd();
            let cur_db = validate_entry_fstatat(wt_fd, DB_FILE_NAME, self.limits.max_db_bytes)?
                .ok_or_else(|| {
                    IrCacheDbError::UnsafePath("ir_cache.sqlite missing before write".to_string())
                })?;
            if (cur_db.dev, cur_db.ino) != self.db_dev_ino {
                return Err(IrCacheDbError::UnsafePath(
                    "ir_cache.sqlite inode mismatch before write".to_string(),
                ));
            }
            let _ = validate_entry_fstatat(wt_fd, WAL_FILE_NAME, self.limits.max_wal_bytes)?;
            let _ = validate_entry_fstatat(wt_fd, SHM_FILE_NAME, self.limits.max_shm_bytes)?;

            let conn = self
                .conn
                .as_ref()
                .ok_or_else(|| IrCacheDbError::TransientIo("connection closed".to_string()))?;

            self.quota_cap.clear_flags();
            let page_sz = self.quota_cap.page_size.load(Ordering::SeqCst).max(512);
            if self.limits.max_db_bytes < page_sz {
                return Err(IrCacheDbError::CapExceeded(format!(
                    "max_db_bytes {} below SQLite page size {page_sz}",
                    self.limits.max_db_bytes
                )));
            }
            let frame_sz = page_sz.saturating_add(24);
            let min_one_frame_wal = 32u64.saturating_add(frame_sz);
            if self.limits.max_wal_bytes < min_one_frame_wal {
                return Err(IrCacheDbError::CapExceeded(format!(
                    "max_wal_bytes {} below minimum single-frame WAL size {min_one_frame_wal}",
                    self.limits.max_wal_bytes
                )));
            }

            struct BusyTimeoutRestore<'c>(&'c Connection);
            impl Drop for BusyTimeoutRestore<'_> {
                fn drop(&mut self) {
                    let _ = self
                        .0
                        .busy_timeout(Duration::from_millis(IR_CACHE_BUSY_TIMEOUT_MS));
                }
            }

            if let Some(wal_st) = validate_entry_fstatat(wt_fd, WAL_FILE_NAME, self.limits.max_wal_bytes)? {
                if wal_st.size > 0 {
                    let _ = conn.busy_timeout(Duration::from_millis(0));
                    let _restore = BusyTimeoutRestore(conn);
                    match conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                        Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
                    }) {
                        Ok((_busy, _log, _done)) => {}
                        Err(e) => {
                            if let Some(cap_err) = self.quota_cap.take_cap_error() {
                                return Err(cap_err);
                            }
                            let mapped = map_sqlite_err(e, 0);
                            if !matches!(mapped, IrCacheDbError::BusyTimeout { .. }) {
                                return Err(mapped);
                            }
                        }
                    }
                }
            }
            let _ = validate_entry_fstatat(wt_fd, WAL_FILE_NAME, self.limits.max_wal_bytes)?;
            let _ = validate_entry_fstatat(wt_fd, SHM_FILE_NAME, self.limits.max_shm_bytes)?;

            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;

            let mut stats = IrCacheDeltaWriteStats::default();
            let write_res = (|| -> Result<(), IrCacheDbError> {
                let ts = if snap.meta.legacy.updated_at_unix == 0 {
                    now_unix_secs() as i64
                } else {
                    i64::try_from(snap.meta.legacy.updated_at_unix).map_err(|_| {
                        IrCacheDbError::InvalidMetadata(format!(
                            "updated_at_unix {} exceeds i64::MAX",
                            snap.meta.legacy.updated_at_unix
                        ))
                    })?
                };
                let last_gen_i64 =
                    i64::try_from(snap.meta.legacy.last_generation_id).map_err(|_| {
                        IrCacheDbError::InvalidMetadata(format!(
                            "last_generation_id {} exceeds i64::MAX",
                            snap.meta.legacy.last_generation_id
                        ))
                    })?;

                // 1. Diff existing child tables BEFORE parent deletions so foreign-key cascades
                // neither alter counts nor mask orphaned rows.
                let mut old_waiters: BTreeSet<(String, String)> = BTreeSet::new();
                {
                    let mut stmt = conn
                        .prepare("SELECT waiter_key, waiting_file FROM unresolved_waiters")
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    let mut rows = stmt
                        .query([])
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    while let Some(r) = rows
                        .next()
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?
                    {
                        old_waiters.insert((
                            r.get(0).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                            r.get(1).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                        ));
                    }
                }
                let mut old_deps: BTreeSet<(String, String)> = BTreeSet::new();
                {
                    let mut stmt = conn
                        .prepare("SELECT src_file, dst_file FROM file_deps")
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    let mut rows = stmt
                        .query([])
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    while let Some(r) = rows
                        .next()
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?
                    {
                        old_deps.insert((
                            r.get(0).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                            r.get(1).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                        ));
                    }
                }
                let mut old_groups: BTreeMap<(String, String), (String, String)> = BTreeMap::new();
                {
                    let mut stmt = conn
                        .prepare(
                            "SELECT rel_path, group_kind, group_key, role FROM cached_dep_groups",
                        )
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    let mut rows = stmt
                        .query([])
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    while let Some(r) = rows
                        .next()
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?
                    {
                        old_groups.insert(
                            (
                                r.get(0).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                                r.get(1).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                            ),
                            (
                                r.get(2).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                                r.get(3).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                            ),
                        );
                    }
                }

                let new_waiters: BTreeSet<(&str, &str)> = snap
                    .unresolved_waiters
                    .iter()
                    .map(|(k, f)| (k.as_str(), f.as_str()))
                    .collect();
                let new_deps: BTreeSet<(&str, &str)> = snap
                    .file_deps
                    .iter()
                    .map(|(s, d)| (s.as_str(), d.as_str()))
                    .collect();
                let new_group_keys: BTreeSet<(&str, &str)> = snap
                    .dep_groups
                    .iter()
                    .map(|g| (g.rel_path.as_str(), g.group_kind.as_str()))
                    .collect();

                {
                    let mut stmt = conn
                        .prepare(
                            "DELETE FROM unresolved_waiters WHERE waiter_key = ?1 AND waiting_file = ?2",
                        )
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    for (wk, wf) in &old_waiters {
                        if !new_waiters.contains(&(wk.as_str(), wf.as_str())) {
                            stmt.execute(params![wk, wf])
                                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                            stats.waiter_rows_deleted += 1;
                        }
                    }
                }
                {
                    let mut stmt = conn
                        .prepare("DELETE FROM file_deps WHERE src_file = ?1 AND dst_file = ?2")
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    for (src, dst) in &old_deps {
                        if !new_deps.contains(&(src.as_str(), dst.as_str())) {
                            stmt.execute(params![src, dst])
                                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                            stats.dep_rows_deleted += 1;
                        }
                    }
                }
                {
                    let mut stmt = conn
                        .prepare(
                            "DELETE FROM cached_dep_groups WHERE rel_path = ?1 AND group_kind = ?2",
                        )
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    for (rel_path, kind) in old_groups.keys() {
                        if !new_group_keys.contains(&(rel_path.as_str(), kind.as_str())) {
                            stmt.execute(params![rel_path, kind])
                                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                            stats.group_rows_deleted += 1;
                        }
                    }
                }

                // 2. Diff cached_manifests.
                let mut old_manifests: HashMap<String, CachedManifestRow> = HashMap::new();
                {
                    let mut stmt = conn
                        .prepare(
                            "SELECT rel_path, partition, content_blake3, raw_bytes FROM cached_manifests",
                        )
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    let mut rows = stmt
                        .query([])
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    while let Some(r) = rows
                        .next()
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?
                    {
                        let m = CachedManifestRow {
                            rel_path: r.get(0).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                            partition: r.get(1).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                            content_blake3: r
                                .get(2)
                                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                            raw_bytes: r.get(3).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                        };
                        old_manifests.insert(m.rel_path.clone(), m);
                    }
                }
                let incoming_manifest_keys: HashSet<&str> =
                    snap.manifests.iter().map(|m| m.rel_path.as_str()).collect();
                {
                    let mut stmt = conn
                        .prepare("DELETE FROM cached_manifests WHERE rel_path = ?1")
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    for k in old_manifests.keys() {
                        if !incoming_manifest_keys.contains(k.as_str()) {
                            stmt.execute(params![k])
                                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                            stats.manifests_deleted += 1;
                        }
                    }
                }
                {
                    let mut ins = conn
                        .prepare(
                            "INSERT INTO cached_manifests (rel_path, partition, content_blake3, raw_bytes)
                             VALUES (?1, ?2, ?3, ?4)",
                        )
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    let mut upd = conn
                        .prepare(
                            "UPDATE cached_manifests
                             SET partition = ?2, content_blake3 = ?3, raw_bytes = ?4
                             WHERE rel_path = ?1",
                        )
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    for m in &snap.manifests {
                        match old_manifests.get(&m.rel_path) {
                            Some(old) if old == m => {}
                            Some(_) => {
                                upd.execute(params![m.rel_path, m.partition, m.content_blake3, m.raw_bytes])
                                    .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                                stats.manifests_updated += 1;
                            }
                            None => {
                                ins.execute(params![m.rel_path, m.partition, m.content_blake3, m.raw_bytes])
                                    .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                                stats.manifests_inserted += 1;
                            }
                        }
                    }
                }

                // 3. Diff cached_files using digests/metadata (never INSERT OR REPLACE).
                #[derive(PartialEq, Eq)]
                struct ExistingFileMeta {
                    partition: String,
                    content_blake3: String,
                    body_fp: String,
                    file_resolution_fp: String,
                    resolution_fp: String,
                    resolution_completeness: String,
                    parse_status: String,
                    parse_error_count: i64,
                    has_wildcard_import: i64,
                    parsed_payload_blake3: String,
                    parsed_len: i64,
                    resolved_payload_blake3: String,
                    resolved_len: i64,
                }
                let mut old_files: HashMap<String, ExistingFileMeta> = HashMap::new();
                {
                    let mut stmt = conn
                        .prepare(
                            "SELECT rel_path, partition, content_blake3, body_fp, file_resolution_fp,
                                    resolution_fp, resolution_completeness, parse_status,
                                    parse_error_count, has_wildcard_import, parsed_payload_blake3,
                                    length(parsed_payload), resolved_payload_blake3,
                                    length(resolved_payload)
                             FROM cached_files",
                        )
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    let mut rows = stmt
                        .query([])
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    while let Some(r) = rows
                        .next()
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?
                    {
                        let rel: String =
                            r.get(0).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                        let meta = ExistingFileMeta {
                            partition: r.get(1).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                            content_blake3: r.get(2).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                            body_fp: r.get(3).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                            file_resolution_fp: r.get(4).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                            resolution_fp: r.get(5).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                            resolution_completeness: r.get(6).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                            parse_status: r.get(7).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                            parse_error_count: r.get(8).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                            has_wildcard_import: r.get(9).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                            parsed_payload_blake3: r.get(10).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                            parsed_len: r.get(11).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                            resolved_payload_blake3: r.get(12).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                            resolved_len: r.get(13).map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                        };
                        old_files.insert(rel, meta);
                    }
                }
                let incoming_file_keys: HashSet<&str> =
                    snap.files.iter().map(|f| f.rel_path.as_str()).collect();
                {
                    let mut stmt = conn
                        .prepare("DELETE FROM cached_files WHERE rel_path = ?1")
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    for k in old_files.keys() {
                        if !incoming_file_keys.contains(k.as_str()) {
                            stmt.execute(params![k])
                                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                            stats.files_deleted += 1;
                        }
                    }
                }
                {
                    let mut ins = conn
                        .prepare(
                            "INSERT INTO cached_files (
                                rel_path, partition, content_blake3, body_fp, file_resolution_fp,
                                resolution_fp, resolution_completeness, parse_status,
                                parse_error_count, has_wildcard_import, parsed_payload_blake3,
                                parsed_payload, resolved_payload_blake3, resolved_payload,
                                updated_at_unix
                             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                        )
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    let mut upd = conn
                        .prepare(
                            "UPDATE cached_files SET
                                partition = ?2, content_blake3 = ?3, body_fp = ?4,
                                file_resolution_fp = ?5, resolution_fp = ?6,
                                resolution_completeness = ?7, parse_status = ?8,
                                parse_error_count = ?9, has_wildcard_import = ?10,
                                parsed_payload_blake3 = ?11, parsed_payload = ?12,
                                resolved_payload_blake3 = ?13, resolved_payload = ?14,
                                updated_at_unix = ?15
                             WHERE rel_path = ?1",
                        )
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    let mut cmp_blobs = conn
                        .prepare(
                            "SELECT parsed_payload, resolved_payload FROM cached_files WHERE rel_path = ?1",
                        )
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    for f in &snap.files {
                        let hw = if f.has_wildcard_import { 1i64 } else { 0i64 };
                        let incoming_meta = ExistingFileMeta {
                            partition: f.partition.clone(),
                            content_blake3: f.content_blake3.clone(),
                            body_fp: f.body_fp.clone(),
                            file_resolution_fp: f.file_resolution_fp.clone(),
                            resolution_fp: f.resolution_fp.clone(),
                            resolution_completeness: f.resolution_completeness.clone(),
                            parse_status: f.parse_status.clone(),
                            parse_error_count: f.parse_error_count as i64,
                            has_wildcard_import: hw,
                            parsed_payload_blake3: f.parsed_payload_blake3.clone(),
                            parsed_len: f.parsed_payload.len() as i64,
                            resolved_payload_blake3: f.resolved_payload_blake3.clone(),
                            resolved_len: f.resolved_payload.len() as i64,
                        };
                        let unchanged = match old_files.get(&f.rel_path) {
                            Some(old) if *old == incoming_meta => cmp_blobs
                                .query_row(params![f.rel_path], |r| {
                                    let p: Vec<u8> = r.get(0)?;
                                    let res: Vec<u8> = r.get(1)?;
                                    Ok(p == f.parsed_payload && res == f.resolved_payload)
                                })
                                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?,
                            _ => false,
                        };
                        match (old_files.contains_key(&f.rel_path), unchanged) {
                            (true, true) => {
                                stats.files_unchanged += 1;
                            }
                            (true, false) => {
                                upd.execute(params![
                                    f.rel_path,
                                    f.partition,
                                    f.content_blake3,
                                    f.body_fp,
                                    f.file_resolution_fp,
                                    f.resolution_fp,
                                    f.resolution_completeness,
                                    f.parse_status,
                                    f.parse_error_count as i64,
                                    hw,
                                    f.parsed_payload_blake3,
                                    f.parsed_payload,
                                    f.resolved_payload_blake3,
                                    f.resolved_payload,
                                    ts,
                                ])
                                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                                stats.files_updated += 1;
                            }
                            (false, _) => {
                                ins.execute(params![
                                    f.rel_path,
                                    f.partition,
                                    f.content_blake3,
                                    f.body_fp,
                                    f.file_resolution_fp,
                                    f.resolution_fp,
                                    f.resolution_completeness,
                                    f.parse_status,
                                    f.parse_error_count as i64,
                                    hw,
                                    f.parsed_payload_blake3,
                                    f.parsed_payload,
                                    f.resolved_payload_blake3,
                                    f.resolved_payload,
                                    ts,
                                ])
                                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                                stats.files_inserted += 1;
                            }
                        }
                    }
                }

                // 4. Insert/update child rows AFTER parent files are present.
                {
                    let old_groups_ref: HashMap<(&str, &str), (&str, &str)> = old_groups
                        .iter()
                        .map(|((p, k), (gk, r))| {
                            ((p.as_str(), k.as_str()), (gk.as_str(), r.as_str()))
                        })
                        .collect();
                    let mut ins = conn
                        .prepare(
                            "INSERT INTO cached_dep_groups (rel_path, group_kind, group_key, role)
                             VALUES (?1, ?2, ?3, ?4)",
                        )
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    let mut upd = conn
                        .prepare(
                            "UPDATE cached_dep_groups
                             SET group_key = ?3, role = ?4
                             WHERE rel_path = ?1 AND group_kind = ?2",
                        )
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    for g in &snap.dep_groups {
                        match old_groups_ref.get(&(g.rel_path.as_str(), g.group_kind.as_str())) {
                            Some(&(old_key, old_role))
                                if old_key == g.group_key && old_role == g.role => {}
                            Some(_) => {
                                upd.execute(params![g.rel_path, g.group_kind, g.group_key, g.role])
                                    .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                                stats.group_rows_updated += 1;
                            }
                            None => {
                                ins.execute(params![g.rel_path, g.group_kind, g.group_key, g.role])
                                    .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                                stats.group_rows_inserted += 1;
                            }
                        }
                    }
                }
                {
                    let old_deps_ref: HashSet<(&str, &str)> = old_deps
                        .iter()
                        .map(|(s, d)| (s.as_str(), d.as_str()))
                        .collect();
                    let mut ins = conn
                        .prepare("INSERT INTO file_deps (src_file, dst_file) VALUES (?1, ?2)")
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    for &(src, dst) in &new_deps {
                        if !old_deps_ref.contains(&(src, dst)) {
                            ins.execute(params![src, dst])
                                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                            stats.dep_rows_inserted += 1;
                        }
                    }
                }
                {
                    let old_waiters_ref: HashSet<(&str, &str)> = old_waiters
                        .iter()
                        .map(|(k, f)| (k.as_str(), f.as_str()))
                        .collect();
                    let mut ins = conn
                        .prepare(
                            "INSERT INTO unresolved_waiters (waiter_key, waiting_file) VALUES (?1, ?2)",
                        )
                        .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                    for &(wk, wf) in &new_waiters {
                        if !old_waiters_ref.contains(&(wk, wf)) {
                            ins.execute(params![wk, wf])
                                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                            stats.waiter_rows_inserted += 1;
                        }
                    }
                }

                // 5. Update cache_meta in place (or insert on first write).
                let has_meta: i64 = conn
                    .query_row("SELECT EXISTS(SELECT 1 FROM cache_meta WHERE id = 1)", [], |r| {
                        r.get(0)
                    })
                    .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;
                let meta_sql = if has_meta != 0 {
                    "UPDATE cache_meta SET
                        worktree_id = ?1, builder_semantics_ver = ?2, ir_codec_version = ?3,
                        normalizer_ver = ?4, py_grammar_epoch = ?5, ts_grammar_epoch = ?6,
                        js_grammar_epoch = ?7, rs_grammar_epoch = ?8, grammar_epochs_json = ?9,
                        grammar_epochs_blake3 = ?10, enabled_langs_mask = ?11,
                        resolution_profile_id = ?12, last_generation_id = ?13,
                        last_dirty_sig_hex = ?14, community_state_blake3 = ?15,
                        community_state_blob = ?16, updated_at_unix = ?17
                     WHERE id = 1"
                } else {
                    "INSERT INTO cache_meta (
                        id, worktree_id, builder_semantics_ver, ir_codec_version, normalizer_ver,
                        py_grammar_epoch, ts_grammar_epoch, js_grammar_epoch, rs_grammar_epoch,
                        grammar_epochs_json, grammar_epochs_blake3,
                        enabled_langs_mask, resolution_profile_id, last_generation_id,
                        last_dirty_sig_hex, community_state_blake3, community_state_blob, updated_at_unix
                     ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)"
                };
                conn.execute(
                    meta_sql,
                    params![
                        snap.meta.legacy.worktree_id,
                        i64::from(snap.meta.legacy.builder_semantics_ver),
                        i64::from(snap.meta.legacy.ir_codec_version),
                        i64::from(snap.meta.legacy.normalizer_ver),
                        i64::from(snap.meta.legacy.py_grammar_epoch),
                        i64::from(snap.meta.legacy.ts_grammar_epoch),
                        i64::from(snap.meta.legacy.js_grammar_epoch),
                        i64::from(snap.meta.legacy.rs_grammar_epoch),
                        snap.meta.grammar_epochs_json,
                        snap.meta.grammar_epochs_blake3,
                        i64::from(snap.meta.legacy.enabled_langs_mask),
                        i64::from(snap.meta.legacy.resolution_profile_id),
                        last_gen_i64,
                        snap.meta.legacy.last_dirty_sig_hex,
                        snap.meta.legacy.community_state_blake3,
                        snap.meta.legacy.community_state_blob,
                        ts,
                    ],
                )
                .map_err(|e| map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS))?;

                Ok(())
            })();

            match write_res {
                Ok(()) => {
                    if let Err(e) = conn.execute_batch("COMMIT;") {
                        if !conn.is_autocommit() {
                            let _ = conn.execute_batch("ROLLBACK;");
                        }
                        if let Some(cap_err) = self.quota_cap.take_cap_error() {
                            return Err(cap_err);
                        }
                        return Err(map_sqlite_err(e, IR_CACHE_BUSY_TIMEOUT_MS));
                    }
                }
                Err(e) => {
                    if !conn.is_autocommit() {
                        let _ = conn.execute_batch("ROLLBACK;");
                    }
                    if let Some(cap_err) = self.quota_cap.take_cap_error() {
                        return Err(cap_err);
                    }
                    return Err(e);
                }
            }

            {
                let _ = conn.busy_timeout(Duration::from_millis(0));
                let _restore = BusyTimeoutRestore(conn);
                match conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
                }) {
                    Ok((ckpt_busy, ckpt_log, ckpt_done)) => {
                        stats.wal_checkpoint_busy = ckpt_busy;
                        stats.wal_checkpoint_log = ckpt_log;
                        stats.wal_checkpoint_checkpointed = ckpt_done;
                    }
                    Err(e) => {
                        let mapped = self
                            .quota_cap
                            .take_cap_error()
                            .unwrap_or_else(|| map_sqlite_err(e, 0));
                        self.quota_cap.clear_flags();
                        stats.wal_checkpoint_busy = 1;
                        stats.wal_checkpoint_log = -1;
                        stats.wal_checkpoint_checkpointed = -1;
                        if !matches!(mapped, IrCacheDbError::BusyTimeout { .. }) {
                            stats.wal_checkpoint_error = Some(mapped.to_string());
                        }
                    }
                }
            }

            // COMMIT has already succeeded; preserve UnsafePath fail-closed behavior while
            // never turning an already-committed transaction into CapExceeded/FailedSkipped.
            for name in [DB_FILE_NAME, WAL_FILE_NAME, SHM_FILE_NAME] {
                if let Err(e) = validate_entry_fstatat(wt_fd, name, u64::MAX) {
                    if e.is_unsafe_path() {
                        return Err(e);
                    }
                    stats.wal_checkpoint_busy = 1;
                    if stats.wal_checkpoint_error.is_none() {
                        stats.wal_checkpoint_error = Some(e.to_string());
                    }
                }
            }
            Ok(stats)
        }
    }
}

#[cfg(unix)]
fn is_explicit_recoverable_corruption(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(ffi, _)
            if matches!(
                ffi.code,
                rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt
            )
    )
}

impl IrCacheDb<'_> {
    /// Safely reset `ir_cache.sqlite` (and sidecars) ONLY when worktree-bound `WorktreeCacheBuildGuard`
    /// is held, no local handle/reset is active in `IR_CACHE_LIFECYCLE`, zero SQLite reader/writer
    /// contention (including active/idle WAL readers) is detected, and every target passes
    /// `fstatat(AT_SYMLINK_NOFOLLOW)` regular/UID/`0600`/`nlink==1` (+ DB `(dev, ino)` match).
    /// Otherwise bypasses cache without destructive recovery.
    pub fn try_safe_reset_under_lock(
        layout: &GraphWorktreeLayout,
        guard: &WorktreeCacheBuildGuard<'_>,
        expected_db_dev_ino: Option<(u64, u64)>,
        limits: IrCacheLimits,
    ) -> Result<IrCacheResetOutcome, IrCacheDbError> {
        Self::try_safe_reset_under_lock_with_hook(layout, guard, expected_db_dev_ino, limits, || {})
    }

    #[doc(hidden)]
    pub fn try_safe_reset_under_lock_with_hook<F: FnOnce()>(
        layout: &GraphWorktreeLayout,
        guard: &WorktreeCacheBuildGuard<'_>,
        expected_db_dev_ino: Option<(u64, u64)>,
        limits: IrCacheLimits,
        before_unlink: F,
    ) -> Result<IrCacheResetOutcome, IrCacheDbError> {
        #[cfg(not(unix))]
        {
            let _ = (layout, guard, expected_db_dev_ino, limits);
            before_unlink();
            Err(IrCacheDbError::UnsupportedPlatform(
                "IR cache reset requires Unix".to_string(),
            ))
        }
        #[cfg(unix)]
        {
            use std::ffi::CString;

            let wt = WorktreeDirHandle::open(&layout.worktree_dir)?;
            verify_guard_worktree(guard, wt.dev_ino())?;
            let Some(_reset_token) = try_enter_reset(wt.dev_ino()) else {
                return Ok(IrCacheResetOutcome::Bypassed {
                    reason: "active local IrCacheDb handle or concurrent reset in progress"
                        .to_string(),
                });
            };
            let wt_fd = wt.as_raw_fd();

            // Re-validate all 3 targets via fstatat before probing or unlinking.
            let db_stat = validate_entry_fstatat(wt_fd, DB_FILE_NAME, limits.max_db_bytes)?;
            let _ = validate_entry_fstatat(wt_fd, WAL_FILE_NAME, limits.max_wal_bytes)?;
            let _ = validate_entry_fstatat(wt_fd, SHM_FILE_NAME, limits.max_shm_bytes)?;

            if let (Some(exp), Some(cur)) = (expected_db_dev_ino, db_stat) {
                if (cur.dev, cur.ino) != exp {
                    return Ok(IrCacheResetOutcome::Bypassed {
                        reason: "ir_cache.sqlite inode changed before reset".to_string(),
                    });
                }
            }

            // Probe for external SQLite lock contention (including active/idle WAL readers)
            // when DB exists and is non-empty.
            if let Some(st) = db_stat {
                if st.size > 0 {
                    let canon_dir = wt.canonical_path()?;
                    let db_path = canon_dir.join(DB_FILE_NAME);
                    match Connection::open_with_flags(
                        &db_path,
                        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
                    ) {
                        Ok(probe) => {
                            let _ = probe.busy_timeout(Duration::from_millis(0));
                            let probe_res: Result<(), rusqlite::Error> = (|| {
                                let lock_mode: String = probe.query_row(
                                    "PRAGMA locking_mode = EXCLUSIVE;",
                                    [],
                                    |r| r.get(0),
                                )?;
                                if !lock_mode.eq_ignore_ascii_case("exclusive") {
                                    return Err(rusqlite::Error::SqliteFailure(
                                        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                                        Some(format!("locking_mode stayed '{lock_mode}'")),
                                    ));
                                }
                                probe.execute_batch("BEGIN EXCLUSIVE;")?;
                                let _ = probe.execute_batch("ROLLBACK;");
                                let cur_jm: String =
                                    probe.query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
                                if cur_jm.eq_ignore_ascii_case("wal") {
                                    let next_jm: String = probe.query_row(
                                        "PRAGMA journal_mode = DELETE;",
                                        [],
                                        |r| r.get(0),
                                    )?;
                                    if !next_jm.eq_ignore_ascii_case("delete") {
                                        return Err(rusqlite::Error::SqliteFailure(
                                            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                                            Some(format!(
                                                "journal_mode failed to exit WAL (got '{next_jm}')"
                                            )),
                                        ));
                                    }
                                }
                                Ok(())
                            })();
                            drop(probe);
                            if let Err(e) = probe_res {
                                if !is_explicit_recoverable_corruption(&e) {
                                    let mapped = map_sqlite_err(e, 0);
                                    return Ok(IrCacheResetOutcome::Bypassed {
                                        reason: format!(
                                            "reset probe failed with non-corruption error (fail-closed): {mapped}"
                                        ),
                                    });
                                }
                                // Explicit NotADatabase / DatabaseCorrupt -> safe to proceed with verified unlink.
                            }
                        }
                        Err(e) => {
                            if !is_explicit_recoverable_corruption(&e) {
                                let mapped = map_sqlite_err(e, 0);
                                return Ok(IrCacheResetOutcome::Bypassed {
                                    reason: format!(
                                        "reset probe open failed with non-corruption error (fail-closed): {mapped}"
                                    ),
                                });
                            }
                        }
                    }
                }
            }

            before_unlink();

            // Final fstatat verification immediately prior to unlinkat.
            let final_db = validate_entry_fstatat(wt_fd, DB_FILE_NAME, limits.max_db_bytes)?;
            let _ = validate_entry_fstatat(wt_fd, WAL_FILE_NAME, limits.max_wal_bytes)?;
            let _ = validate_entry_fstatat(wt_fd, SHM_FILE_NAME, limits.max_shm_bytes)?;
            if db_stat.is_some() && final_db.is_none() {
                return Ok(IrCacheResetOutcome::Bypassed {
                    reason: "ir_cache.sqlite vanished before final unlinkat".to_string(),
                });
            }
            if let (Some(exp), Some(cur)) = (expected_db_dev_ino, final_db) {
                if (cur.dev, cur.ino) != exp {
                    return Ok(IrCacheResetOutcome::Bypassed {
                        reason: "ir_cache.sqlite inode changed before final unlinkat".to_string(),
                    });
                }
            }

            for name in [WAL_FILE_NAME, SHM_FILE_NAME, DB_FILE_NAME] {
                let name_c = CString::new(name).expect("static cache entry name");
                let rc = unsafe { libc::unlinkat(wt_fd, name_c.as_ptr(), 0) };
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() != std::io::ErrorKind::NotFound {
                        return Err(IrCacheDbError::TransientIo(format!(
                            "unlinkat({name}) failed: {err}"
                        )));
                    }
                }
            }

            Ok(IrCacheResetOutcome::Reset)
        }
    }
}

/// Helper to check whether `ir_cache.sqlite` currently exists without opening an fd.
pub fn ir_cache_exists_nofollow(layout: &GraphWorktreeLayout) -> Result<bool, IrCacheDbError> {
    #[cfg(not(unix))]
    {
        let _ = layout;
        Err(IrCacheDbError::UnsupportedPlatform(
            "IR cache requires Unix".to_string(),
        ))
    }
    #[cfg(unix)]
    {
        if !Path::new(&layout.worktree_dir).exists() {
            return Ok(false);
        }
        let wt = WorktreeDirHandle::open(&layout.worktree_dir)?;
        let st = validate_entry_fstatat(wt.as_raw_fd(), DB_FILE_NAME, u64::MAX)?;
        Ok(st.is_some())
    }
}

#[cfg(all(test, unix))]
mod reset_probe_classification_tests {
    use super::is_explicit_recoverable_corruption;
    use rusqlite::ffi::Error as FfiError;
    use rusqlite::{Error, ErrorCode};

    fn sqlite_err(code: ErrorCode) -> Error {
        Error::SqliteFailure(
            FfiError {
                code,
                extended_code: 0,
            },
            None,
        )
    }

    #[test]
    fn only_not_a_database_and_database_corrupt_are_recoverable_corruption() {
        assert!(is_explicit_recoverable_corruption(&sqlite_err(
            ErrorCode::NotADatabase
        )));
        assert!(is_explicit_recoverable_corruption(&sqlite_err(
            ErrorCode::DatabaseCorrupt
        )));

        for code in [
            ErrorCode::DatabaseBusy,
            ErrorCode::DatabaseLocked,
            ErrorCode::ReadOnly,
            ErrorCode::CannotOpen,
            ErrorCode::SystemIoFailure,
            ErrorCode::PermissionDenied,
            ErrorCode::OutOfMemory,
            ErrorCode::DiskFull,
            ErrorCode::SchemaChanged,
            ErrorCode::InternalMalfunction,
        ] {
            assert!(
                !is_explicit_recoverable_corruption(&sqlite_err(code)),
                "{code:?} must fail closed (never treated as recoverable corruption)"
            );
        }

        assert!(!is_explicit_recoverable_corruption(&Error::QueryReturnedNoRows));
        assert!(!is_explicit_recoverable_corruption(&Error::ExecuteReturnedResults));
        assert!(!is_explicit_recoverable_corruption(&Error::InvalidColumnType(
            0,
            "col".to_string(),
            rusqlite::types::Type::Null
        )));
    }

    #[cfg(unix)]
    #[test]
    fn anchored_cache_lock_identity_security_and_guard_binding() {
        use super::*;
        use crate::locks::WorktreeBuildLock;
        use std::os::unix::fs::{symlink, PermissionsExt};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::Duration;

        let tmp = tempfile::tempdir().unwrap();
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_ir_anchored").unwrap();
        let anchored = layout.ensure_dirs_anchored().unwrap();

        let l_raw = WorktreeBuildLock::open(&layout.lock_file).unwrap();
        let l_legacy = WorktreeCacheBuildLock::open(&layout).unwrap();
        let l_anchored = WorktreeCacheBuildLock::open_anchored(&anchored).unwrap();
        assert_eq!(l_raw.process_mutex_ptr(), l_legacy.process_mutex_ptr());
        assert_eq!(l_legacy.process_mutex_ptr(), l_anchored.process_mutex_ptr());

        // Mixed-entry same-process serialization
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let mut m_raw = WorktreeBuildLock::open(&layout.lock_file).unwrap();
        let mut m_anch = WorktreeCacheBuildLock::open_anchored(&anchored).unwrap();
        std::thread::scope(|s| {
            let a1 = active.clone();
            let x1 = max_active.clone();
            s.spawn(move || {
                for _ in 0..3 {
                    let _g = m_raw.acquire().unwrap();
                    let cur = a1.fetch_add(1, Ordering::SeqCst) + 1;
                    x1.fetch_max(cur, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(5));
                    a1.fetch_sub(1, Ordering::SeqCst);
                }
            });
            let a2 = active.clone();
            let x2 = max_active.clone();
            s.spawn(move || {
                for _ in 0..3 {
                    let _g = m_anch.acquire().unwrap();
                    let cur = a2.fetch_add(1, Ordering::SeqCst) + 1;
                    x2.fetch_max(cur, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(5));
                    a2.fetch_sub(1, Ordering::SeqCst);
                }
            });
        });
        assert_eq!(max_active.load(Ordering::SeqCst), 1);

        // Wrong-worktree guard rejected by IrCacheDb
        let other_layout = GraphWorktreeLayout::new(tmp.path(), "wt_ir_other").unwrap();
        let other_anchored = other_layout.ensure_dirs_anchored().unwrap();
        let mut other_lock = WorktreeCacheBuildLock::open_anchored(&other_anchored).unwrap();
        let other_guard = other_lock.acquire().unwrap();
        let err = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &other_guard).err().unwrap();
        assert!(matches!(err, IrCacheDbError::UnsafePath(_)));
        drop(other_guard);

        // Unsafe mode 0644 rejected
        let mut perms = std::fs::metadata(&layout.lock_file).unwrap().permissions();
        perms.set_mode(0o644);
        std::fs::set_permissions(&layout.lock_file, perms).unwrap();
        assert!(matches!(
            WorktreeCacheBuildLock::open_anchored(&anchored),
            Err(StorageError::UnsafePath(_))
        ));

        // Hardlink nlink=2 rejected
        std::fs::remove_file(&layout.lock_file).unwrap();
        let hl_src = tmp.path().join("hl_src");
        std::fs::write(&hl_src, b"").unwrap();
        let mut p600 = std::fs::metadata(&hl_src).unwrap().permissions();
        p600.set_mode(0o600);
        std::fs::set_permissions(&hl_src, p600).unwrap();
        std::fs::hard_link(&hl_src, &layout.lock_file).unwrap();
        assert!(matches!(
            WorktreeCacheBuildLock::open_anchored(&anchored),
            Err(StorageError::UnsafePath(_))
        ));

        // Oversized > 1 MiB rejected
        std::fs::remove_file(&layout.lock_file).unwrap();
        std::fs::write(&layout.lock_file, vec![0u8; MAX_BUILD_LOCK_BYTES as usize + 1]).unwrap();
        let mut p600b = std::fs::metadata(&layout.lock_file).unwrap().permissions();
        p600b.set_mode(0o600);
        std::fs::set_permissions(&layout.lock_file, p600b).unwrap();
        assert!(matches!(
            WorktreeCacheBuildLock::open_anchored(&anchored),
            Err(StorageError::InvalidInput(_))
        ));

        // Symlink rejected
        std::fs::remove_file(&layout.lock_file).unwrap();
        symlink(&hl_src, &layout.lock_file).unwrap();
        assert!(matches!(
            WorktreeCacheBuildLock::open_anchored(&anchored),
            Err(StorageError::UnsafePath(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn schema_v2_canonical_epochs_and_v1_mismatch_detection() {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        let mut epochs = BTreeMap::new();
        epochs.insert("rust".to_string(), 1);
        epochs.insert("python".to_string(), 1);
        let canon = encode_canonical_grammar_epochs(&epochs).unwrap();
        assert_eq!(canon, r#"{"python":1,"rust":1}"#);
        assert_eq!(parse_canonical_grammar_epochs(&canon).unwrap(), epochs);

        assert!(matches!(
            parse_canonical_grammar_epochs(r#"{"rust":1,"python":1}"#),
            Err(IrCacheDbError::InvalidMetadata(_))
        ));
        assert!(matches!(
            parse_canonical_grammar_epochs(r#"{"python": 1}"#),
            Err(IrCacheDbError::InvalidMetadata(_))
        ));
        assert!(matches!(
            parse_canonical_grammar_epochs(r#"{"BadKey":1}"#),
            Err(IrCacheDbError::InvalidMetadata(_))
        ));

        let tmp = tempfile::tempdir().unwrap();
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_v1_reject").unwrap();
        layout.ensure_dirs().unwrap();
        {
            let conn = Connection::open(&layout.ir_cache_file).unwrap();
            conn.execute_batch(
                "CREATE TABLE cache_meta (id INTEGER PRIMARY KEY);
                 CREATE TABLE cached_manifests (rel_path TEXT PRIMARY KEY);
                 CREATE TABLE cached_files (rel_path TEXT PRIMARY KEY);
                 CREATE TABLE file_deps (src_file TEXT, dst_file TEXT);
                 CREATE TABLE unresolved_waiters (waiter_key TEXT, waiting_file TEXT);
                 PRAGMA user_version = 1;",
            )
            .unwrap();
        }
        std::fs::set_permissions(&layout.ir_cache_file, std::fs::Permissions::from_mode(0o600))
            .unwrap();

        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let err = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
            .err()
            .unwrap();
        assert!(matches!(
            err,
            IrCacheDbError::SchemaVersionMismatch {
                actual: 1,
                expected: 3
            }
        ));
    }

    #[cfg(unix)]
    fn make_valid_v2_snapshot(wt_id: &str, gen_id: u64) -> super::IrCacheSnapshotV2 {
        use super::*;
        let mut epochs = BTreeMap::new();
        epochs.insert("javascript".to_string(), 1);
        epochs.insert("python".to_string(), 1);
        epochs.insert("rust".to_string(), 1);
        epochs.insert("typescript".to_string(), 1);
        let json = encode_canonical_grammar_epochs(&epochs).unwrap();
        let digest = compute_grammar_epochs_blake3(wt_id, &json);
        IrCacheSnapshotV2 {
            meta: IrCacheMetaV2 {
                legacy: IrCacheMetaRow {
                    worktree_id: wt_id.to_string(),
                    builder_semantics_ver: 5,
                    ir_codec_version: 1,
                    normalizer_ver: 1,
                    py_grammar_epoch: 1,
                    ts_grammar_epoch: 1,
                    js_grammar_epoch: 1,
                    rs_grammar_epoch: 1,
                    enabled_langs_mask: 15,
                    resolution_profile_id: 1,
                    last_generation_id: gen_id,
                    last_dirty_sig_hex: "00".repeat(16),
                    community_state_blake3: String::new(),
                    community_state_blob: None,
                    updated_at_unix: 1_700_000_000,
                },
                grammar_epochs: epochs,
                grammar_epochs_json: json,
                grammar_epochs_blake3: digest,
            },
            manifests: vec![CachedManifestRow {
                rel_path: "Cargo.toml".to_string(),
                partition: "rust".to_string(),
                content_blake3: "11".repeat(32),
                raw_bytes: b"[package]\nname=\"demo\"\n".to_vec(),
            }],
            files: Vec::new(),
            file_deps: Vec::new(),
            unresolved_waiters: Vec::new(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn schema_v2_grammar_epochs_digest_fixed_vector_and_legacy_wrapper() {
        use super::*;

        let expected_vec = "9efb7195c62c22616bee96b40f0d50564570b7ab4957acf66ce4397023ff2e74";
        let got_vec = compute_grammar_epochs_blake3(
            "wt_vec_01",
            r#"{"javascript":1,"python":1,"rust":1,"typescript":1}"#,
        );
        assert_eq!(got_vec, expected_vec);

        let tmp = tempfile::tempdir().unwrap();
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_vec_01").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let mut db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();

        let legacy_snap = IrCacheSnapshotData {
            meta: IrCacheMetaRow {
                worktree_id: "wt_vec_01".to_string(),
                builder_semantics_ver: 5,
                ir_codec_version: 1,
                normalizer_ver: 1,
                py_grammar_epoch: 1,
                ts_grammar_epoch: 1,
                js_grammar_epoch: 1,
                rs_grammar_epoch: 1,
                enabled_langs_mask: 15,
                resolution_profile_id: 1,
                last_generation_id: 1,
                last_dirty_sig_hex: String::new(),
                community_state_blake3: String::new(),
                community_state_blob: None,
                updated_at_unix: 1_700_000_000,
            },
            manifests: Vec::new(),
            files: Vec::new(),
            file_deps: Vec::new(),
            unresolved_waiters: Vec::new(),
        };
        db.write_snapshot(&legacy_snap, &guard).unwrap();

        let v2 = db.load_snapshot_v2().unwrap().unwrap();
        assert_eq!(v2.meta.grammar_epochs_blake3, expected_vec);
        assert_ne!(v2.meta.grammar_epochs_blake3, "0".repeat(64));
        assert_eq!(db.load_snapshot().unwrap().unwrap(), legacy_snap);
    }

    #[cfg(unix)]
    #[test]
    fn schema_v2_metadata_integrity_rejects_invalid_writes_without_mutating_existing_snapshot() {
        use super::*;

        let tmp = tempfile::tempdir().unwrap();
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_write_guard").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let mut db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();

        let snap_good = make_valid_v2_snapshot("wt_write_guard", 7);
        db.write_snapshot_v2(&snap_good, &guard).unwrap();

        let mut saw_metadata = false;
        let stopped = db.visit_snapshot_v2(|row| match row {
            IrCacheSnapshotV2Row::Metadata(meta, counts) => {
                assert!(!saw_metadata);
                assert_eq!(meta, snap_good.meta);
                assert_eq!(counts.manifests, 1);
                saw_metadata = true;
                Ok(())
            }
            IrCacheSnapshotV2Row::Manifest(manifest) => {
                assert!(saw_metadata);
                assert_eq!(manifest, snap_good.manifests[0]);
                Err(IrCacheDbError::TransientIo("visitor stopped".into()))
            }
            _ => panic!("unexpected row"),
        });
        assert!(matches!(stopped, Err(IrCacheDbError::TransientIo(reason)) if reason == "visitor stopped"));
        assert_eq!(db.load_snapshot_v2().unwrap().unwrap(), snap_good);

        let mut bad_zero = snap_good.clone();
        bad_zero.meta.grammar_epochs_blake3 = "0".repeat(64);
        bad_zero.meta.legacy.last_generation_id = 99;

        let mut bad_wrong = snap_good.clone();
        bad_wrong.meta.grammar_epochs_blake3 = "a".repeat(64);

        let mut bad_upper = snap_good.clone();
        bad_upper.meta.grammar_epochs_blake3 = snap_good.meta.grammar_epochs_blake3.to_ascii_uppercase();

        let mut bad_json = snap_good.clone();
        bad_json.meta.grammar_epochs_json =
            r#"{"javascript":1, "python":1,"rust":1,"typescript":1}"#.to_string();

        let mut bad_wt = snap_good.clone();
        bad_wt.meta.grammar_epochs_blake3 =
            compute_grammar_epochs_blake3("wt_other", &snap_good.meta.grammar_epochs_json);

        let mut bad_legacy_col = snap_good.clone();
        bad_legacy_col.meta.legacy.py_grammar_epoch = 2;

        for bad in [
            bad_zero,
            bad_wrong,
            bad_upper,
            bad_json,
            bad_wt,
            bad_legacy_col,
        ] {
            let err = db.write_snapshot_v2(&bad, &guard).unwrap_err();
            assert!(
                matches!(err, IrCacheDbError::InvalidMetadata(_)),
                "expected InvalidMetadata, got {err:?}"
            );
            assert_eq!(
                db.load_snapshot_v2().unwrap().unwrap(),
                snap_good,
                "rejected write must not mutate existing valid snapshot"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn schema_v2_metadata_integrity_rejects_tampered_reads_on_v2_and_legacy() {
        use super::*;

        let tmp = tempfile::tempdir().unwrap();
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_read_guard").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let mut db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();

        let snap_good = make_valid_v2_snapshot("wt_read_guard", 3);
        let upper_digest = snap_good.meta.grammar_epochs_blake3.to_ascii_uppercase();
        let wt_other_digest = compute_grammar_epochs_blake3("wt_other", &snap_good.meta.grammar_epochs_json);
        let new_json = r#"{"javascript":1,"python":2,"rust":1,"typescript":1}"#;

        let tamper_sqls = [
            format!("UPDATE cache_meta SET grammar_epochs_blake3 = '{}' WHERE id = 1;", "0".repeat(64)),
            format!("UPDATE cache_meta SET grammar_epochs_blake3 = '{}' WHERE id = 1;", "a".repeat(64)),
            format!("UPDATE cache_meta SET grammar_epochs_blake3 = '{upper_digest}' WHERE id = 1;"),
            "UPDATE cache_meta SET grammar_epochs_json = '{\"rust\":1,\"python\":1}' WHERE id = 1;".to_string(),
            format!("UPDATE cache_meta SET grammar_epochs_blake3 = '{wt_other_digest}' WHERE id = 1;"),
            format!("UPDATE cache_meta SET grammar_epochs_json = '{new_json}' WHERE id = 1;"),
            "UPDATE cache_meta SET py_grammar_epoch = 2 WHERE id = 1;".to_string(),
        ];

        for sql in tamper_sqls {
            db.write_snapshot_v2(&snap_good, &guard).unwrap();
            drop(db);
            {
                let raw = Connection::open(&layout.ir_cache_file).unwrap();
                raw.execute_batch(&sql).unwrap();
            }
            db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
                .unwrap()
                .unwrap();
            assert!(
                matches!(db.load_snapshot_v2(), Err(IrCacheDbError::InvalidMetadata(_))),
                "load_snapshot_v2 must reject '{sql}'"
            );
            assert!(
                matches!(db.load_snapshot(), Err(IrCacheDbError::InvalidMetadata(_))),
                "load_snapshot must reject '{sql}'"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn schema_v2_legacy_grammar_column_validated_before_community_blob_materialization() {
        use super::*;

        let tmp = tempfile::tempdir().unwrap();
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_blob_order").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();

        let mut snap = make_valid_v2_snapshot("wt_blob_order", 4);
        snap.meta.legacy.community_state_blake3 = "22".repeat(32);
        snap.meta.legacy.community_state_blob = Some(vec![0x5Au8; 128]);

        {
            let mut db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db.write_snapshot_v2(&snap, &guard).unwrap();
        }

        // 1. Valid metadata still enforces max_blob_bytes cap on community_state_blob.
        let tight = IrCacheLimits {
            max_blob_bytes: 32,
            ..IrCacheLimits::default()
        };
        {
            let db_tight = IrCacheDb::open_existing(&layout, tight, &guard).unwrap().unwrap();
            assert!(matches!(
                db_tight.load_snapshot_v2(),
                Err(IrCacheDbError::CapExceeded(_))
            ));
        }

        // 2. Legacy grammar column drift (with valid canonical JSON + digest) must return
        // InvalidMetadata BEFORE the community_state_blob length cap check is reached.
        {
            let raw = Connection::open(&layout.ir_cache_file).unwrap();
            raw.execute_batch("UPDATE cache_meta SET py_grammar_epoch = 2 WHERE id = 1;")
                .unwrap();
        }
        {
            let db_tight = IrCacheDb::open_existing(&layout, tight, &guard).unwrap().unwrap();
            assert!(matches!(
                db_tight.load_snapshot_v2(),
                Err(IrCacheDbError::InvalidMetadata(_))
            ));
            assert!(matches!(
                db_tight.load_snapshot(),
                Err(IrCacheDbError::InvalidMetadata(_))
            ));
        }

        // 3. Even if community_state_blob has an invalid SQLite type (INTEGER), legacy column
        // validation runs before row.get(14) materialization so InvalidMetadata is returned.
        {
            let raw = Connection::open(&layout.ir_cache_file).unwrap();
            raw.execute_batch("UPDATE cache_meta SET community_state_blob = 12345 WHERE id = 1;")
                .unwrap();
        }
        {
            let db = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
                .unwrap()
                .unwrap();
            assert!(matches!(
                db.load_snapshot_v2(),
                Err(IrCacheDbError::InvalidMetadata(_))
            ));
            assert!(matches!(
                db.load_snapshot(),
                Err(IrCacheDbError::InvalidMetadata(_))
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn schema_v3_pragmas_delta_writer_wal_checkpoint_and_quota_1024_no_stub() {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();

        // 1. Quota max_db_bytes = 1024 must fail BEFORE creating a 4096-byte sqlite file.
        let layout_q = GraphWorktreeLayout::new(tmp.path(), "wt_quota_1024").unwrap();
        layout_q.ensure_dirs().unwrap();
        let mut lock_q = WorktreeCacheBuildLock::open(&layout_q).unwrap();
        let guard_q = lock_q.acquire().unwrap();
        let tiny_limits = IrCacheLimits {
            max_db_bytes: 1024,
            ..IrCacheLimits::default()
        };
        let err_q = IrCacheDb::open_or_create(&layout_q, tiny_limits, &guard_q)
            .err()
            .unwrap();
        assert!(matches!(err_q, IrCacheDbError::CapExceeded(_)));
        assert!(!layout_q.ir_cache_file.exists(), "must not create 4096B stub on 1024B quota");
        drop(guard_q);

        // 2. V2 DB mismatch -> clean reset -> V3 pragmas & delta writer + pre-close WAL truncation.
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_v3_delta").unwrap();
        layout.ensure_dirs().unwrap();
        {
            let conn = Connection::open(&layout.ir_cache_file).unwrap();
            conn.execute_batch(
                "CREATE TABLE cache_meta (id INTEGER PRIMARY KEY);
                 CREATE TABLE cached_manifests (rel_path TEXT PRIMARY KEY);
                 CREATE TABLE cached_files (rel_path TEXT PRIMARY KEY);
                 CREATE TABLE file_deps (src_file TEXT, dst_file TEXT);
                 CREATE TABLE unresolved_waiters (waiter_key TEXT, waiting_file TEXT);
                 PRAGMA user_version = 2;",
            )
            .unwrap();
        }
        std::fs::set_permissions(&layout.ir_cache_file, std::fs::Permissions::from_mode(0o600))
            .unwrap();
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        assert!(matches!(
            IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard).err().unwrap(),
            IrCacheDbError::SchemaVersionMismatch { actual: 2, expected: 3 }
        ));
        assert_eq!(
            IrCacheDb::try_safe_reset_under_lock(&layout, &guard, None, IrCacheLimits::default()).unwrap(),
            IrCacheResetOutcome::Reset
        );

        let mut db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        let pragmas = db.query_connection_pragmas().unwrap();
        assert_eq!(pragmas.journal_mode.to_ascii_lowercase(), "wal");
        assert_eq!(pragmas.synchronous, 1);
        assert_eq!(pragmas.foreign_keys, 1);
        assert_eq!(pragmas.cache_size, -16384);
        assert_eq!(pragmas.mmap_size, 0);
        assert_eq!(pragmas.journal_size_limit, 33_554_432);
        assert_eq!(pragmas.max_page_count, (MAX_IR_CACHE_DB_BYTES / 4096) as i64);

        let v2_base = make_valid_v2_snapshot("wt_v3_delta", 1);
        let mk_file = |rel: &str, tag: &str| CachedFileRow {
            rel_path: rel.to_string(),
            partition: "java".to_string(),
            content_blake3: format!("{tag:0<64}"),
            body_fp: format!("{tag:0<64}"),
            file_resolution_fp: format!("{tag:0<64}"),
            resolution_fp: format!("{tag:0<64}"),
            resolution_completeness: "complete".to_string(),
            parse_status: "ok".to_string(),
            parse_error_count: 0,
            has_wildcard_import: false,
            parsed_payload_blake3: format!("{tag:0<64}"),
            parsed_payload: tag.as_bytes().to_vec(),
            resolved_payload_blake3: format!("{tag:0<64}"),
            resolved_payload: tag.as_bytes().to_vec(),
            updated_at_unix: 1_700_000_000,
        };
        let mut v3 = IrCacheSnapshotV3 {
            meta: v2_base.meta,
            manifests: vec![CachedManifestRow {
                rel_path: "pom.xml".to_string(),
                partition: "java".to_string(),
                content_blake3: "aa".repeat(32),
                raw_bytes: b"<project/>".to_vec(),
            }],
            files: vec![mk_file("A.java", "1"), mk_file("B.java", "2")],
            file_deps: vec![("A.java".to_string(), "B.java".to_string())],
            dep_groups: vec![
                CachedDepGroupRow {
                    rel_path: "A.java".to_string(),
                    group_kind: "java_pkg".to_string(),
                    group_key: "\0p".to_string(),
                    role: "consumer".to_string(),
                },
                CachedDepGroupRow {
                    rel_path: "B.java".to_string(),
                    group_kind: "java_pkg".to_string(),
                    group_key: "\0p".to_string(),
                    role: "provider".to_string(),
                },
            ],
            unresolved_waiters: vec![("waiter:X".to_string(), "A.java".to_string())],
        };
        let s1 = db.write_snapshot_v3_with_stats(&v3, &guard).unwrap();
        assert_eq!(s1.files_inserted, 2);
        assert_eq!(s1.group_rows_inserted, 2);
        assert_eq!(s1.wal_checkpoint_busy, 0);
        let wal_path = layout.worktree_dir.join(WAL_FILE_NAME);
        assert_eq!(std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0), 0);

        // Incremental 1-file edit + role flip: B.java updated, A.java unchanged (FK children preserved!).
        v3.meta.legacy.last_generation_id = 2;
        v3.files[1] = mk_file("B.java", "3");
        v3.dep_groups[0].role = "provider".to_string();
        let s2 = db.write_snapshot_v3_with_stats(&v3, &guard).unwrap();
        assert_eq!(s2.files_unchanged, 1);
        assert_eq!(s2.files_updated, 1);
        assert_eq!(s2.files_inserted, 0);
        assert_eq!(s2.files_deleted, 0);
        assert_eq!(s2.dep_rows_inserted, 0);
        assert_eq!(s2.dep_rows_deleted, 0);
        assert_eq!(s2.group_rows_updated, 1);
        assert_eq!(s2.waiter_rows_inserted, 0);
        assert_eq!(s2.waiter_rows_deleted, 0);
        assert_eq!(s2.wal_checkpoint_busy, 0);
        assert_eq!(std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0), 0);
        assert_eq!(db.load_snapshot_v3().unwrap().unwrap(), v3);
    }

    #[cfg(unix)]
    #[test]
    fn s4_wal_quota_active_reader_16384_uncommitted_and_32768_admitted() {
        use super::*;

        let tmp = tempfile::tempdir().unwrap();
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_wal_reader_quota").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();

        let mk_file = |idx: usize, rev: u8| CachedFileRow {
            rel_path: format!("src/File{idx:03}.java"),
            partition: "java".to_string(),
            content_blake3: format!("{rev:02x}").repeat(32),
            body_fp: format!("{rev:02x}").repeat(32),
            file_resolution_fp: format!("{rev:02x}").repeat(32),
            resolution_fp: format!("{rev:02x}").repeat(32),
            resolution_completeness: "complete".to_string(),
            parse_status: "ok".to_string(),
            parse_error_count: 0,
            has_wildcard_import: false,
            parsed_payload_blake3: format!("{rev:02x}").repeat(32),
            parsed_payload: vec![rev; 1800],
            resolved_payload_blake3: format!("{rev:02x}").repeat(32),
            resolved_payload: vec![rev; 1800],
            updated_at_unix: 1_700_000_000,
        };

        let mut base = make_valid_v2_snapshot("wt_wal_reader_quota", 3);
        base.meta.legacy.last_generation_id = 3;
        let files: Vec<CachedFileRow> = (0..12).map(|i| mk_file(i, 1)).collect();
        let snap = IrCacheSnapshotV3 {
            meta: base.meta,
            manifests: vec![],
            files,
            file_deps: vec![],
            dep_groups: vec![],
            unresolved_waiters: vec![],
        };

        {
            let mut db =
                IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            let s0 = db.write_snapshot_v3_with_stats(&snap, &guard).unwrap();
            assert_eq!(s0.wal_checkpoint_busy, 0);
        }
        let wal_path = layout.worktree_dir.join(WAL_FILE_NAME);
        let shm_path = layout.worktree_dir.join(SHM_FILE_NAME);
        let db_path = &layout.ir_cache_file;
        assert_eq!(std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0), 0);

        let read_gen_and_integrity = |conn: &Connection| -> (i64, String) {
            let g: i64 = conn
                .query_row("SELECT last_generation_id FROM cache_meta WHERE id = 1", [], |r| {
                    r.get(0)
                })
                .unwrap();
            let ic: String = conn
                .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
                .unwrap();
            (g, ic)
        };

        // Hold an ordinary SQLite WAL reader pinning generation 3.
        let old_reader =
            Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        old_reader.execute_batch("BEGIN;").unwrap();
        assert_eq!(read_gen_and_integrity(&old_reader), (3, "ok".to_string()));

        // Mutate 5 files (~24,752 WAL bytes): exceeds 16,384 B, fits 32,768 B.
        let mut snap5 = snap.clone();
        snap5.meta.legacy.last_generation_id = 5;
        snap5.meta.legacy.updated_at_unix = 1_700_000_010;
        for i in 0..5 {
            snap5.files[i] = mk_file(i, 5);
        }

        // 1. Failing discriminator (max_wal_bytes = 16384): must abort BEFORE commit.
        {
            let lim_16k = IrCacheLimits {
                max_wal_bytes: 16_384,
                ..IrCacheLimits::default()
            };
            let mut db_16k = IrCacheDb::open_or_create(&layout, lim_16k, &guard).unwrap();
            let err = db_16k
                .write_snapshot_v3_with_stats(&snap5, &guard)
                .expect_err("16 KiB WAL cap must reject over-quota commit");
            assert!(
                matches!(
                    err,
                    IrCacheDbError::CapExceeded(ref msg)
                        if msg.contains("IR cache WAL quota exceeded during transaction: attempted end")
                ),
                "expected VFS CapExceeded, got {err:?}"
            );
        }
        let wal_after_16k = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        assert!(
            wal_after_16k <= 16_384,
            "WAL exceeded 16384 cap: {wal_after_16k}"
        );
        assert_eq!(read_gen_and_integrity(&old_reader).0, 3);
        {
            let new_reader =
                Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
            assert_eq!(read_gen_and_integrity(&new_reader), (3, "ok".to_string()));
        }
        assert!(shm_path.exists(), "must never delete live -shm sidecar");

        // 2. Positive control (max_wal_bytes = 32768, same active reader): commits gen 5.
        {
            let lim_32k = IrCacheLimits {
                max_wal_bytes: 32_768,
                ..IrCacheLimits::default()
            };
            let mut db_32k = IrCacheDb::open_or_create(&layout, lim_32k, &guard).unwrap();
            let st5 = db_32k
                .write_snapshot_v3_with_stats(&snap5, &guard)
                .expect("32 KiB WAL cap must admit ~24.7 KiB update");
            assert_eq!(st5.wal_checkpoint_busy, 1);
            assert_eq!(st5.files_updated, 5);
            assert_eq!(st5.files_unchanged, 7);
        }
        let wal_after_32k = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        assert!(
            wal_after_32k > 16_384 && wal_after_32k <= 32_768,
            "expected retained WAL in (16384, 32768], got {wal_after_32k}"
        );
        assert_eq!(read_gen_and_integrity(&old_reader).0, 3);
        {
            let new_reader =
                Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
            assert_eq!(read_gen_and_integrity(&new_reader), (5, "ok".to_string()));
        }

        // 3. Existing pinned WAL + new growth boundary: gen 6 with old_reader still open
        // cannot fit remaining <8 KiB headroom under 32,768 -> rejected pre-commit; gen 5 kept.
        let mut snap6 = snap5.clone();
        snap6.meta.legacy.last_generation_id = 6;
        snap6.meta.legacy.updated_at_unix = 1_700_000_020;
        for i in 5..9 {
            snap6.files[i] = mk_file(i, 6);
        }
        {
            let lim_32k = IrCacheLimits {
                max_wal_bytes: 32_768,
                ..IrCacheLimits::default()
            };
            let mut db_32k = IrCacheDb::open_or_create(&layout, lim_32k, &guard).unwrap();
            let err6 = db_32k
                .write_snapshot_v3_with_stats(&snap6, &guard)
                .expect_err("pinned WAL + gen 6 growth must reject under 32 KiB");
            assert!(matches!(err6, IrCacheDbError::CapExceeded(_)));
        }
        let wal_after_gen6_deny = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        assert!(wal_after_gen6_deny <= 32_768);
        {
            let new_reader =
                Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
            assert_eq!(read_gen_and_integrity(&new_reader), (5, "ok".to_string()));
        }

        // 4. Quiescent recovery after reader closes: pre-write checkpoint reclaims WAL -> gen 6 commits -> WAL=0.
        old_reader.execute_batch("COMMIT;").unwrap();
        drop(old_reader);
        {
            let lim_32k = IrCacheLimits {
                max_wal_bytes: 32_768,
                ..IrCacheLimits::default()
            };
            let mut db_q = IrCacheDb::open_or_create(&layout, lim_32k, &guard).unwrap();
            let st6 = db_q
                .write_snapshot_v3_with_stats(&snap6, &guard)
                .expect("quiescent gen 6 fits 32 KiB after pre-write truncate");
            assert_eq!(st6.wal_checkpoint_busy, 0);
        }
        assert_eq!(std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0), 0);
        {
            let new_reader =
                Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
            assert_eq!(read_gen_and_integrity(&new_reader), (6, "ok".to_string()));
        }
    }

    #[cfg(unix)]
    #[test]
    fn s4_wal_quota_vfs_commit_overflow_and_existing_1024_db_cap_preservation() {
        use super::*;
        use std::os::unix::fs::MetadataExt;

        let tmp = tempfile::tempdir().unwrap();
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_vfs_spill_and_1024").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();

        let mk_small = |idx: usize, rev: u8| CachedFileRow {
            rel_path: format!("pkg/F{idx:03}.java"),
            partition: "java".to_string(),
            content_blake3: format!("{rev:02x}").repeat(32),
            body_fp: format!("{rev:02x}").repeat(32),
            file_resolution_fp: format!("{rev:02x}").repeat(32),
            resolution_fp: format!("{rev:02x}").repeat(32),
            resolution_completeness: "complete".to_string(),
            parse_status: "ok".to_string(),
            parse_error_count: 0,
            has_wildcard_import: false,
            parsed_payload_blake3: format!("{rev:02x}").repeat(32),
            parsed_payload: vec![rev; 128],
            resolved_payload_blake3: format!("{rev:02x}").repeat(32),
            resolved_payload: vec![rev; 128],
            updated_at_unix: 1_700_000_000,
        };

        let mut base = make_valid_v2_snapshot("wt_vfs_spill_and_1024", 1);
        base.meta.legacy.last_generation_id = 1;
        let snap1 = IrCacheSnapshotV3 {
            meta: base.meta.clone(),
            manifests: vec![],
            files: (0..20).map(|i| mk_small(i, 1)).collect(),
            file_deps: vec![],
            dep_groups: vec![],
            unresolved_waiters: vec![],
        };
        {
            let mut db =
                IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            db.write_snapshot_v3_with_stats(&snap1, &guard).unwrap();
        }

        // Insert 200 tiny rows (~50 KiB across B-tree pages/indexes while blob bytes < 51 KiB
        // might pass conservative lower bound -> Layer 2 VFS xWrite catches real page/index growth!).
        let mut snap2 = snap1.clone();
        snap2.meta.legacy.last_generation_id = 2;
        snap2.files = (0..200).map(|i| mk_small(i, 2)).collect();
        let wal_path = layout.worktree_dir.join(WAL_FILE_NAME);
        {
            let lim = IrCacheLimits {
                max_wal_bytes: 20_000,
                ..IrCacheLimits::default()
            };
            let mut db = IrCacheDb::open_or_create(&layout, lim, &guard).unwrap();
            let err = db
                .write_snapshot_v3_with_stats(&snap2, &guard)
                .expect_err("VFS + pre-commit quota must block >20 KB B-tree WAL growth");
            assert!(matches!(err, IrCacheDbError::CapExceeded(_)));
        }
        assert!(std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0) <= 20_000);
        {
            let reader =
                Connection::open_with_flags(&layout.ir_cache_file, OpenFlags::SQLITE_OPEN_READ_ONLY)
                    .unwrap();
            let gen: i64 = reader
                .query_row("SELECT last_generation_id FROM cache_meta WHERE id = 1", [], |r| {
                    r.get(0)
                })
                .unwrap();
            let ic: String = reader
                .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
                .unwrap();
            assert_eq!(gen, 1);
            assert_eq!(ic, "ok");
        }

        // max_db_bytes = 1024 on an existing valid cache must return CapExceeded AND preserve existing DB.
        let before_meta = std::fs::metadata(&layout.ir_cache_file).unwrap();
        let tiny_db = IrCacheLimits {
            max_db_bytes: 1024,
            ..IrCacheLimits::default()
        };
        assert!(matches!(
            IrCacheDb::open_or_create(&layout, tiny_db, &guard).err().unwrap(),
            IrCacheDbError::CapExceeded(_)
        ));
        let after_meta = std::fs::metadata(&layout.ir_cache_file).unwrap();
        assert_eq!(
            (before_meta.dev(), before_meta.ino(), before_meta.len()),
            (after_meta.dev(), after_meta.ino(), after_meta.len())
        );
    }

    #[cfg(unix)]
    #[test]
    fn s4_wal_quota_large_unchanged_blob_214kb_vfs_denial_admit_recovery_and_spill() {
        use super::*;

        let read_gen_ic_and_blob = |conn: &Connection| -> (i64, String, Option<Vec<u8>>) {
            let g: i64 = conn
                .query_row("SELECT last_generation_id FROM cache_meta WHERE id = 1", [], |r| {
                    r.get(0)
                })
                .unwrap();
            let ic: String = conn
                .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
                .unwrap();
            let blob: Option<Vec<u8>> = conn
                .query_row("SELECT community_state_blob FROM cache_meta WHERE id = 1", [], |r| {
                    r.get(0)
                })
                .unwrap();
            (g, ic, blob)
        };

        let large_blob: Vec<u8> = (0..214_572usize)
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 5)) & 0xff) as u8)
            .collect();
        let mk_file = |idx: usize, rev: u8, payload_len: usize| CachedFileRow {
            rel_path: format!("src/C{idx:04}.java"),
            partition: "java".to_string(),
            content_blake3: format!("{rev:02x}").repeat(32),
            body_fp: format!("{rev:02x}").repeat(32),
            file_resolution_fp: format!("{rev:02x}").repeat(32),
            resolution_fp: format!("{rev:02x}").repeat(32),
            resolution_completeness: "complete".to_string(),
            parse_status: "ok".to_string(),
            parse_error_count: 0,
            has_wildcard_import: false,
            parsed_payload_blake3: format!("{rev:02x}").repeat(32),
            parsed_payload: vec![rev; payload_len],
            resolved_payload_blake3: format!("{rev:02x}").repeat(32),
            resolved_payload: vec![rev; payload_len],
            updated_at_unix: 1_700_000_000,
        };

        // 1. Sub-case 1: Exact 214,572-byte unchanged community_state_blob discriminator.
        let tmp = tempfile::tempdir().unwrap();
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_blob_214kb").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();

        let mut base = make_valid_v2_snapshot("wt_blob_214kb", 3);
        base.meta.legacy.last_generation_id = 3;
        base.meta.legacy.community_state_blake3 = "cc".repeat(32);
        base.meta.legacy.community_state_blob = Some(large_blob.clone());
        let snap3 = IrCacheSnapshotV3 {
            meta: base.meta,
            manifests: vec![],
            files: (0..16).map(|i| mk_file(i, 1, 1800)).collect(),
            file_deps: vec![],
            dep_groups: vec![],
            unresolved_waiters: vec![],
        };
        {
            let mut db =
                IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            let s0 = db.write_snapshot_v3_with_stats(&snap3, &guard).unwrap();
            assert_eq!(s0.wal_checkpoint_busy, 0);
        }
        let wal_path = layout.worktree_dir.join(WAL_FILE_NAME);
        let shm_path = layout.worktree_dir.join(SHM_FILE_NAME);
        assert_eq!(std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0), 0);

        let old_reader =
            Connection::open_with_flags(&layout.ir_cache_file, OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        old_reader.execute_batch("BEGIN;").unwrap();
        let (g0, ic0, b0) = read_gen_ic_and_blob(&old_reader);
        assert_eq!((g0, ic0.as_str()), (3, "ok"));
        assert_eq!(b0.as_deref(), Some(large_blob.as_slice()));

        // Same-size metadata + 4 mutated file rows -> unchanged 214,572B BLOB reuses overflow pages.
        let mut snap5 = snap3.clone();
        snap5.meta.legacy.last_generation_id = 5;
        snap5.meta.legacy.updated_at_unix = 1_700_000_010;
        for i in 0..4 {
            snap5.files[i] = mk_file(i, 5, 1800);
        }

        // Negative control: 16,384 B cap hits quota VFS mid-COMMIT (attempted end 16512 > 16384).
        {
            let lim_16k = IrCacheLimits {
                max_wal_bytes: 16_384,
                ..IrCacheLimits::default()
            };
            let mut db_16k = IrCacheDb::open_or_create(&layout, lim_16k, &guard).unwrap();
            let err = db_16k
                .write_snapshot_v3_with_stats(&snap5, &guard)
                .expect_err("16 KiB cap must trigger quota VFS denial");
            assert!(
                matches!(
                    err,
                    IrCacheDbError::CapExceeded(ref msg)
                        if msg.contains("IR cache WAL quota exceeded during transaction: attempted end 16512 exceeds max_wal_bytes 16384")
                ),
                "expected exact VFS denial at frame 4 (16512 > 16384), got {err:?}"
            );
        }
        let wal_deny = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        eprintln!("[S4_WAL_214KB] deny_16384 wal_bytes={wal_deny}");
        assert!(wal_deny > 0 && wal_deny <= 16_384);
        assert!(shm_path.exists());
        assert_eq!(read_gen_ic_and_blob(&old_reader).0, 3);
        {
            let fresh =
                Connection::open_with_flags(&layout.ir_cache_file, OpenFlags::SQLITE_OPEN_READ_ONLY)
                    .unwrap();
            let (fg, fic, fblob) = read_gen_ic_and_blob(&fresh);
            assert_eq!((fg, fic.as_str()), (3, "ok"));
            assert_eq!(fblob.as_deref(), Some(large_blob.as_slice()));
        }

        // Positive control: SAME active pinned reader + max_wal_bytes = 32,768 commits gen 5!
        {
            let lim_32k = IrCacheLimits {
                max_wal_bytes: 32_768,
                ..IrCacheLimits::default()
            };
            let mut db_32k = IrCacheDb::open_or_create(&layout, lim_32k, &guard).unwrap();
            let st5 = db_32k
                .write_snapshot_v3_with_stats(&snap5, &guard)
                .expect("32 KiB cap must admit update with unchanged 214,572B blob");
            assert_eq!(st5.wal_checkpoint_busy, 1);
            assert_eq!(st5.files_updated, 4);
        }
        let wal_admit = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        eprintln!("[S4_WAL_214KB] admit_32768 wal_bytes={wal_admit}");
        assert!(wal_admit > 16_384 && wal_admit <= 32_768);
        assert_eq!(read_gen_ic_and_blob(&old_reader).0, 3);
        {
            let fresh =
                Connection::open_with_flags(&layout.ir_cache_file, OpenFlags::SQLITE_OPEN_READ_ONLY)
                    .unwrap();
            let (fg, fic, fblob) = read_gen_ic_and_blob(&fresh);
            assert_eq!((fg, fic.as_str()), (5, "ok"));
            assert_eq!(fblob.as_deref(), Some(large_blob.as_slice()));
        }
        old_reader.execute_batch("COMMIT;").unwrap();
        drop(old_reader);

        let mut snap6 = snap5.clone();
        snap6.meta.legacy.last_generation_id = 6;
        snap6.files[10] = mk_file(10, 6, 1800);
        {
            let lim_32k = IrCacheLimits {
                max_wal_bytes: 32_768,
                ..IrCacheLimits::default()
            };
            let mut db_q = IrCacheDb::open_or_create(&layout, lim_32k, &guard).unwrap();
            let st6 = db_q.write_snapshot_v3_with_stats(&snap6, &guard).unwrap();
            assert_eq!(st6.wal_checkpoint_busy, 0);
        }
        assert_eq!(std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0), 0);

        // 2. Sub-case 2: Close/reopen WAL recovery after VFS denial.
        let tmp_rec = tempfile::tempdir().unwrap();
        let layout_rec = GraphWorktreeLayout::new(tmp_rec.path(), "wt_close_reopen").unwrap();
        layout_rec.ensure_dirs().unwrap();
        let mut lock_rec = WorktreeCacheBuildLock::open(&layout_rec).unwrap();
        let guard_rec = lock_rec.acquire().unwrap();
        {
            let mut db = IrCacheDb::open_or_create(&layout_rec, IrCacheLimits::default(), &guard_rec).unwrap();
            db.write_snapshot_v3_with_stats(&snap3, &guard_rec).unwrap();
        }
        {
            let pin = Connection::open_with_flags(&layout_rec.ir_cache_file, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
            pin.execute_batch("BEGIN;").unwrap();
            assert_eq!(read_gen_ic_and_blob(&pin).0, 3);
            let mut db_16k = IrCacheDb::open_or_create(
                &layout_rec,
                IrCacheLimits { max_wal_bytes: 16_384, ..IrCacheLimits::default() },
                &guard_rec,
            ).unwrap();
            let err = db_16k.write_snapshot_v3_with_stats(&snap5, &guard_rec).unwrap_err();
            assert!(matches!(err, IrCacheDbError::CapExceeded(_)));
            drop(db_16k);
            pin.execute_batch("COMMIT;").unwrap();
            drop(pin);
        }
        // All connections closed; reopen fresh reader and IrCacheDb::open_existing (walIndexRecover path).
        {
            let reopened = Connection::open_with_flags(&layout_rec.ir_cache_file, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
            let (g, ic, b) = read_gen_ic_and_blob(&reopened);
            assert_eq!((g, ic.as_str()), (3, "ok"));
            assert_eq!(b.as_deref(), Some(large_blob.as_slice()));
        }
        {
            let mut db_reopen = IrCacheDb::open_or_create(
                &layout_rec,
                IrCacheLimits { max_wal_bytes: 32_768, ..IrCacheLimits::default() },
                &guard_rec,
            ).unwrap();
            let loaded = db_reopen.load_snapshot_v3().unwrap().unwrap();
            assert_eq!(loaded.meta.legacy.last_generation_id, 3);
            let st_after = db_reopen.write_snapshot_v3_with_stats(&snap5, &guard_rec).unwrap();
            assert_eq!(st_after.wal_checkpoint_busy, 0);
        }
        assert_eq!(
            std::fs::metadata(layout_rec.worktree_dir.join(WAL_FILE_NAME))
                .map(|m| m.len())
                .unwrap_or(0),
            0
        );

        // 3. Sub-case 3: Mid-transaction cache spill VFS denial + rollback.
        let tmp_spill = tempfile::tempdir().unwrap();
        let layout_spill = GraphWorktreeLayout::new(tmp_spill.path(), "wt_spill").unwrap();
        layout_spill.ensure_dirs().unwrap();
        let mut lock_spill = WorktreeCacheBuildLock::open(&layout_spill).unwrap();
        let guard_spill = lock_spill.acquire().unwrap();
        let mut base_s1 = make_valid_v2_snapshot("wt_spill", 1);
        base_s1.meta.legacy.last_generation_id = 1;
        let spill_s1 = IrCacheSnapshotV3 {
            meta: base_s1.meta.clone(),
            manifests: vec![],
            files: (0..24).map(|i| mk_file(i, 1, 1800)).collect(),
            file_deps: vec![],
            dep_groups: vec![],
            unresolved_waiters: vec![],
        };
        {
            let mut db = IrCacheDb::open_or_create(&layout_spill, IrCacheLimits::default(), &guard_spill).unwrap();
            db.write_snapshot_v3_with_stats(&spill_s1, &guard_spill).unwrap();
        }
        let mut spill_s2 = spill_s1.clone();
        spill_s2.meta.legacy.last_generation_id = 2;
        for i in 0..24 {
            spill_s2.files[i] = mk_file(i, 2, 1800);
        }
        {
            let mut db_spill = IrCacheDb::open_or_create(
                &layout_spill,
                IrCacheLimits { max_wal_bytes: 20_000, ..IrCacheLimits::default() },
                &guard_spill,
            ).unwrap();
            // Force tiny page cache so SQLite spills dirty pages mid-transaction BEFORE COMMIT.
            db_spill.conn.as_ref().unwrap().execute_batch("PRAGMA cache_size = 2;").unwrap();
            let err = db_spill.write_snapshot_v3_with_stats(&spill_s2, &guard_spill).unwrap_err();
            assert!(
                matches!(
                    err,
                    IrCacheDbError::CapExceeded(ref msg)
                        if msg.contains("IR cache WAL quota exceeded during transaction")
                ),
                "expected VFS CapExceeded on cache spill, got {err:?}"
            );
        }
        let spill_wal = std::fs::metadata(layout_spill.worktree_dir.join(WAL_FILE_NAME))
            .map(|m| m.len())
            .unwrap_or(0);
        eprintln!("[S4_WAL_214KB] spill_deny wal_bytes={spill_wal}");
        assert!(spill_wal <= 20_000);
        {
            let reader = Connection::open_with_flags(&layout_spill.ir_cache_file, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
            let (g, ic, _) = read_gen_ic_and_blob(&reader);
            assert_eq!((g, ic.as_str()), (1, "ok"));
        }

        // 4. Sub-case 4: PRAGMA max_page_count clamp hazard when WAL extends logical pages past lowered max_db_bytes.
        let tmp_clamp = tempfile::tempdir().unwrap();
        let layout_clamp = GraphWorktreeLayout::new(tmp_clamp.path(), "wt_clamp").unwrap();
        layout_clamp.ensure_dirs().unwrap();
        let mut lock_clamp = WorktreeCacheBuildLock::open(&layout_clamp).unwrap();
        let guard_clamp = lock_clamp.acquire().unwrap();
        let mut clamp_s1 = make_valid_v2_snapshot("wt_clamp", 1);
        clamp_s1.meta.legacy.last_generation_id = 1;
        let clamp_snap1 = IrCacheSnapshotV3 {
            meta: clamp_s1.meta.clone(),
            manifests: vec![],
            files: (0..2).map(|i| mk_file(i, 1, 512)).collect(),
            file_deps: vec![],
            dep_groups: vec![],
            unresolved_waiters: vec![],
        };
        {
            let mut db = IrCacheDb::open_or_create(&layout_clamp, IrCacheLimits::default(), &guard_clamp).unwrap();
            db.write_snapshot_v3_with_stats(&clamp_snap1, &guard_clamp).unwrap();
        }
        let db_disk_bytes = std::fs::metadata(&layout_clamp.ir_cache_file).unwrap().len();
        assert!(db_disk_bytes <= 65_536, "initial DB {db_disk_bytes} should be <= 65536");
        // Pin reader at gen 1 so gen 2 logical growth stays in WAL without backfilling main DB.
        let clamp_pin = Connection::open_with_flags(&layout_clamp.ir_cache_file, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        clamp_pin.execute_batch("BEGIN;").unwrap();
        assert_eq!(read_gen_ic_and_blob(&clamp_pin).0, 1);

        let mut clamp_snap2 = clamp_snap1;
        clamp_snap2.meta.legacy.last_generation_id = 2;
        clamp_snap2.files = (0..24).map(|i| mk_file(i, 2, 1800)).collect();
        {
            let mut db = IrCacheDb::open_or_create(&layout_clamp, IrCacheLimits::default(), &guard_clamp).unwrap();
            let st2 = db.write_snapshot_v3_with_stats(&clamp_snap2, &guard_clamp).unwrap();
            assert_eq!(st2.wal_checkpoint_busy, 1);
        }
        // Main DB file on disk is still <= 65,536, while logical DB in WAL > 16 pages!
        assert!(std::fs::metadata(&layout_clamp.ir_cache_file).unwrap().len() <= 65_536);
        let err_clamp = IrCacheDb::open_or_create(
            &layout_clamp,
            IrCacheLimits { max_db_bytes: 65_536, ..IrCacheLimits::default() },
            &guard_clamp,
        )
        .err()
        .expect("opening with max_db_bytes below logical WAL page count must fail closed");
        assert!(
            matches!(err_clamp, IrCacheDbError::CapExceeded(ref msg) if msg.contains("max_page_count")),
            "expected max_page_count CapExceeded, got {err_clamp:?}"
        );
        clamp_pin.execute_batch("COMMIT;").unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn s4_post_commit_checkpoint_rlimit_fsize_preserves_written_status_and_recovers() {
        use super::*;

        let mk_file = |idx: usize, rev: u8, payload_len: usize| CachedFileRow {
            rel_path: format!("src/P{idx:04}.java"),
            partition: "java".to_string(),
            content_blake3: format!("{rev:02x}").repeat(32),
            body_fp: format!("{rev:02x}").repeat(32),
            file_resolution_fp: format!("{rev:02x}").repeat(32),
            resolution_fp: format!("{rev:02x}").repeat(32),
            resolution_completeness: "complete".to_string(),
            parse_status: "ok".to_string(),
            parse_error_count: 0,
            has_wildcard_import: false,
            parsed_payload_blake3: format!("{rev:02x}").repeat(32),
            parsed_payload: vec![rev; payload_len],
            resolved_payload_blake3: format!("{rev:02x}").repeat(32),
            resolved_payload: vec![rev; payload_len],
            updated_at_unix: 1_700_000_000,
        };

        let build_snap = |wt_id: &str, gen: u64, n_files: usize, mutated_from: usize, blob_len: usize| {
            let mut base = make_valid_v2_snapshot(wt_id, gen);
            base.meta.legacy.last_generation_id = gen;
            base.meta.legacy.community_state_blake3 = "dd".repeat(32);
            base.meta.legacy.community_state_blob = Some(vec![0x5au8; blob_len]);
            IrCacheSnapshotV3 {
                meta: base.meta,
                manifests: vec![],
                files: (0..n_files)
                    .map(|i| {
                        let rev = if i >= mutated_from { gen as u8 } else { 1 };
                        mk_file(i, rev, 1800)
                    })
                    .collect(),
                file_deps: vec![],
                dep_groups: vec![],
                unresolved_waiters: vec![],
            }
        };

        if let (Ok(base_dir), Ok(fsize_s)) = (
            std::env::var("S4_POST_COMMIT_STORAGE_BASE"),
            std::env::var("S4_POST_COMMIT_STORAGE_FSIZE"),
        ) {
            let fsize: u64 = fsize_s.parse().unwrap();
            let layout =
                GraphWorktreeLayout::new(Path::new(&base_dir), "wt_post_commit_fsize").unwrap();
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let lim = IrCacheLimits {
                max_wal_bytes: 1_048_576,
                ..IrCacheLimits::default()
            };
            let mut db = IrCacheDb::open_or_create(&layout, lim, &guard).unwrap();
            let snap2 = build_snap("wt_post_commit_fsize", 2, 32, 16, 200_000);

            unsafe {
                libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                let rl = libc::rlimit {
                    rlim_cur: fsize as libc::rlim_t,
                    rlim_max: fsize as libc::rlim_t,
                };
                assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &rl), 0);
            }

            let st2 = db
                .write_snapshot_v3_with_stats(&snap2, &guard)
                .expect("committed update must return Ok(stats) even when post-COMMIT checkpoint hits RLIMIT_FSIZE");
            assert_eq!(st2.wal_checkpoint_busy, 1);
            assert_eq!(st2.wal_checkpoint_log, -1);
            assert_eq!(st2.wal_checkpoint_checkpointed, -1);
            assert!(!st2.wal_checkpoint_completed());
            let err_msg = st2
                .wal_checkpoint_error
                .as_deref()
                .expect("post-COMMIT checkpoint failure must preserve diagnostic");
            eprintln!("[S4_STORAGE_RLIMIT_FSIZE] err={err_msg:?}");
            return;
        }

        let tmp = tempfile::tempdir().unwrap();
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_post_commit_fsize").unwrap();
        layout.ensure_dirs().unwrap();
        let wal_path = layout.worktree_dir.join(WAL_FILE_NAME);

        // A. Normal initial write: COMMIT + checkpoint complete cleanly.
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let mut db =
                IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            let snap1 = build_snap("wt_post_commit_fsize", 1, 16, 0, 200_000);
            let st1 = db.write_snapshot_v3_with_stats(&snap1, &guard).unwrap();
            assert_eq!(st1.wal_checkpoint_busy, 0);
            assert!(st1.wal_checkpoint_error.is_none());
            assert!(st1.wal_checkpoint_completed());
        }
        assert_eq!(std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0), 0);
        let db_size_gen1 = std::fs::metadata(&layout.ir_cache_file).unwrap().len();
        assert!(db_size_gen1 >= 200_000);

        // B. Child-only RLIMIT_FSIZE = db_size_gen1 blocks main DB backfill AFTER COMMIT succeeds.
        let exe = std::env::current_exe().unwrap();
        let child = std::process::Command::new(exe)
            .args([
                "--exact",
                "ir_cache_db::reset_probe_classification_tests::s4_post_commit_checkpoint_rlimit_fsize_preserves_written_status_and_recovers",
                "--nocapture",
            ])
            .env("S4_POST_COMMIT_STORAGE_BASE", tmp.path())
            .env("S4_POST_COMMIT_STORAGE_FSIZE", db_size_gen1.to_string())
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "child failed: stdout={}\nstderr={}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        let wal_after_fault = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        let db_after_fault = std::fs::metadata(&layout.ir_cache_file).unwrap().len();
        eprintln!(
            "[S4_STORAGE_RLIMIT_FSIZE] parent observed db_gen1={db_size_gen1} db_after={db_after_fault} wal_after={wal_after_fault}"
        );
        assert!(wal_after_fault > 0 && wal_after_fault <= 1_048_576);
        assert!(db_after_fault <= db_size_gen1);

        {
            let reader =
                Connection::open_with_flags(&layout.ir_cache_file, OpenFlags::SQLITE_OPEN_READ_ONLY)
                    .unwrap();
            let gen: i64 = reader
                .query_row("SELECT last_generation_id FROM cache_meta WHERE id = 1", [], |r| {
                    r.get(0)
                })
                .unwrap();
            let ic: String = reader
                .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
                .unwrap();
            assert_eq!((gen, ic.as_str()), (2, "ok"));
        }

        // C. Recovery without RLIMIT_FSIZE: subsequent write checkpoints cleanly and truncates WAL.
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
            let guard = lock.acquire().unwrap();
            let mut db =
                IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
            let loaded = db.load_snapshot_v3().unwrap().unwrap();
            assert_eq!(loaded.meta.legacy.last_generation_id, 2);
            assert_eq!(loaded.files.len(), 32);
            let snap3 = build_snap("wt_post_commit_fsize", 3, 32, 31, 200_000);
            let st3 = db.write_snapshot_v3_with_stats(&snap3, &guard).unwrap();
            assert_eq!(st3.wal_checkpoint_busy, 0);
            assert!(st3.wal_checkpoint_error.is_none());
            assert!(st3.wal_checkpoint_completed());
        }
        assert_eq!(std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0), 0);
        let db_recovered = std::fs::metadata(&layout.ir_cache_file).unwrap().len();
        assert!(db_recovered > db_size_gen1);
        {
            let reader =
                Connection::open_with_flags(&layout.ir_cache_file, OpenFlags::SQLITE_OPEN_READ_ONLY)
                    .unwrap();
            let gen: i64 = reader
                .query_row("SELECT last_generation_id FROM cache_meta WHERE id = 1", [], |r| {
                    r.get(0)
                })
                .unwrap();
            let ic: String = reader
                .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
                .unwrap();
            assert_eq!((gen, ic.as_str()), (3, "ok"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn s4_quota_binding_low_cap_alone_vs_same_path_idle_peer_java800_shape() {
        use super::*;

        let build_java800_snap = |wt_id: &str, gen: u64| {
            let mut base = make_valid_v2_snapshot(wt_id, gen);
            base.meta.legacy.last_generation_id = gen;
            base.meta.legacy.community_state_blake3 = "ee".repeat(32);
            base.meta.legacy.community_state_blob = Some(vec![0x33u8; 214_572]);
            let files: Vec<CachedFileRow> = (0..800usize)
                .map(|i| CachedFileRow {
                    rel_path: format!("app/src/main/java/fixture/p0/C{i:04}.java"),
                    partition: "java".to_string(),
                    content_blake3: format!("{gen:02x}").repeat(32),
                    body_fp: format!("{gen:02x}").repeat(32),
                    file_resolution_fp: format!("{gen:02x}").repeat(32),
                    resolution_fp: format!("{gen:02x}").repeat(32),
                    resolution_completeness: "complete".to_string(),
                    parse_status: "ok".to_string(),
                    parse_error_count: 0,
                    has_wildcard_import: false,
                    parsed_payload_blake3: format!("{gen:02x}").repeat(32),
                    parsed_payload: vec![(i & 0xff) as u8; 2424],
                    resolved_payload_blake3: format!("{gen:02x}").repeat(32),
                    resolved_payload: vec![((i + 1) & 0xff) as u8; 2424],
                    updated_at_unix: 1_700_000_000 + gen,
                })
                .collect();
            let dep_groups: Vec<CachedDepGroupRow> = (0..800usize)
                .map(|i| CachedDepGroupRow {
                    rel_path: format!("app/src/main/java/fixture/p0/C{i:04}.java"),
                    group_kind: "java_pkg".to_string(),
                    group_key: "\0fixture.p0".to_string(),
                    role: "provider".to_string(),
                })
                .collect();
            IrCacheSnapshotV3 {
                meta: base.meta,
                manifests: vec![],
                files,
                file_deps: vec![],
                dep_groups,
                unresolved_waiters: vec![],
            }
        };

        let verify_closed_empty = |db_path: &Path| -> (i64, i64, String, u64) {
            let reader =
                Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
            let files_cnt: i64 = reader
                .query_row("SELECT COUNT(*) FROM cached_files", [], |r| r.get(0))
                .unwrap();
            let meta_cnt: i64 = reader
                .query_row("SELECT COUNT(*) FROM cache_meta", [], |r| r.get(0))
                .unwrap();
            let ic: String = reader
                .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
                .unwrap();
            let phys = std::fs::metadata(db_path).unwrap().len();
            (files_cnt, meta_cnt, ic, phys)
        };

        let low_limits = IrCacheLimits {
            max_wal_bytes: 16_384,
            ..IrCacheLimits::default()
        };
        let high_limits = IrCacheLimits {
            max_wal_bytes: 16_777_216,
            ..IrCacheLimits::default()
        };

        // Case A: Low-cap writer alone (16,384-byte WAL cap).
        let tmp_a = tempfile::tempdir().unwrap();
        let layout_a = GraphWorktreeLayout::new(tmp_a.path(), "wt_quota_case_a").unwrap();
        layout_a.ensure_dirs().unwrap();
        let snap_a = build_java800_snap("wt_quota_case_a", 5);
        let wal_a_path = layout_a.worktree_dir.join(WAL_FILE_NAME);
        {
            let mut lock_a = WorktreeCacheBuildLock::open(&layout_a).unwrap();
            let guard_a = lock_a.acquire().unwrap();
            let mut writer_a = IrCacheDb::open_or_create(&layout_a, low_limits, &guard_a).unwrap();
            let err_a = writer_a
                .write_snapshot_v3_with_stats(&snap_a, &guard_a)
                .expect_err("Case A low-cap writer must reject at 16384B WAL cap");
            assert!(
                matches!(
                    err_a,
                    IrCacheDbError::CapExceeded(ref msg)
                        if msg.contains("IR cache WAL quota exceeded during transaction: attempted end 16512 exceeds max_wal_bytes 16384")
                ),
                "unexpected Case A error: {err_a:?}"
            );
            let wal_before_close_a = std::fs::metadata(&wal_a_path).map(|m| m.len()).unwrap_or(0);
            assert_eq!(wal_before_close_a, 12_392);
            eprintln!("[S4_QUOTA_BIND] CaseA wal_before_close={wal_before_close_a}");
        }
        let closed_a = verify_closed_empty(&layout_a.ir_cache_file);
        eprintln!("[S4_QUOTA_BIND] CaseA closed={closed_a:?}");
        assert_eq!(closed_a.0, 0);
        assert_eq!(closed_a.1, 0);
        assert_eq!(closed_a.2, "ok");
        assert!(closed_a.3 <= 65_536);

        // Case B: Low-cap writer (16,384 B) + same-path idle peer (16,777,216 B) opened BEFORE writer WAL exists.
        let tmp_b = tempfile::tempdir().unwrap();
        let layout_b = GraphWorktreeLayout::new(tmp_b.path(), "wt_quota_case_b").unwrap();
        layout_b.ensure_dirs().unwrap();
        let snap_b = build_java800_snap("wt_quota_case_b", 5);
        let wal_b_path = layout_b.worktree_dir.join(WAL_FILE_NAME);
        {
            let mut lock_b = WorktreeCacheBuildLock::open(&layout_b).unwrap();
            let guard_b = lock_b.acquire().unwrap();
            let mut writer_b = IrCacheDb::open_or_create(&layout_b, low_limits, &guard_b).unwrap();
            assert!(!wal_b_path.exists(), "writer WAL must not exist yet when idle peer opens");
            let idle_peer = IrCacheDb::open_existing(&layout_b, high_limits, &guard_b)
                .unwrap()
                .expect("existing empty DB must open for idle peer");

            let err_b = writer_b
                .write_snapshot_v3_with_stats(&snap_b, &guard_b)
                .expect_err("Case B low-cap writer must enforce its own 16384B quota despite idle 16MiB peer");
            assert!(
                matches!(
                    err_b,
                    IrCacheDbError::CapExceeded(ref msg)
                        if msg.contains("IR cache WAL quota exceeded during transaction: attempted end 16512 exceeds max_wal_bytes 16384")
                ),
                "unexpected Case B error: {err_b:?}"
            );
            let wal_before_close_b = std::fs::metadata(&wal_b_path).map(|m| m.len()).unwrap_or(0);
            assert_eq!(wal_before_close_b, 12_392);
            assert!(idle_peer.load_snapshot_v3().unwrap().is_none());
            eprintln!("[S4_QUOTA_BIND] CaseB wal_before_close={wal_before_close_b}");
        }
        let closed_b = verify_closed_empty(&layout_b.ir_cache_file);
        eprintln!("[S4_QUOTA_BIND] CaseB closed={closed_b:?}");
        assert_eq!(closed_b.0, 0);
        assert_eq!(closed_b.1, 0);
        assert_eq!(closed_b.2, "ok");
        assert!(closed_b.3 <= 65_536);
    }

    #[cfg(unix)]
    #[test]
    fn s4_quota_binding_ownership_permutations_positive_control_and_vfs_cleanup() {
        use super::*;

        let default_vfs = quota_vfs::default_vfs_name();
        assert!(
            !default_vfs.starts_with("priornoesis_ir_cache_quota_vfs_"),
            "default SQLite VFS must remain intact, got {default_vfs}"
        );

        let build_java800_snap = |wt_id: &str, gen: u64, rev_offset: usize| {
            let mut base = make_valid_v2_snapshot(wt_id, gen);
            base.meta.legacy.last_generation_id = gen;
            base.meta.legacy.community_state_blake3 = "ff".repeat(32);
            base.meta.legacy.community_state_blob = Some(vec![0x44u8; 214_572]);
            let files: Vec<CachedFileRow> = (0..800usize)
                .map(|i| CachedFileRow {
                    rel_path: format!("app/src/main/java/fixture/p0/C{i:04}.java"),
                    partition: "java".to_string(),
                    content_blake3: format!("{gen:02x}").repeat(32),
                    body_fp: format!("{gen:02x}").repeat(32),
                    file_resolution_fp: format!("{gen:02x}").repeat(32),
                    resolution_fp: format!("{gen:02x}").repeat(32),
                    resolution_completeness: "complete".to_string(),
                    parse_status: "ok".to_string(),
                    parse_error_count: 0,
                    has_wildcard_import: false,
                    parsed_payload_blake3: format!("{gen:02x}").repeat(32),
                    parsed_payload: vec![((i + rev_offset) & 0xff) as u8; 2424],
                    resolved_payload_blake3: format!("{gen:02x}").repeat(32),
                    resolved_payload: vec![((i + rev_offset + 1) & 0xff) as u8; 2424],
                    updated_at_unix: 1_700_000_000 + gen,
                })
                .collect();
            let dep_groups: Vec<CachedDepGroupRow> = (0..800usize)
                .map(|i| CachedDepGroupRow {
                    rel_path: format!("app/src/main/java/fixture/p0/C{i:04}.java"),
                    group_kind: "java_pkg".to_string(),
                    group_key: "\0fixture.p0".to_string(),
                    role: "provider".to_string(),
                })
                .collect();
            IrCacheSnapshotV3 {
                meta: base.meta,
                manifests: vec![],
                files,
                file_deps: vec![],
                dep_groups,
                unresolved_waiters: vec![],
            }
        };

        let low_limits = IrCacheLimits {
            max_wal_bytes: 16_384,
            ..IrCacheLimits::default()
        };
        let high_limits = IrCacheLimits {
            max_wal_bytes: 16_777_216,
            ..IrCacheLimits::default()
        };

        // 1. Reverse open order (high-cap first -> low-cap second -> close high-cap BEFORE low-cap writes).
        let tmp_rev = tempfile::tempdir().unwrap();
        let layout_rev = GraphWorktreeLayout::new(tmp_rev.path(), "wt_rev_order").unwrap();
        layout_rev.ensure_dirs().unwrap();
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout_rev).unwrap();
            let guard = lock.acquire().unwrap();
            let high_first = IrCacheDb::open_or_create(&layout_rev, high_limits, &guard).unwrap();
            let mut low_second = IrCacheDb::open_existing(&layout_rev, low_limits, &guard)
                .unwrap()
                .unwrap();
            let vfs_high = high_first.quota_vfs.as_ref().unwrap().vfs_name_cstring();
            let vfs_low = low_second.quota_vfs.as_ref().unwrap().vfs_name_cstring();
            assert_ne!(vfs_high, vfs_low);
            assert!(quota_vfs::is_vfs_registered(&vfs_high));
            assert!(quota_vfs::is_vfs_registered(&vfs_low));
            assert_eq!(high_first.quota_vfs.as_ref().unwrap().open_files(), 1);
            assert_eq!(low_second.quota_vfs.as_ref().unwrap().open_files(), 2);

            drop(high_first);
            assert!(!quota_vfs::is_vfs_registered(&vfs_high));
            assert!(quota_vfs::is_vfs_registered(&vfs_low));

            let snap5 = build_java800_snap("wt_rev_order", 5, 0);
            let err = low_second
                .write_snapshot_v3_with_stats(&snap5, &guard)
                .expect_err("low-cap writer must still enforce 16384B after peer closes");
            assert!(matches!(
                err,
                IrCacheDbError::CapExceeded(ref msg)
                    if msg.contains("attempted end 16512 exceeds max_wal_bytes 16384")
            ));
            // MainDb + lazy Wal both opened on low_second's own VFS registration.
            assert_eq!(low_second.quota_vfs.as_ref().unwrap().open_files(), 2);
            drop(low_second);
            assert!(!quota_vfs::is_vfs_registered(&vfs_low));
        }
        assert_eq!(quota_vfs::default_vfs_name(), default_vfs);

        // 2. Sufficient-quota positive control: high-cap writer FIRST alongside low-cap idle peer SECOND!
        let tmp_pos = tempfile::tempdir().unwrap();
        let layout_pos = GraphWorktreeLayout::new(tmp_pos.path(), "wt_pos_pair").unwrap();
        layout_pos.ensure_dirs().unwrap();
        let vfs_hi_c;
        let vfs_lo_c;
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout_pos).unwrap();
            let guard = lock.acquire().unwrap();
            let mut high_writer = IrCacheDb::open_or_create(&layout_pos, high_limits, &guard).unwrap();
            let mut low_peer = IrCacheDb::open_existing(&layout_pos, low_limits, &guard)
                .unwrap()
                .unwrap();
            vfs_hi_c = high_writer.quota_vfs.as_ref().unwrap().vfs_name_cstring();
            vfs_lo_c = low_peer.quota_vfs.as_ref().unwrap().vfs_name_cstring();

            // Negative-check proof: low-cap peer must NOT poison high_writer.
            let snap5 = build_java800_snap("wt_pos_pair", 5, 0);
            let st5 = high_writer
                .write_snapshot_v3_with_stats(&snap5, &guard)
                .expect("16MiB writer must succeed even while 16KiB peer is open on same path");
            assert_eq!(st5.files_inserted, 800);
            assert_eq!(st5.wal_checkpoint_busy, 0);
            assert!(st5.wal_checkpoint_completed());
            assert_eq!(
                std::fs::metadata(layout_pos.worktree_dir.join(WAL_FILE_NAME))
                    .map(|m| m.len())
                    .unwrap_or(0),
                0
            );
            assert_eq!(high_writer.quota_vfs.as_ref().unwrap().open_files(), 2);

            let snap5_seen = low_peer.load_snapshot_v3().unwrap().unwrap();
            assert_eq!(snap5_seen.meta.legacy.last_generation_id, 5);
            assert_eq!(snap5_seen.files.len(), 800);

            // Now low_peer attempts a large write while high_writer is still open -> must enforce 16,384!
            let snap6_large = build_java800_snap("wt_pos_pair", 6, 1);
            let err_lo = low_peer
                .write_snapshot_v3_with_stats(&snap6_large, &guard)
                .expect_err("low_peer write must still enforce its own 16384B cap");
            assert!(matches!(err_lo, IrCacheDbError::CapExceeded(_)));

            // High writer must still be able to commit gen 6 cleanly after low_peer's rollback!
            let st6 = high_writer.write_snapshot_v3_with_stats(&snap6_large, &guard).unwrap();
            assert_eq!(st6.files_updated, 800);
            assert_eq!(st6.wal_checkpoint_busy, 0);
            assert!(st6.wal_checkpoint_completed());
        }
        assert!(!quota_vfs::is_vfs_registered(&vfs_hi_c));
        assert!(!quota_vfs::is_vfs_registered(&vfs_lo_c));

        // 3. Open-failure cleanup + subsequent reopen/delta checkpoint recovery.
        {
            let mut lock = WorktreeCacheBuildLock::open(&layout_pos).unwrap();
            let guard = lock.acquire().unwrap();
            let tiny_db_err = IrCacheDb::open_or_create(
                &layout_pos,
                IrCacheLimits {
                    max_db_bytes: 65_536,
                    ..IrCacheLimits::default()
                },
                &guard,
            )
            .err()
            .expect("64KiB DB cap must fail closed on ~4.8MB populated cache");
            assert!(matches!(tiny_db_err, IrCacheDbError::CapExceeded(_)));

            let mut reopened =
                IrCacheDb::open_or_create(&layout_pos, IrCacheLimits::default(), &guard).unwrap();
            let loaded = reopened.load_snapshot_v3().unwrap().unwrap();
            assert_eq!(loaded.meta.legacy.last_generation_id, 6);
            assert_eq!(loaded.files.len(), 800);

            let mut delta7 = loaded;
            delta7.meta.legacy.last_generation_id = 7;
            delta7.files[400].parsed_payload = vec![0x99u8; 2424];
            let st7 = reopened.write_snapshot_v3_with_stats(&delta7, &guard).unwrap();
            assert_eq!(st7.files_updated, 1);
            assert_eq!(st7.files_unchanged, 799);
            assert!(st7.wal_checkpoint_completed());
        }
        assert_eq!(
            std::fs::metadata(layout_pos.worktree_dir.join(WAL_FILE_NAME))
                .map(|m| m.len())
                .unwrap_or(0),
            0
        );
    }

    #[cfg(unix)]
    #[test]
    fn s4_t1_close_time_low_db_cap_wal_fault_preserves_integrity() {
        use super::*;

        let build_java800_snap = |wt_id: &str, gen_id: u64, payload_byte: u8| {
            let mut base = make_valid_v2_snapshot(wt_id, gen_id);
            base.meta.legacy.last_generation_id = gen_id;
            base.meta.legacy.community_state_blake3 = "ee".repeat(32);
            base.meta.legacy.community_state_blob = Some(vec![0x33u8; 214_572]);
            let files: Vec<CachedFileRow> = (0..800usize)
                .map(|i| CachedFileRow {
                    rel_path: format!("app/src/main/java/fixture/p0/C{i:04}.java"),
                    partition: "java".to_string(),
                    content_blake3: format!("{gen_id:02x}").repeat(32),
                    body_fp: format!("{gen_id:02x}").repeat(32),
                    file_resolution_fp: format!("{gen_id:02x}").repeat(32),
                    resolution_fp: format!("{gen_id:02x}").repeat(32),
                    resolution_completeness: "complete".to_string(),
                    parse_status: "ok".to_string(),
                    parse_error_count: 0,
                    has_wildcard_import: false,
                    parsed_payload_blake3: format!("{gen_id:02x}").repeat(32),
                    parsed_payload: vec![payload_byte.wrapping_add((i & 0xff) as u8); 2424],
                    resolved_payload_blake3: format!("{gen_id:02x}").repeat(32),
                    resolved_payload: vec![payload_byte.wrapping_add(((i + 1) & 0xff) as u8); 2424],
                    updated_at_unix: 1_700_000_000 + gen_id,
                })
                .collect();
            let dep_groups: Vec<CachedDepGroupRow> = (0..800usize)
                .map(|i| CachedDepGroupRow {
                    rel_path: format!("app/src/main/java/fixture/p0/C{i:04}.java"),
                    group_kind: "java_pkg".to_string(),
                    group_key: "\0fixture.p0".to_string(),
                    role: "provider".to_string(),
                })
                .collect();
            IrCacheSnapshotV3 {
                meta: base.meta,
                manifests: vec![],
                files,
                file_deps: vec![],
                dep_groups,
                unresolved_waiters: vec![],
            }
        };

        let tmp = tempfile::tempdir().unwrap();
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_close_low_db").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();

        // Populate generation 1 (800 files) so main DB reaches its steady-state page count.
        let mut db1 = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        let snap1 = build_java800_snap("wt_close_low_db", 1, 0);
        let st1 = db1.write_snapshot_v3_with_stats(&snap1, &guard).unwrap();
        assert!(st1.wal_checkpoint_completed());
        drop(db1);
        let db1_len = std::fs::metadata(&layout.ir_cache_file).unwrap().len();

        // 1. Pin an active reader at gen 1 so checkpoint stays blocked and WAL retains frames.
        let pinned_reader = Connection::open_with_flags(
            &layout.ir_cache_file,
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        pinned_reader.execute_batch("BEGIN; SELECT last_generation_id FROM cache_meta WHERE id=1;").unwrap();

        // 2. Open an idle low-DB-cap handle (max_db_bytes = db1_len) while logical DB still fits db1_len.
        let tight_limits = IrCacheLimits {
            max_db_bytes: db1_len,
            max_wal_bytes: 2 * 1024 * 1024,
            ..IrCacheLimits::default()
        };
        let idle_low_db = IrCacheDb::open_existing(&layout, tight_limits, &guard)
            .unwrap()
            .unwrap();
        let vfs_name = idle_low_db.quota_vfs.as_ref().unwrap().vfs_name_cstring();

        // 3. A high-DB-cap writer commits gen 2 into WAL (pinned_reader blocks backfill).
        let mut high_writer = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
            .unwrap()
            .unwrap();
        let mut snap2 = build_java800_snap("wt_close_low_db", 2, 1);
        for f in snap2.files.iter_mut().take(64) {
            f.parsed_payload = vec![0x7Au8; 10_240];
            f.resolved_payload = vec![0x5Au8; 10_240];
        }
        let st2 = high_writer.write_snapshot_v3_with_stats(&snap2, &guard).unwrap();
        assert_eq!(st2.wal_checkpoint_busy, 1);
        assert!(!st2.wal_checkpoint_completed());
        // Drop high_writer and pinned_reader BEFORE idle_low_db so idle_low_db is the last
        // handle to close -> SQLite's close-time WAL backfill runs under tight_limits.max_db_bytes!
        drop(high_writer);
        drop(pinned_reader);
        drop(idle_low_db);
        assert!(!quota_vfs::is_vfs_registered(&vfs_name));

        // Main DB must never exceed tight max_db_bytes; WAL stays intact; reopening recovers gen 2 + passes integrity_check.
        let db_after_close = std::fs::metadata(&layout.ir_cache_file).unwrap().len();
        assert!(db_after_close <= db1_len);
        let reopened = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        let ic: String = reopened
            .conn
            .as_ref()
            .unwrap()
            .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ic, "ok");
        let loaded = reopened.load_snapshot_v3().unwrap().unwrap();
        assert_eq!(loaded.meta.legacy.last_generation_id, 2);
        assert_eq!(loaded.files.len(), 800);
    }

    #[test]
    fn s4_obs_b_visit_snapshot_v3_with_admission_denies_before_blob_visit() {
        use super::*;
        let dir = tempfile::tempdir().unwrap();
        let layout = GraphWorktreeLayout::new(dir.path(), "wt_obs_b").unwrap();
        layout.ensure_dirs().unwrap();
        let mut lock = WorktreeCacheBuildLock::open(&layout).unwrap();
        let guard = lock.acquire().unwrap();
        let mut db = IrCacheDb::open_or_create(&layout, IrCacheLimits::default(), &guard).unwrap();
        let mut snap = make_valid_v2_snapshot("wt_obs_b", 1);
        snap.files.push(CachedFileRow {
            rel_path: "a.java".to_string(),
            partition: "java".to_string(),
            content_blake3: "11".repeat(32),
            body_fp: "22".repeat(32),
            file_resolution_fp: "33".repeat(32),
            resolution_fp: "44".repeat(32),
            resolution_completeness: "complete".to_string(),
            parse_status: "ok".to_string(),
            parse_error_count: 0,
            has_wildcard_import: false,
            parsed_payload_blake3: "55".repeat(32),
            parsed_payload: vec![0xABu8; 65_536],
            resolved_payload_blake3: "66".repeat(32),
            resolved_payload: vec![0xCDu8; 65_536],
            updated_at_unix: 1_700_000_001,
        });
        db.write_snapshot_v2(&snap, &guard).unwrap();
        drop(db);

        let reader = IrCacheDb::open_existing(&layout, IrCacheLimits::default(), &guard)
            .unwrap()
            .unwrap();
        let mut saw_file_row = false;
        let err = reader
            .visit_snapshot_v3_with_admission(
                |resource, bytes| {
                    if resource == "verified-cache-row" && bytes > 16_384 {
                        return Err(IrCacheDbError::CapExceeded(format!(
                            "pre-admit rejected {resource}: {bytes}"
                        )));
                    }
                    Ok(())
                },
                |row| {
                    if matches!(row, IrCacheSnapshotV3Row::File(_)) {
                        saw_file_row = true;
                    }
                    Ok(())
                },
            )
            .unwrap_err();
        assert!(matches!(err, IrCacheDbError::CapExceeded(_)));
        assert!(!saw_file_row);
    }
}
