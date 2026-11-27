pub mod cache_db;
pub mod graph_store;
pub mod ir_cache_db;
pub mod locks;
pub mod state_db;

pub use cache_db::{CacheDb, TelemetrySummary};
pub use graph_store::{
    cleanup_stale_tmp_under_lock, commit_manifest_tmp, confirm_dir_sync, create_private_tmp_file,
    ensure_strict_private_dir, finalize_readonly_file, gc_old_generations,
    gc_old_generations_with_unlink, max_on_disk_generation_including_tmp,
    open_nofollow_regular_readonly, prepare_manifest_tmp, sync_dir, validate_snapshot_rel_path,
    DurabilityStatus, GcReport, GraphManifest, GraphWorktreeLayout, PreparedManifestTmp,
    WorktreeDirHandle, MAX_MANIFEST_BYTES,
};
pub use ir_cache_db::{
    compute_grammar_epochs_blake3, encode_canonical_grammar_epochs, ir_cache_exists_nofollow,
    parse_canonical_grammar_epochs, CachedFileRow, CachedManifestRow, IrCacheDb, IrCacheDbError,
    IrCacheLimits, IrCacheMetaRow, IrCacheMetaV2, IrCacheResetOutcome, IrCacheSnapshotData,
    IrCacheSnapshotV2, WorktreeCacheBuildGuard, WorktreeCacheBuildLock, IR_CACHE_BUSY_TIMEOUT_MS,
    IR_CACHE_SCHEMA_VERSION, MAX_BLOB_BYTES, MAX_CACHED_FILES, MAX_CACHED_MANIFESTS,
    MAX_FILE_DEPS, MAX_IR_CACHE_DB_BYTES, MAX_IR_CACHE_SHM_BYTES, MAX_IR_CACHE_WAL_BYTES,
    MAX_TOTAL_HYDRATED_BYTES, MAX_UNRESOLVED_WAITERS,
};
pub use locks::{AdvisoryFileLock, WorktreeBuildGuard, WorktreeBuildLock, WorktreeBuildLockHandle};
pub use state_db::StateDb;

use jev_core::paths::{ensure_private_dir, ResolvedPaths};
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Resolved 3-tier OS paths (Config / Durable Data / Rebuildable Cache).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoragePaths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub state_db_file: PathBuf,
    pub cache_db_file: PathBuf,
    pub backups_dir: PathBuf,
    pub migrations_dir: PathBuf,
    pub graphs_dir: PathBuf,
}

impl StoragePaths {
    pub fn resolve(workspace: Option<&Path>) -> Self {
        let r = ResolvedPaths::resolve(workspace);
        Self {
            config_dir: r.config_dir,
            data_dir: r.data_dir,
            cache_dir: r.cache_dir,
            state_db_file: r.state_db_file,
            cache_db_file: r.cache_db_file,
            backups_dir: r.backups_dir,
            migrations_dir: r.migrations_dir,
            graphs_dir: r.graphs_dir,
        }
    }
}

/// SQLite durability classification per ADR-002.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurabilityPolicy {
    DurableFull,
    CacheNormal,
    BestEffortEphemeral,
}

/// Explicit lock-wait budget per workload class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockWaitBudget {
    SilentHookMs(u64),
    RecallMs(u64),
    ExplicitWriteMs(u64),
}

impl LockWaitBudget {
    pub const DEFAULT_SILENT_HOOK: Self = Self::SilentHookMs(25);
    pub const DEFAULT_RECALL: Self = Self::RecallMs(100);
    pub const DEFAULT_EXPLICIT_WRITE: Self = Self::ExplicitWriteMs(3000);

    pub fn millis(self) -> u64 {
        match self {
            Self::SilentHookMs(ms) | Self::RecallMs(ms) | Self::ExplicitWriteMs(ms) => ms,
        }
    }
}

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("SQLite lock wait budget exceeded ({budget_ms} ms): {message}")]
    BusyTimeout { budget_ms: u64, message: String },
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("path error: {0}")]
    Path(#[from] jev_core::paths::PathError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsafe path: {0}")]
    UnsafePath(String),
    #[error("invalid storage input: {0}")]
    InvalidInput(String),
    #[error("unsupported platform for fail-closed graph storage: {0}")]
    UnsupportedPlatform(String),
}

impl StorageError {
    pub fn is_busy(&self) -> bool {
        matches!(self, Self::BusyTimeout { .. })
    }

    pub fn map_sqlite(err: rusqlite::Error, budget_ms: u64) -> Self {
        match &err {
            rusqlite::Error::SqliteFailure(ffi, _)
                if ffi.code == rusqlite::ErrorCode::DatabaseBusy
                    || ffi.code == rusqlite::ErrorCode::DatabaseLocked =>
            {
                Self::BusyTimeout {
                    budget_ms,
                    message: err.to_string(),
                }
            }
            _ => Self::Sqlite(err),
        }
    }
}

/// Manages split `state.sqlite` (Durable) and `cache.sqlite` (Rebuildable) databases.
#[derive(Debug, Clone)]
pub struct StorageManager {
    pub paths: StoragePaths,
}

impl StorageManager {
    pub fn new(workspace: Option<&Path>) -> Self {
        Self {
            paths: StoragePaths::resolve(workspace),
        }
    }

    pub fn from_paths(paths: StoragePaths) -> Self {
        Self { paths }
    }

    pub fn open_state_db(&self, budget: LockWaitBudget) -> Result<StateDb, StorageError> {
        ensure_private_dir(&self.paths.data_dir)?;
        StateDb::open(&self.paths.state_db_file, budget)
    }

    pub fn open_cache_db(&self, budget: LockWaitBudget) -> Result<CacheDb, StorageError> {
        ensure_private_dir(&self.paths.cache_dir)?;
        CacheDb::open(&self.paths.cache_db_file, budget)
    }
}
