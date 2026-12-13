pub mod cache_db;
pub mod graph_store;
pub mod ir_cache_db;
pub mod locks;
pub mod output_sink;
pub mod state_db;

pub use cache_db::{
    compute_locate_payload_blake3, CacheDb, LocateArtifactError, LocateArtifactRecord,
    StoreArtifactOutcome, TelemetrySummary, LOCATE_ARTIFACT_TTL_SECS, MAX_LOCATE_ARTIFACT_BYTES,
    MAX_LOCATE_ARTIFACT_ROWS, MAX_LOCATE_CACHE_TOTAL_BYTES,
};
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
    parse_canonical_grammar_epochs, CachedDepGroupRow, CachedFileRow, CachedManifestRow,
    IrCacheConnectionPragmas, IrCacheDb, IrCacheDbError, IrCacheDeltaWriteStats, IrCacheLimits,
    IrCacheMetaRow, IrCacheMetaV2, IrCacheResetOutcome, IrCacheSnapshotData, IrCacheSnapshotV2,
    IrCacheSnapshotV3, IrCacheSnapshotV3Counts, IrCacheSnapshotV3Row, WorktreeCacheBuildGuard,
    WorktreeCacheBuildLock, IR_CACHE_BUSY_TIMEOUT_MS, IR_CACHE_SCHEMA_VERSION, MAX_BLOB_BYTES,
    MAX_CACHED_FILES, MAX_CACHED_MANIFESTS, MAX_FILE_DEPS, MAX_IR_CACHE_DB_BYTES,
    MAX_IR_CACHE_SHM_BYTES, MAX_IR_CACHE_WAL_BYTES, MAX_TOTAL_HYDRATED_BYTES,
    MAX_UNRESOLVED_WAITERS,
};
pub use locks::{AdvisoryFileLock, WorktreeBuildGuard, WorktreeBuildLock, WorktreeBuildLockHandle};
pub use state_db::{
    MigrationPreviewSnapshot, MigrationPreviewState, QueryWorkError, ReadOnlyAccessMode,
    ReadOnlyStateDb, ReadOnlyStateOpen, ReadOnlyUnavailableReason, SqliteQueryWorkGuard, StateDb,
};

use priornoesis_core::paths::{ensure_private_dir, ResolvedPaths};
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
    Path(#[from] priornoesis_core::paths::PathError),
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

    pub fn open_state_db_readonly(&self, budget: LockWaitBudget) -> ReadOnlyStateOpen {
        StateDb::open_readonly(&self.paths.state_db_file, budget)
    }

    pub fn open_state_db_coordinated_wal_readonly(&self, budget: LockWaitBudget) -> ReadOnlyStateOpen {
        StateDb::open_coordinated_wal_reader(&self.paths.state_db_file, budget)
    }

    pub fn open_state_db_for_budget_ledger(
        &self,
        budget: LockWaitBudget,
    ) -> Result<StateDb, StorageError> {
        StateDb::open_for_budget_ledger(&self.paths.state_db_file, budget)
    }

    pub fn inspect_state_db_for_migration_preview(
        &self,
        budget: LockWaitBudget,
    ) -> MigrationPreviewState {
        StateDb::inspect_migration_preview_readonly(&self.paths.state_db_file, budget)
    }

    pub fn open_cache_db(&self, budget: LockWaitBudget) -> Result<CacheDb, StorageError> {
        ensure_private_dir(&self.paths.cache_dir)?;
        CacheDb::open(&self.paths.cache_db_file, budget)
    }
}

/// Open a normalized repository-relative regular file strictly contained inside `repo_root`,
/// traversing every intermediate directory and the leaf with `O_NOFOLLOW` so neither parent
/// symlinks nor leaf symlinks/special files can escape containment.
pub fn open_contained_regular_file_nofollow(
    repo_root: &Path,
    rel_path: &str,
) -> Result<std::fs::File, StorageError> {
    if rel_path.is_empty()
        || rel_path.contains('\0')
        || rel_path.contains('\\')
        || rel_path.starts_with('/')
        || rel_path.ends_with('/')
        || rel_path.contains("//")
    {
        return Err(StorageError::UnsafePath(format!(
            "invalid relative path '{rel_path}'"
        )));
    }
    let segments: Vec<&str> = rel_path.split('/').collect();
    if segments
        .iter()
        .any(|s| s.is_empty() || *s == "." || *s == "..")
    {
        return Err(StorageError::UnsafePath(format!(
            "invalid path segment in '{rel_path}'"
        )));
    }

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

        #[cfg(target_os = "macos")]
        const DIR_TRAVERSE_FLAGS: libc::c_int =
            libc::O_SEARCH | libc::O_DIRECTORY | libc::O_CLOEXEC;
        #[cfg(target_os = "linux")]
        const DIR_TRAVERSE_FLAGS: libc::c_int = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        const DIR_TRAVERSE_FLAGS: libc::c_int =
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;

        let abs_root = if repo_root.is_absolute() {
            repo_root.to_path_buf()
        } else {
            std::env::current_dir()?.join(repo_root)
        };
        let slash = CString::new("/").expect("static slash");
        let root_raw = unsafe { libc::open(slash.as_ptr(), DIR_TRAVERSE_FLAGS) };
        if root_raw < 0 {
            return Err(StorageError::Io(std::io::Error::last_os_error()));
        }
        let mut cur_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };
        let mut depth = 0usize;
        for comp in abs_root.components() {
            match comp {
                std::path::Component::RootDir | std::path::Component::CurDir => {}
                std::path::Component::ParentDir | std::path::Component::Prefix(_) => {
                    return Err(StorageError::UnsafePath(format!(
                        "repo_root '{}' contains unsupported component",
                        repo_root.display()
                    )));
                }
                std::path::Component::Normal(seg) => {
                    let seg_c = CString::new(seg.as_bytes()).map_err(|_| {
                        StorageError::UnsafePath(repo_root.display().to_string())
                    })?;
                    let next_raw = unsafe {
                        libc::openat(
                            cur_fd.as_raw_fd(),
                            seg_c.as_ptr(),
                            DIR_TRAVERSE_FLAGS | libc::O_NOFOLLOW,
                        )
                    };
                    if next_raw >= 0 {
                        cur_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
                        depth += 1;
                        continue;
                    }
                    let err = std::io::Error::last_os_error();
                    let is_macos_alias = cfg!(target_os = "macos")
                        && depth == 0
                        && matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR))
                        && matches!(seg.to_str(), Some("var" | "tmp" | "etc"));
                    if is_macos_alias {
                        let priv_c = CString::new("private").expect("static private");
                        let priv_raw = unsafe {
                            libc::openat(
                                cur_fd.as_raw_fd(),
                                priv_c.as_ptr(),
                                DIR_TRAVERSE_FLAGS | libc::O_NOFOLLOW,
                            )
                        };
                        if priv_raw < 0 {
                            return Err(StorageError::Io(std::io::Error::last_os_error()));
                        }
                        let priv_fd = unsafe { OwnedFd::from_raw_fd(priv_raw) };
                        let target_raw = unsafe {
                            libc::openat(
                                priv_fd.as_raw_fd(),
                                seg_c.as_ptr(),
                                DIR_TRAVERSE_FLAGS | libc::O_NOFOLLOW,
                            )
                        };
                        if target_raw < 0 {
                            return Err(StorageError::Io(std::io::Error::last_os_error()));
                        }
                        cur_fd = unsafe { OwnedFd::from_raw_fd(target_raw) };
                        depth += 1;
                        continue;
                    }
                    if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
                        return Err(StorageError::UnsafePath(format!(
                            "repo_root '{}' traverses symlink or non-directory",
                            repo_root.display()
                        )));
                    }
                    return Err(StorageError::Io(err));
                }
            }
        }

        // Strict componentwise traversal inside repo_root: ZERO symlink tolerance.
        for dir_seg in &segments[..segments.len() - 1] {
            let seg_c = CString::new(dir_seg.as_bytes())
                .map_err(|_| StorageError::UnsafePath(rel_path.to_string()))?;
            let next_raw = unsafe {
                libc::openat(
                    cur_fd.as_raw_fd(),
                    seg_c.as_ptr(),
                    DIR_TRAVERSE_FLAGS | libc::O_NOFOLLOW,
                )
            };
            if next_raw < 0 {
                let err = std::io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
                    return Err(StorageError::UnsafePath(format!(
                        "relative path '{}' traverses symlink or non-directory component '{}'",
                        rel_path, dir_seg
                    )));
                }
                return Err(StorageError::Io(err));
            }
            cur_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
        }

        let leaf_c = CString::new(segments[segments.len() - 1].as_bytes())
            .map_err(|_| StorageError::UnsafePath(rel_path.to_string()))?;
        let leaf_raw = unsafe {
            libc::openat(
                cur_fd.as_raw_fd(),
                leaf_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if leaf_raw < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(StorageError::UnsafePath(format!(
                    "leaf path '{rel_path}' is a symlink"
                )));
            }
            return Err(StorageError::Io(err));
        }
        let leaf_fd = unsafe { OwnedFd::from_raw_fd(leaf_raw) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(leaf_fd.as_raw_fd(), &mut st) } != 0 {
            return Err(StorageError::Io(std::io::Error::last_os_error()));
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(StorageError::UnsafePath(format!(
                "path '{rel_path}' is not a regular file"
            )));
        }
        Ok(std::fs::File::from(leaf_fd))
    }

    #[cfg(not(unix))]
    {
        let _ = repo_root;
        Err(StorageError::UnsupportedPlatform(
            "contained O_NOFOLLOW source reads require Unix".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use tempfile::TempDir;

    #[test]
    fn l4_final04_contained_repo_open_rejects_parent_and_leaf_symlink_escape() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(repo.join("src/nested")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let good_file = repo.join("src/nested/ok.py");
        std::fs::write(&good_file, b"def ok(): return 1\n").unwrap();

        let secret = outside.join("secret.py");
        std::fs::write(&secret, b"SECRET=1\n").unwrap();

        // Normal regular file inside repo succeeds
        let mut f = open_contained_regular_file_nofollow(&repo, "src/nested/ok.py").unwrap();
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"def ok(): return 1\n");

        #[cfg(unix)]
        {
            // Parent symlink dir escape even when leaf is regular file
            std::os::unix::fs::symlink(&outside, repo.join("src/linkdir")).unwrap();
            let parent_err = open_contained_regular_file_nofollow(&repo, "src/linkdir/secret.py")
                .unwrap_err();
            assert!(
                matches!(parent_err, StorageError::UnsafePath(_)),
                "got {parent_err:?}"
            );

            // Leaf symlink escape
            std::os::unix::fs::symlink(&secret, repo.join("src/leaf_link.py")).unwrap();
            let leaf_err =
                open_contained_regular_file_nofollow(&repo, "src/leaf_link.py").unwrap_err();
            assert!(matches!(leaf_err, StorageError::UnsafePath(_)));
        }

        assert!(matches!(
            open_contained_regular_file_nofollow(&repo, "../outside/secret.py"),
            Err(StorageError::UnsafePath(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn r3_contained_open_traverses_search_only_ancestor_while_preserving_nofollow() {
        use std::os::unix::fs::PermissionsExt;

        struct ChmodRestore(PathBuf);
        impl Drop for ChmodRestore {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
            }
        }

        let tmp = TempDir::new().unwrap();
        let xonly = tmp.path().join("xonly");
        let repo = xonly.join("repo");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(repo.join("src/ok.py"), b"def ok(): return 7\n").unwrap();
        std::fs::write(outside.join("secret.py"), b"TOP_SECRET=1\n").unwrap();

        let _restore = ChmodRestore(xonly.clone());
        std::fs::set_permissions(&xonly, std::fs::Permissions::from_mode(0o111)).unwrap();

        if unsafe { libc::geteuid() } != 0 {
            assert!(
                std::fs::read_dir(&xonly).is_err(),
                "0111 ancestor directory must deny listing to non-root user"
            );
        }

        let mut f = open_contained_regular_file_nofollow(&repo, "src/ok.py").unwrap();
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"def ok(): return 7\n");

        // 1. Ancestor symlink in repo_root itself still fails with UnsafePath.
        let sym_xonly = tmp.path().join("sym_xonly");
        std::os::unix::fs::symlink(&xonly, &sym_xonly).unwrap();
        assert!(matches!(
            open_contained_regular_file_nofollow(&sym_xonly.join("repo"), "src/ok.py"),
            Err(StorageError::UnsafePath(_))
        ));

        // 2. Parent symlink directory inside repo still fails with UnsafePath.
        std::os::unix::fs::symlink(&outside, repo.join("src/linkdir")).unwrap();
        assert!(matches!(
            open_contained_regular_file_nofollow(&repo, "src/linkdir/secret.py"),
            Err(StorageError::UnsafePath(_))
        ));

        // 3. Leaf symlink inside repo still fails with UnsafePath.
        std::os::unix::fs::symlink(outside.join("secret.py"), repo.join("src/leaf_link.py"))
            .unwrap();
        assert!(matches!(
            open_contained_regular_file_nofollow(&repo, "src/leaf_link.py"),
            Err(StorageError::UnsafePath(_))
        ));

        // 4. Parent traversal fails with UnsafePath.
        assert!(matches!(
            open_contained_regular_file_nofollow(&repo, "../outside/secret.py"),
            Err(StorageError::UnsafePath(_))
        ));

        // 5. Directory passed as leaf fails cleanly (Io/EISDIR or UnsafePath) without opening.
        assert!(matches!(
            open_contained_regular_file_nofollow(&repo, "src"),
            Err(StorageError::UnsafePath(_) | StorageError::Io(_))
        ));
    }
}
