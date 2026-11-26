use crate::graph_store::ensure_strict_private_dir;
use crate::StorageError;
use fd_lock::RwLock;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

static PROCESS_LOCK_TABLE: LazyLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Cross-platform advisory file lock using `fd-lock` (replaces Unix-only `fcntl.flock`).
pub struct AdvisoryFileLock {
    lock: RwLock<File>,
}

impl AdvisoryFileLock {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent() {
            jev_core::paths::ensure_private_dir(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)?;
        Ok(Self {
            lock: RwLock::new(file),
        })
    }

    pub fn write_lock(&mut self) -> Result<fd_lock::RwLockWriteGuard<'_, File>, StorageError> {
        Ok(self.lock.write()?)
    }

    pub fn try_write_lock(&mut self) -> Result<fd_lock::RwLockWriteGuard<'_, File>, StorageError> {
        Ok(self.lock.try_write()?)
    }
}

/// Per-worktree Single-Builder `build.lock` combining process-local mutex serialization
/// with OS-level `fd-lock` (`O_NOFOLLOW | O_CLOEXEC`, `0600` creation, stable inode).
pub struct WorktreeBuildLock;

pub struct WorktreeBuildLockHandle {
    process_mutex: Arc<Mutex<()>>,
    os_lock: RwLock<File>,
}

pub struct WorktreeBuildGuard<'a> {
    _os_guard: fd_lock::RwLockWriteGuard<'a, File>,
    _process_guard: MutexGuard<'a, ()>,
}

impl WorktreeBuildLock {
    pub fn open(lock_path: &Path) -> Result<WorktreeBuildLockHandle, StorageError> {
        let parent = lock_path.parent().ok_or_else(|| {
            StorageError::InvalidInput("build.lock path has no parent directory".to_string())
        })?;
        ensure_strict_private_dir(parent)?;
        let canon_parent = std::fs::canonicalize(parent)?;
        let file_name = lock_path.file_name().ok_or_else(|| {
            StorageError::InvalidInput("build.lock path has no file name".to_string())
        })?;
        let canon_lock_path = canon_parent.join(file_name);

        let process_mutex = {
            let mut map = PROCESS_LOCK_TABLE
                .lock()
                .map_err(|_| StorageError::InvalidInput("process lock table poisoned".to_string()))?;
            map.entry(canon_lock_path)
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };

        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }

        let file = opts.open(lock_path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(StorageError::UnsafePath(format!(
                "build.lock at {} is not a regular file",
                lock_path.display()
            )));
        }

        Ok(WorktreeBuildLockHandle {
            process_mutex,
            os_lock: RwLock::new(file),
        })
    }
}

impl WorktreeBuildLockHandle {
    pub fn acquire(&mut self) -> Result<WorktreeBuildGuard<'_>, StorageError> {
        let process_guard = self
            .process_mutex
            .lock()
            .map_err(|_| StorageError::InvalidInput("worktree mutex poisoned".to_string()))?;
        let os_guard = self.os_lock.write()?;
        Ok(WorktreeBuildGuard {
            _os_guard: os_guard,
            _process_guard: process_guard,
        })
    }
}
