#[cfg(not(unix))]
use crate::graph_store::ensure_strict_private_dir;
#[cfg(unix)]
use crate::graph_store::ensure_strict_private_dir_fd;
use crate::StorageError;
use fd_lock::RwLock;
use std::collections::HashMap;
#[cfg(unix)]
use std::ffi::{CString, OsStr, OsString};
use std::fs::{File, OpenOptions};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
#[cfg(not(unix))]
use std::path::PathBuf;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

#[cfg(unix)]
type ProcessLockKey = (u64, u64, OsString);
#[cfg(not(unix))]
type ProcessLockKey = PathBuf;

static PROCESS_LOCK_TABLE: LazyLock<Mutex<HashMap<ProcessLockKey, Arc<Mutex<()>>>>> =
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
    #[cfg(unix)]
    pub(crate) fn open_in_dir(
        parent_fd: RawFd,
        expected_parent_dev_ino: (u64, u64),
        file_name: &OsStr,
        enforce_strict_lock_meta: bool,
        max_bytes: Option<u64>,
    ) -> Result<(WorktreeBuildLockHandle, (u64, u64)), StorageError> {
        if file_name.is_empty() || file_name == "." || file_name == ".." {
            return Err(StorageError::UnsafePath(
                "invalid build.lock file name".to_string(),
            ));
        }
        let name_bytes = file_name.as_bytes();
        if name_bytes.contains(&b'/') || name_bytes.contains(&b'\\') || name_bytes.contains(&0) {
            return Err(StorageError::UnsafePath(
                "build.lock file name contains path separator or NUL".to_string(),
            ));
        }

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(parent_fd, &mut st) } != 0 {
            return Err(StorageError::Io(std::io::Error::last_os_error()));
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err(StorageError::UnsafePath(
                "lock parent descriptor is not a directory".to_string(),
            ));
        }
        let uid = unsafe { libc::geteuid() };
        if st.st_uid != uid || (st.st_mode & 0o077) != 0 {
            return Err(StorageError::UnsafePath(
                "lock parent directory has unsafe ownership or permissions".to_string(),
            ));
        }
        #[allow(clippy::unnecessary_cast)]
        if (st.st_dev as u64, st.st_ino as u64) != expected_parent_dev_ino {
            return Err(StorageError::UnsafePath(
                "lock parent descriptor dev/ino mismatch".to_string(),
            ));
        }

        let name_c = CString::new(name_bytes)
            .map_err(|_| StorageError::UnsafePath("build.lock name contains NUL".to_string()))?;
        let raw_fd = unsafe {
            libc::openat(
                parent_fd,
                name_c.as_ptr(),
                libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP)
                || err.raw_os_error() == Some(libc::ENOTDIR)
            {
                return Err(StorageError::UnsafePath(format!(
                    "build.lock '{}' is a symlink or non-regular path",
                    file_name.to_string_lossy()
                )));
            }
            return Err(StorageError::Io(err));
        }
        let file = unsafe { File::from_raw_fd(raw_fd) };
        let meta = file.metadata()?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(StorageError::UnsafePath(format!(
                "build.lock '{}' is not a regular file",
                file_name.to_string_lossy()
            )));
        }
        if enforce_strict_lock_meta {
            if meta.uid() != uid {
                return Err(StorageError::UnsafePath(format!(
                    "build.lock '{}' is not owned by current user",
                    file_name.to_string_lossy()
                )));
            }
            if (meta.mode() & 0o077) != 0 {
                return Err(StorageError::UnsafePath(format!(
                    "build.lock '{}' has unsafe permissions {:o}",
                    file_name.to_string_lossy(),
                    meta.mode()
                )));
            }
            if meta.nlink() != 1 {
                return Err(StorageError::UnsafePath(format!(
                    "build.lock '{}' has unexpected link count {}",
                    file_name.to_string_lossy(),
                    meta.nlink()
                )));
            }
            if let Some(limit) = max_bytes {
                if meta.len() > limit {
                    return Err(StorageError::InvalidInput(format!(
                        "build.lock '{}' exceeds max size {} bytes ({})",
                        file_name.to_string_lossy(),
                        limit,
                        meta.len()
                    )));
                }
            }
        }

        let key = (
            expected_parent_dev_ino.0,
            expected_parent_dev_ino.1,
            file_name.to_os_string(),
        );
        let process_mutex = {
            let mut map = PROCESS_LOCK_TABLE
                .lock()
                .map_err(|_| StorageError::InvalidInput("process lock table poisoned".to_string()))?;
            map.entry(key)
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };

        Ok((
            WorktreeBuildLockHandle {
                process_mutex,
                os_lock: RwLock::new(file),
            },
            (meta.dev(), meta.ino()),
        ))
    }

    pub fn open(lock_path: &Path) -> Result<WorktreeBuildLockHandle, StorageError> {
        let parent = lock_path.parent().ok_or_else(|| {
            StorageError::InvalidInput("build.lock path has no parent directory".to_string())
        })?;
        let file_name = lock_path.file_name().ok_or_else(|| {
            StorageError::InvalidInput("build.lock path has no file name".to_string())
        })?;

        #[cfg(unix)]
        {
            let (parent_fd, p_dev, p_ino) = ensure_strict_private_dir_fd(parent)?;
            let (handle, _) =
                Self::open_in_dir(parent_fd.as_raw_fd(), (p_dev, p_ino), file_name, false, None)?;
            Ok(handle)
        }

        #[cfg(not(unix))]
        {
            ensure_strict_private_dir(parent)?;
            let canon_parent = std::fs::canonicalize(parent)?;
            let canon_lock_path = canon_parent.join(file_name);

            let process_mutex = {
                let mut map = PROCESS_LOCK_TABLE.lock().map_err(|_| {
                    StorageError::InvalidInput("process lock table poisoned".to_string())
                })?;
                map.entry(canon_lock_path)
                    .or_insert_with(|| Arc::new(Mutex::new(())))
                    .clone()
            };

            let mut opts = OpenOptions::new();
            opts.create(true).read(true).write(true).truncate(false);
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
}

impl WorktreeBuildLockHandle {
    #[cfg(test)]
    pub(crate) fn process_mutex_ptr(&self) -> usize {
        Arc::as_ptr(&self.process_mutex) as usize
    }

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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::graph_store::GraphWorktreeLayout;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[test]
    fn process_mutex_identity_matches_across_aliases_and_open_in_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_lock_id").unwrap();
        let anchored = layout.ensure_dirs_anchored().unwrap();

        let h_raw = WorktreeBuildLock::open(&layout.lock_file).unwrap();
        let (h_dir, _) = WorktreeBuildLock::open_in_dir(
            anchored.worktree_handle().as_raw_fd(),
            anchored.dev_ino(),
            OsStr::new("build.lock"),
            false,
            None,
        )
        .unwrap();
        assert_eq!(h_raw.process_mutex_ptr(), h_dir.process_mutex_ptr());

        // Also verify /var vs /private/var alias on macOS when tmp is under /var/folders
        if let Ok(canon) = std::fs::canonicalize(&layout.worktree_dir) {
            let h_canon = WorktreeBuildLock::open(&canon.join("build.lock")).unwrap();
            assert_eq!(h_raw.process_mutex_ptr(), h_canon.process_mutex_ptr());
        }
    }

    #[test]
    fn mixed_entry_same_process_serialization() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_lock_ser").unwrap();
        let anchored = layout.ensure_dirs_anchored().unwrap();

        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));

        let mut h1 = WorktreeBuildLock::open(&layout.lock_file).unwrap();
        let mut h2 = WorktreeBuildLock::open_in_dir(
            anchored.worktree_handle().as_raw_fd(),
            anchored.dev_ino(),
            OsStr::new("build.lock"),
            true,
            Some(1024 * 1024),
        )
        .unwrap()
        .0;

        std::thread::scope(|s| {
            let a1 = active.clone();
            let m1 = max_active.clone();
            s.spawn(move || {
                for _ in 0..4 {
                    let _g = h1.acquire().unwrap();
                    let cur = a1.fetch_add(1, Ordering::SeqCst) + 1;
                    m1.fetch_max(cur, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(5));
                    a1.fetch_sub(1, Ordering::SeqCst);
                }
            });
            let a2 = active.clone();
            let m2 = max_active.clone();
            s.spawn(move || {
                for _ in 0..4 {
                    let _g = h2.acquire().unwrap();
                    let cur = a2.fetch_add(1, Ordering::SeqCst) + 1;
                    m2.fetch_max(cur, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(5));
                    a2.fetch_sub(1, Ordering::SeqCst);
                }
            });
        });

        assert_eq!(max_active.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn rejects_symlink_and_non_regular_lock_file() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_lock_sym").unwrap();
        layout.ensure_dirs().unwrap();
        let target = tmp.path().join("real_target");
        std::fs::write(&target, b"").unwrap();
        symlink(&target, &layout.lock_file).unwrap();

        let err = WorktreeBuildLock::open(&layout.lock_file).err().unwrap();
        assert!(matches!(err, StorageError::UnsafePath(_)));
    }
}
