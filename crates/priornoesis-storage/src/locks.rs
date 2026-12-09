#[cfg(not(unix))]
use crate::graph_store::ensure_strict_private_dir;
#[cfg(unix)]
use crate::graph_store::ensure_strict_private_dir_fd;
use crate::StorageError;
use fd_lock::RwLock;
use std::collections::HashMap;
#[cfg(unix)]
use std::ffi::{CStr, CString, OsStr, OsString};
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
            priornoesis_core::paths::ensure_private_dir(parent)?;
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

#[cfg(unix)]
const MAX_OPENAT_ENOENT_RECOVERY_ATTEMPTS: usize = 4;

#[cfg(unix)]
trait LockOpenOps {
    fn fstat_parent(&mut self, parent_fd: RawFd) -> Result<libc::stat, std::io::Error>;
    fn fstatat_entry(&mut self, parent_fd: RawFd, name_c: &CStr)
        -> Result<libc::stat, std::io::Error>;
    fn openat_lock(
        &mut self,
        parent_fd: RawFd,
        name_c: &CStr,
        flags: libc::c_int,
        mode: libc::c_uint,
    ) -> Result<RawFd, std::io::Error>;
}

#[cfg(unix)]
struct RealLockOpenOps;

#[cfg(unix)]
impl LockOpenOps for RealLockOpenOps {
    fn fstat_parent(&mut self, parent_fd: RawFd) -> Result<libc::stat, std::io::Error> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(parent_fd, &mut st) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(st)
    }

    fn fstatat_entry(
        &mut self,
        parent_fd: RawFd,
        name_c: &CStr,
    ) -> Result<libc::stat, std::io::Error> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                parent_fd,
                name_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok(st)
    }

    fn openat_lock(
        &mut self,
        parent_fd: RawFd,
        name_c: &CStr,
        flags: libc::c_int,
        mode: libc::c_uint,
    ) -> Result<RawFd, std::io::Error> {
        let raw_fd = if (flags & libc::O_CREAT) != 0 {
            unsafe { libc::openat(parent_fd, name_c.as_ptr(), flags, mode) }
        } else {
            unsafe { libc::openat(parent_fd, name_c.as_ptr(), flags) }
        };
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(raw_fd)
    }
}

#[cfg(unix)]
fn validate_lock_parent_fd<O: LockOpenOps>(
    parent_fd: RawFd,
    expected_parent_dev_ino: (u64, u64),
    uid: libc::uid_t,
    ops: &mut O,
) -> Result<libc::stat, StorageError> {
    let st = ops.fstat_parent(parent_fd).map_err(StorageError::Io)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(StorageError::UnsafePath(
            "lock parent descriptor is not a directory".to_string(),
        ));
    }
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
    Ok(st)
}

#[cfg(unix)]
fn check_strict_stat_metadata(
    file_name: &OsStr,
    uid: libc::uid_t,
    entry_uid: u32,
    entry_mode: u32,
    entry_nlink: u64,
    entry_size: i64,
    max_bytes: Option<u64>,
) -> Result<(), StorageError> {
    if entry_uid != uid {
        return Err(StorageError::UnsafePath(format!(
            "build.lock '{}' is not owned by current user",
            file_name.to_string_lossy()
        )));
    }
    if (entry_mode & 0o077) != 0 {
        return Err(StorageError::UnsafePath(format!(
            "build.lock '{}' has unsafe permissions {:o}",
            file_name.to_string_lossy(),
            entry_mode
        )));
    }
    if entry_nlink != 1 {
        return Err(StorageError::UnsafePath(format!(
            "build.lock '{}' has unexpected link count {}",
            file_name.to_string_lossy(),
            entry_nlink
        )));
    }
    if let Some(limit) = max_bytes {
        let size_u64 = u64::try_from(entry_size).map_err(|_| {
            StorageError::InvalidInput(format!(
                "build.lock '{}' has negative size {}",
                file_name.to_string_lossy(),
                entry_size
            ))
        })?;
        if size_u64 > limit {
            return Err(StorageError::InvalidInput(format!(
                "build.lock '{}' exceeds max size {} bytes ({})",
                file_name.to_string_lossy(),
                limit,
                size_u64
            )));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn map_openat_non_enoent(file_name: &OsStr, err: std::io::Error) -> StorageError {
    if err.raw_os_error() == Some(libc::ELOOP) || err.raw_os_error() == Some(libc::ENOTDIR) {
        StorageError::UnsafePath(format!(
            "build.lock '{}' is a symlink or non-regular path",
            file_name.to_string_lossy()
        ))
    } else {
        StorageError::Io(err)
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn open_lock_fd_in_dir_with_ops<O: LockOpenOps>(
    parent_fd: RawFd,
    expected_parent_dev_ino: (u64, u64),
    file_name: &OsStr,
    name_c: &CStr,
    uid: libc::uid_t,
    enforce_strict_lock_meta: bool,
    max_bytes: Option<u64>,
    ops: &mut O,
) -> Result<RawFd, StorageError> {
    let _ = validate_lock_parent_fd(parent_fd, expected_parent_dev_ino, uid, ops)?;

    let create_flags = libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let existing_flags = libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let create_mode = 0o600 as libc::c_uint;

    let orig_err = match ops.openat_lock(parent_fd, name_c, create_flags, create_mode) {
        Ok(fd) => return Ok(fd),
        Err(e) => e,
    };

    if orig_err.raw_os_error() != Some(libc::ENOENT) {
        return Err(map_openat_non_enoent(file_name, orig_err));
    }

    for _ in 0..MAX_OPENAT_ENOENT_RECOVERY_ATTEMPTS {
        let pst = validate_lock_parent_fd(parent_fd, expected_parent_dev_ino, uid, ops)?;
        if pst.st_nlink == 0 {
            return Err(StorageError::UnsafePath(
                "lock parent directory has been unlinked".to_string(),
            ));
        }

        match ops.fstatat_entry(parent_fd, name_c) {
            Ok(est) => {
                if (est.st_mode & libc::S_IFMT) != libc::S_IFREG {
                    return Err(StorageError::UnsafePath(format!(
                        "build.lock '{}' is not a regular file",
                        file_name.to_string_lossy()
                    )));
                }
                if enforce_strict_lock_meta {
                    #[allow(clippy::unnecessary_cast)]
                    check_strict_stat_metadata(
                        file_name,
                        uid,
                        est.st_uid as u32,
                        est.st_mode as u32,
                        est.st_nlink as u64,
                        est.st_size as i64,
                        max_bytes,
                    )?;
                }
                match ops.openat_lock(parent_fd, name_c, existing_flags, 0) {
                    Ok(fd) => return Ok(fd),
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                    Err(e) => return Err(map_openat_non_enoent(file_name, e)),
                }
            }
            Err(st_err) => {
                if st_err.raw_os_error() != Some(libc::ENOENT) {
                    return Err(map_openat_non_enoent(file_name, st_err));
                }
                match ops.openat_lock(parent_fd, name_c, create_flags, create_mode) {
                    Ok(fd) => return Ok(fd),
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                    Err(e) => return Err(map_openat_non_enoent(file_name, e)),
                }
            }
        }
    }

    Err(StorageError::Io(orig_err))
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
        Self::open_in_dir_with_ops(
            parent_fd,
            expected_parent_dev_ino,
            file_name,
            enforce_strict_lock_meta,
            max_bytes,
            &mut RealLockOpenOps,
        )
    }

    #[cfg(unix)]
    fn open_in_dir_with_ops<O: LockOpenOps>(
        parent_fd: RawFd,
        expected_parent_dev_ino: (u64, u64),
        file_name: &OsStr,
        enforce_strict_lock_meta: bool,
        max_bytes: Option<u64>,
        ops: &mut O,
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

        let uid = unsafe { libc::geteuid() };
        let name_c = CString::new(name_bytes)
            .map_err(|_| StorageError::UnsafePath("build.lock name contains NUL".to_string()))?;
        let raw_fd = open_lock_fd_in_dir_with_ops(
            parent_fd,
            expected_parent_dev_ino,
            file_name,
            &name_c,
            uid,
            enforce_strict_lock_meta,
            max_bytes,
            ops,
        )?;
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

    struct ScriptedLockOpenOps {
        parent_stats: std::collections::VecDeque<Result<libc::stat, std::io::Error>>,
        entry_stats: std::collections::VecDeque<Result<libc::stat, std::io::Error>>,
        open_calls: std::collections::VecDeque<Result<RawFd, std::io::Error>>,
        fstat_parent_count: usize,
        fstatat_entry_count: usize,
        observed_open_flags: Vec<(libc::c_int, libc::c_uint)>,
    }

    impl ScriptedLockOpenOps {
        fn new() -> Self {
            Self {
                parent_stats: std::collections::VecDeque::new(),
                entry_stats: std::collections::VecDeque::new(),
                open_calls: std::collections::VecDeque::new(),
                fstat_parent_count: 0,
                fstatat_entry_count: 0,
                observed_open_flags: Vec::new(),
            }
        }
    }

    impl LockOpenOps for ScriptedLockOpenOps {
        fn fstat_parent(&mut self, _parent_fd: RawFd) -> Result<libc::stat, std::io::Error> {
            self.fstat_parent_count += 1;
            self.parent_stats.pop_front().expect("unexpected fstat_parent")
        }

        fn fstatat_entry(
            &mut self,
            _parent_fd: RawFd,
            _name_c: &CStr,
        ) -> Result<libc::stat, std::io::Error> {
            self.fstatat_entry_count += 1;
            self.entry_stats.pop_front().expect("unexpected fstatat_entry")
        }

        fn openat_lock(
            &mut self,
            _parent_fd: RawFd,
            _name_c: &CStr,
            flags: libc::c_int,
            mode: libc::c_uint,
        ) -> Result<RawFd, std::io::Error> {
            self.observed_open_flags.push((flags, mode));
            self.open_calls.pop_front().expect("unexpected openat_lock")
        }
    }

    fn make_stat(dev: u64, ino: u64, mode: u32, uid: u32, nlink: u64, size: i64) -> libc::stat {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        st.st_dev = dev as _;
        st.st_ino = ino as _;
        st.st_mode = mode as _;
        st.st_uid = uid as _;
        st.st_nlink = nlink as _;
        st.st_size = size as _;
        st
    }

    #[test]
    fn pub01_primary_success_performs_zero_recovery_calls() {
        let uid = unsafe { libc::geteuid() };
        let mut ops = ScriptedLockOpenOps::new();
        ops.parent_stats
            .push_back(Ok(make_stat(10, 20, libc::S_IFDIR as u32 | 0o700, uid, 2, 0)));
        ops.open_calls.push_back(Ok(42));
        let name_c = CString::new("build.lock").unwrap();

        let fd = open_lock_fd_in_dir_with_ops(
            3,
            (10, 20),
            OsStr::new("build.lock"),
            &name_c,
            uid,
            true,
            Some(1024),
            &mut ops,
        )
        .unwrap();
        assert_eq!(fd, 42);
        assert_eq!(ops.fstat_parent_count, 1);
        assert_eq!(ops.fstatat_entry_count, 0);
        assert_eq!(ops.observed_open_flags.len(), 1);
        assert_ne!(ops.observed_open_flags[0].0 & libc::O_CREAT, 0);
    }

    #[test]
    fn pub01_enoent_recovers_via_existing_entry_without_o_creat_and_preserves_mutex_identity() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_pub01_existing").unwrap();
        let anchored = layout.ensure_dirs_anchored().unwrap();
        std::fs::write(&layout.lock_file, b"").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&layout.lock_file, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        let h_raw = WorktreeBuildLock::open(&layout.lock_file).unwrap();

        let real_fd = {
            let mut real_ops = RealLockOpenOps;
            let name_c = CString::new("build.lock").unwrap();
            real_ops
                .openat_lock(
                    anchored.worktree_handle().as_raw_fd(),
                    &name_c,
                    libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0,
                )
                .unwrap()
        };

        let uid = unsafe { libc::geteuid() };
        let (dev, ino) = anchored.dev_ino();
        let mut ops = ScriptedLockOpenOps::new();
        ops.parent_stats
            .push_back(Ok(make_stat(dev, ino, libc::S_IFDIR as u32 | 0o700, uid, 3, 0)));
        ops.open_calls
            .push_back(Err(std::io::Error::from_raw_os_error(libc::ENOENT)));
        ops.parent_stats
            .push_back(Ok(make_stat(dev, ino, libc::S_IFDIR as u32 | 0o700, uid, 3, 0)));
        ops.entry_stats
            .push_back(Ok(make_stat(dev, 999, libc::S_IFREG as u32 | 0o600, uid, 1, 0)));
        ops.open_calls.push_back(Ok(real_fd));

        let (h_dir, _) = WorktreeBuildLock::open_in_dir_with_ops(
            anchored.worktree_handle().as_raw_fd(),
            (dev, ino),
            OsStr::new("build.lock"),
            true,
            Some(1024 * 1024),
            &mut ops,
        )
        .unwrap();
        assert_eq!(ops.fstat_parent_count, 2);
        assert_eq!(ops.fstatat_entry_count, 1);
        assert_eq!(ops.observed_open_flags.len(), 2);
        assert_eq!(ops.observed_open_flags[1].0 & libc::O_CREAT, 0);
        assert_eq!(h_raw.process_mutex_ptr(), h_dir.process_mutex_ptr());
    }

    #[test]
    fn pub01_enoent_recovers_via_bounded_creation_retry_and_exhausts_at_bound() {
        let uid = unsafe { libc::geteuid() };
        let parent_ok = make_stat(10, 20, libc::S_IFDIR as u32 | 0o700, uid, 2, 0);
        let name_c = CString::new("build.lock").unwrap();

        // Creation retry succeeds on 2nd recovery attempt
        let mut ops = ScriptedLockOpenOps::new();
        ops.parent_stats.push_back(Ok(parent_ok));
        ops.open_calls
            .push_back(Err(std::io::Error::from_raw_os_error(libc::ENOENT)));
        ops.parent_stats.push_back(Ok(parent_ok));
        ops.entry_stats
            .push_back(Err(std::io::Error::from_raw_os_error(libc::ENOENT)));
        ops.open_calls
            .push_back(Err(std::io::Error::from_raw_os_error(libc::ENOENT)));
        ops.parent_stats.push_back(Ok(parent_ok));
        ops.entry_stats
            .push_back(Err(std::io::Error::from_raw_os_error(libc::ENOENT)));
        ops.open_calls.push_back(Ok(77));

        let fd = open_lock_fd_in_dir_with_ops(
            3,
            (10, 20),
            OsStr::new("build.lock"),
            &name_c,
            uid,
            true,
            Some(1024),
            &mut ops,
        )
        .unwrap();
        assert_eq!(fd, 77);
        assert_eq!(ops.observed_open_flags.len(), 3);
        assert_ne!(ops.observed_open_flags[2].0 & libc::O_CREAT, 0);

        // Exhaustion after MAX_OPENAT_ENOENT_RECOVERY_ATTEMPTS preserves original ENOENT
        let mut ex = ScriptedLockOpenOps::new();
        ex.parent_stats.push_back(Ok(parent_ok));
        ex.open_calls
            .push_back(Err(std::io::Error::from_raw_os_error(libc::ENOENT)));
        for _ in 0..MAX_OPENAT_ENOENT_RECOVERY_ATTEMPTS {
            ex.parent_stats.push_back(Ok(parent_ok));
            ex.entry_stats
                .push_back(Err(std::io::Error::from_raw_os_error(libc::ENOENT)));
            ex.open_calls
                .push_back(Err(std::io::Error::from_raw_os_error(libc::ENOENT)));
        }
        let err = open_lock_fd_in_dir_with_ops(
            3,
            (10, 20),
            OsStr::new("build.lock"),
            &name_c,
            uid,
            true,
            Some(1024),
            &mut ex,
        )
        .unwrap_err();
        assert!(matches!(err, StorageError::Io(ref e) if e.raw_os_error() == Some(libc::ENOENT)));
        assert_eq!(
            ex.observed_open_flags.len(),
            1 + MAX_OPENAT_ENOENT_RECOVERY_ATTEMPTS
        );
    }

    #[test]
    fn pub01_rejects_unrelated_errors_unsafe_entries_invalid_parent_and_closes_post_open_fd() {
        let uid = unsafe { libc::geteuid() };
        let parent_ok = make_stat(10, 20, libc::S_IFDIR as u32 | 0o700, uid, 2, 0);
        let name_c = CString::new("build.lock").unwrap();

        // Unrelated EACCES -> zero retries (Io), ELOOP/ENOTDIR -> zero retries (UnsafePath)
        for (raw_err, expect_unsafe) in [
            (libc::EACCES, false),
            (libc::ELOOP, true),
            (libc::ENOTDIR, true),
        ] {
            let mut ops_err = ScriptedLockOpenOps::new();
            ops_err.parent_stats.push_back(Ok(parent_ok));
            ops_err
                .open_calls
                .push_back(Err(std::io::Error::from_raw_os_error(raw_err)));
            let err = open_lock_fd_in_dir_with_ops(
                3,
                (10, 20),
                OsStr::new("build.lock"),
                &name_c,
                uid,
                true,
                Some(1024),
                &mut ops_err,
            )
            .unwrap_err();
            if expect_unsafe {
                assert!(matches!(err, StorageError::UnsafePath(_)));
            } else {
                assert!(matches!(err, StorageError::Io(ref e) if e.raw_os_error() == Some(raw_err)));
            }
            assert_eq!(ops_err.fstat_parent_count, 1);
            assert_eq!(ops_err.fstatat_entry_count, 0);
            assert_eq!(ops_err.observed_open_flags.len(), 1);
        }

        // Recovery-time parent rejections after primary ENOENT: unlinked (nlink=0), dev/ino mismatch, unsafe mode 0o755
        for bad_parent in [
            make_stat(10, 20, libc::S_IFDIR as u32 | 0o700, uid, 0, 0),
            make_stat(10, 999, libc::S_IFDIR as u32 | 0o700, uid, 2, 0),
            make_stat(10, 20, libc::S_IFDIR as u32 | 0o755, uid, 2, 0),
        ] {
            let mut ops_parent = ScriptedLockOpenOps::new();
            ops_parent.parent_stats.push_back(Ok(parent_ok));
            ops_parent
                .open_calls
                .push_back(Err(std::io::Error::from_raw_os_error(libc::ENOENT)));
            ops_parent.parent_stats.push_back(Ok(bad_parent));
            assert!(matches!(
                open_lock_fd_in_dir_with_ops(
                    3,
                    (10, 20),
                    OsStr::new("build.lock"),
                    &name_c,
                    uid,
                    true,
                    Some(1024),
                    &mut ops_parent,
                ),
                Err(StorageError::UnsafePath(_))
            ));
            assert_eq!(ops_parent.fstat_parent_count, 2);
            assert_eq!(ops_parent.fstatat_entry_count, 0);
            assert_eq!(ops_parent.observed_open_flags.len(), 1);
        }

        // Strict metadata rejections at fstatat before opening: symlink, bad perms, nlink=2, oversize
        let bad_entries = [
            (make_stat(10, 99, libc::S_IFLNK as u32 | 0o777, uid, 1, 0), true),
            (make_stat(10, 99, libc::S_IFREG as u32 | 0o644, uid, 1, 0), true),
            (make_stat(10, 99, libc::S_IFREG as u32 | 0o600, uid, 2, 0), true),
            (make_stat(10, 99, libc::S_IFREG as u32 | 0o600, uid + 1, 1, 0), true),
            (make_stat(10, 99, libc::S_IFREG as u32 | 0o600, uid, 1, 2048), false),
        ];
        for (est, is_unsafe) in bad_entries {
            let mut ops = ScriptedLockOpenOps::new();
            ops.parent_stats.push_back(Ok(parent_ok));
            ops.open_calls
                .push_back(Err(std::io::Error::from_raw_os_error(libc::ENOENT)));
            ops.parent_stats.push_back(Ok(parent_ok));
            ops.entry_stats.push_back(Ok(est));
            let res = open_lock_fd_in_dir_with_ops(
                3,
                (10, 20),
                OsStr::new("build.lock"),
                &name_c,
                uid,
                true,
                Some(1024),
                &mut ops,
            );
            if is_unsafe {
                assert!(matches!(res, Err(StorageError::UnsafePath(_))));
            } else {
                assert!(matches!(res, Err(StorageError::InvalidInput(_))));
            }
            assert_eq!(ops.observed_open_flags.len(), 1, "must reject before opening");
        }

        // Post-open validation failure closes opened fd cleanly (private-fixture flock release; immune to fd-number reuse)
        let tmp = tempfile::tempdir().unwrap();
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_pub01_fd_close").unwrap();
        let anchored = layout.ensure_dirs_anchored().unwrap();
        std::fs::write(&layout.lock_file, b"too-big").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&layout.lock_file, std::fs::Permissions::from_mode(0o644))
                .unwrap();
        }
        let real_fd = RealLockOpenOps
            .openat_lock(
                anchored.worktree_handle().as_raw_fd(),
                &name_c,
                libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0,
            )
            .unwrap();
        assert_eq!(unsafe { libc::flock(real_fd, libc::LOCK_SH | libc::LOCK_NB) }, 0);
        let probe_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&layout.lock_file)
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(probe_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EWOULDBLOCK)
        );
        let (dev, ino) = anchored.dev_ino();
        let mut ops_close = ScriptedLockOpenOps::new();
        ops_close
            .parent_stats
            .push_back(Ok(make_stat(dev, ino, libc::S_IFDIR as u32 | 0o700, uid, 3, 0)));
        ops_close.open_calls.push_back(Ok(real_fd));
        let err = WorktreeBuildLock::open_in_dir_with_ops(
            anchored.worktree_handle().as_raw_fd(),
            (dev, ino),
            OsStr::new("build.lock"),
            true,
            Some(1024),
            &mut ops_close,
        )
        .err()
        .unwrap();
        assert!(matches!(err, StorageError::UnsafePath(_)));
        assert_eq!(
            unsafe { libc::flock(probe_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0,
            "closing rejected real_fd must release its kernel flock"
        );
        unsafe { libc::flock(probe_file.as_raw_fd(), libc::LOCK_UN) };
        drop(probe_file);
    }
}
