use jev_core::git::{read_git_head_oid_bytes, GitOidError};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use thiserror::Error;

const IGNORED_DIRS: &[&str] = &[
    ".git",
    "target",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    ".mypy_cache",
];

#[derive(Debug, Error)]
pub enum SnapshotScanError {
    #[error("failed to open worktree root {path}: {source}")]
    RootOpenFailed {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("unreadable entry {path}: {source}")]
    UnreadableEntry {
        path: String,
        source: std::io::Error,
    },
    #[error("non-UTF-8 path encountered under {path}")]
    NonUtf8Path { path: String },
    #[error("concurrent mutation detected at '{path}' during scan")]
    ConcurrentMutation { path: String },
    #[error("git OID lookup failed: {0}")]
    GitOid(#[from] GitOidError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeSnapshotDigest {
    pub git_oid_len: u8,
    pub git_head_oid: [u8; 32],
    pub dirty_sig: [u8; 16],
    pub file_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeSourceSnapshot {
    pub digest: WorktreeSnapshotDigest,
    pub sources: BTreeMap<String, Vec<u8>>,
    pub skipped_symlinks: Vec<String>,
    pub skipped_special_files: Vec<String>,
}

/// Optional deterministic hook invoked immediately before opening a child entry (for TOCTOU tests).
#[derive(Default)]
pub struct ScanHooks<'a> {
    pub on_before_open: Option<&'a dyn Fn(&str)>,
}

pub fn scan_python_worktree(root: &Path) -> Result<WorktreeSourceSnapshot, SnapshotScanError> {
    scan_python_worktree_with_hooks(root, &ScanHooks::default())
}

pub fn scan_python_worktree_with_hooks(
    root: &Path,
    hooks: &ScanHooks<'_>,
) -> Result<WorktreeSourceSnapshot, SnapshotScanError> {
    let canon_root = fs::canonicalize(root).map_err(|source| SnapshotScanError::RootOpenFailed {
        path: root.to_path_buf(),
        source,
    })?;
    let git_oid = read_git_head_oid_bytes(&canon_root)?;
    let (git_oid_len, git_head_oid) = git_oid.to_header_fields();

    let mut sources = BTreeMap::new();
    let mut skipped_symlinks = Vec::new();
    let mut skipped_special_files = Vec::new();

    scan_platform(
        &canon_root,
        hooks,
        &mut sources,
        &mut skipped_symlinks,
        &mut skipped_special_files,
    )?;

    let dirty_sig = compute_dirty_sig(git_oid_len, &git_head_oid, &sources);
    let digest = WorktreeSnapshotDigest {
        git_oid_len,
        git_head_oid,
        dirty_sig,
        file_count: sources.len(),
    };

    Ok(WorktreeSourceSnapshot {
        digest,
        sources,
        skipped_symlinks,
        skipped_special_files,
    })
}

pub fn scan_python_worktree_digest_only(
    root: &Path,
    hooks: &ScanHooks<'_>,
) -> Result<WorktreeSnapshotDigest, SnapshotScanError> {
    let snap = scan_python_worktree_with_hooks(root, hooks)?;
    Ok(snap.digest)
}

fn compute_dirty_sig(
    git_oid_len: u8,
    git_head_oid: &[u8; 32],
    sources: &BTreeMap<String, Vec<u8>>,
) -> [u8; 16] {
    let mut h = blake3::Hasher::new();
    h.update(&[git_oid_len]);
    h.update(git_head_oid);
    h.update(&(sources.len() as u64).to_le_bytes());
    for (rel, bytes) in sources {
        h.update(&(rel.len() as u32).to_le_bytes());
        h.update(rel.as_bytes());
        h.update(&(bytes.len() as u64).to_le_bytes());
        h.update(blake3::hash(bytes).as_bytes());
    }
    let out = h.finalize();
    let mut sig = [0u8; 16];
    sig.copy_from_slice(&out.as_bytes()[..16]);
    sig
}

#[cfg(unix)]
fn scan_platform(
    canon_root: &Path,
    hooks: &ScanHooks<'_>,
    sources: &mut BTreeMap<String, Vec<u8>>,
    skipped_symlinks: &mut Vec<String>,
    skipped_special_files: &mut Vec<String>,
) -> Result<(), SnapshotScanError> {
    use std::ffi::{CStr, CString};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    let root_c = CString::new(canon_root.as_os_str().as_bytes()).map_err(|_| {
        SnapshotScanError::NonUtf8Path {
            path: canon_root.display().to_string(),
        }
    })?;
    let root_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(SnapshotScanError::RootOpenFailed {
            path: canon_root.to_path_buf(),
            source: std::io::Error::last_os_error(),
        });
    }
    let root_owned = unsafe { OwnedFd::from_raw_fd(root_fd) };

    fn read_sorted_entries(
        dir_fd: RawFd,
        rel_prefix: &str,
    ) -> Result<Vec<(String, CString)>, SnapshotScanError> {
        let dup_fd = unsafe { libc::dup(dir_fd) };
        if dup_fd < 0 {
            return Err(SnapshotScanError::UnreadableEntry {
                path: rel_prefix.to_string(),
                source: std::io::Error::last_os_error(),
            });
        }
        let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
        if dir_ptr.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(dup_fd) };
            return Err(SnapshotScanError::UnreadableEntry {
                path: rel_prefix.to_string(),
                source: err,
            });
        }

        struct DirGuard(*mut libc::DIR);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe { libc::closedir(self.0) };
                }
            }
        }
        let dir_guard = DirGuard(dir_ptr);

        let mut names = Vec::new();
        loop {
            #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
            fn clear_errno() {
                unsafe { *libc::__error() = 0 };
            }
            #[cfg(target_os = "linux")]
            fn clear_errno() {
                unsafe { *libc::__errno_location() = 0 };
            }

            clear_errno();
            let ent = unsafe { libc::readdir(dir_guard.0) };
            if ent.is_null() {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error().unwrap_or(0) != 0 {
                    return Err(SnapshotScanError::UnreadableEntry {
                        path: rel_prefix.to_string(),
                        source: err,
                    });
                }
                break;
            }
            let c_name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
            let bytes = c_name.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            let Ok(name_str) = std::str::from_utf8(bytes) else {
                return Err(SnapshotScanError::NonUtf8Path {
                    path: rel_prefix.to_string(),
                });
            };
            let cstr = CString::new(bytes).map_err(|_| SnapshotScanError::NonUtf8Path {
                path: rel_prefix.to_string(),
            })?;
            names.push((name_str.to_string(), cstr));
        }
        drop(dir_guard);
        names.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(names)
    }

    fn walk_fd(
        dir_fd: RawFd,
        rel_prefix: &str,
        hooks: &ScanHooks<'_>,
        sources: &mut BTreeMap<String, Vec<u8>>,
        skipped_symlinks: &mut Vec<String>,
        skipped_special_files: &mut Vec<String>,
    ) -> Result<(), SnapshotScanError> {
        let entries = read_sorted_entries(dir_fd, rel_prefix)?;
        for (name, c_name) in entries {
            let rel_path = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };

            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::fstatat(
                    dir_fd,
                    c_name.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::NotFound {
                    return Err(SnapshotScanError::ConcurrentMutation { path: rel_path });
                }
                return Err(SnapshotScanError::UnreadableEntry {
                    path: rel_path,
                    source: err,
                });
            }

            let file_type = st.st_mode & libc::S_IFMT;
            if file_type == libc::S_IFLNK {
                skipped_symlinks.push(rel_path);
                continue;
            }
            if file_type == libc::S_IFDIR {
                if IGNORED_DIRS.contains(&name.as_str()) {
                    continue;
                }
                if let Some(cb) = hooks.on_before_open {
                    cb(&rel_path);
                }
                let child_fd = unsafe {
                    libc::openat(
                        dir_fd,
                        c_name.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if child_fd < 0 {
                    let err = std::io::Error::last_os_error();
                    let raw = err.raw_os_error().unwrap_or(0);
                    if raw == libc::ELOOP || raw == libc::ENOTDIR || err.kind() == std::io::ErrorKind::NotFound {
                        return Err(SnapshotScanError::ConcurrentMutation { path: rel_path });
                    }
                    return Err(SnapshotScanError::UnreadableEntry {
                        path: rel_path,
                        source: err,
                    });
                }
                let child_owned = unsafe { OwnedFd::from_raw_fd(child_fd) };
                walk_fd(
                    child_owned.as_raw_fd(),
                    &rel_path,
                    hooks,
                    sources,
                    skipped_symlinks,
                    skipped_special_files,
                )?;
            } else if file_type == libc::S_IFREG {
                if !(name.ends_with(".py") || name.ends_with(".pyi")) {
                    continue;
                }
                if let Some(cb) = hooks.on_before_open {
                    cb(&rel_path);
                }
                let leaf_fd = unsafe {
                    libc::openat(
                        dir_fd,
                        c_name.as_ptr(),
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                    )
                };
                if leaf_fd < 0 {
                    let err = std::io::Error::last_os_error();
                    let raw = err.raw_os_error().unwrap_or(0);
                    if raw == libc::ELOOP || err.kind() == std::io::ErrorKind::NotFound {
                        return Err(SnapshotScanError::ConcurrentMutation { path: rel_path });
                    }
                    return Err(SnapshotScanError::UnreadableEntry {
                        path: rel_path,
                        source: err,
                    });
                }
                let mut file = unsafe { File::from_raw_fd(leaf_fd) };
                let meta = file.metadata().map_err(|source| SnapshotScanError::UnreadableEntry {
                    path: rel_path.clone(),
                    source,
                })?;
                if !meta.is_file() {
                    return Err(SnapshotScanError::ConcurrentMutation { path: rel_path });
                }
                let mut bytes = Vec::with_capacity(meta.len() as usize);
                file.read_to_end(&mut bytes).map_err(|source| {
                    SnapshotScanError::UnreadableEntry {
                        path: rel_path.clone(),
                        source,
                    }
                })?;
                sources.insert(rel_path, bytes);
            } else {
                skipped_special_files.push(rel_path);
            }
        }
        Ok(())
    }

    walk_fd(
        root_owned.as_raw_fd(),
        "",
        hooks,
        sources,
        skipped_symlinks,
        skipped_special_files,
    )
}

#[cfg(not(unix))]
fn scan_platform(
    canon_root: &Path,
    hooks: &ScanHooks<'_>,
    sources: &mut BTreeMap<String, Vec<u8>>,
    skipped_symlinks: &mut Vec<String>,
    skipped_special_files: &mut Vec<String>,
) -> Result<(), SnapshotScanError> {
    fn walk_win(
        root: &Path,
        cur: &Path,
        rel_prefix: &str,
        hooks: &ScanHooks<'_>,
        sources: &mut BTreeMap<String, Vec<u8>>,
        skipped_symlinks: &mut Vec<String>,
        skipped_special_files: &mut Vec<String>,
    ) -> Result<(), SnapshotScanError> {
        let rd = fs::read_dir(cur).map_err(|source| {
            if source.kind() == std::io::ErrorKind::NotFound {
                SnapshotScanError::ConcurrentMutation {
                    path: rel_prefix.to_string(),
                }
            } else {
                SnapshotScanError::UnreadableEntry {
                    path: rel_prefix.to_string(),
                    source,
                }
            }
        })?;
        let mut entries = Vec::new();
        for ent_res in rd {
            let ent = ent_res.map_err(|source| SnapshotScanError::UnreadableEntry {
                path: rel_prefix.to_string(),
                source,
            })?;
            let fname = ent.file_name();
            let Some(name_str) = fname.to_str() else {
                return Err(SnapshotScanError::NonUtf8Path {
                    path: rel_prefix.to_string(),
                });
            };
            entries.push((name_str.to_string(), ent.path()));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, p) in entries {
            let rel_path = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            let meta = fs::symlink_metadata(&p).map_err(|source| {
                if source.kind() == std::io::ErrorKind::NotFound {
                    SnapshotScanError::ConcurrentMutation {
                        path: rel_path.clone(),
                    }
                } else {
                    SnapshotScanError::UnreadableEntry {
                        path: rel_path.clone(),
                        source,
                    }
                }
            })?;
            if meta.file_type().is_symlink() {
                skipped_symlinks.push(rel_path);
                continue;
            }
            if meta.is_dir() {
                if IGNORED_DIRS.contains(&name.as_str()) {
                    continue;
                }
                if let Some(cb) = hooks.on_before_open {
                    cb(&rel_path);
                }
                walk_win(
                    root,
                    &p,
                    &rel_path,
                    hooks,
                    sources,
                    skipped_symlinks,
                    skipped_special_files,
                )?;
            } else if meta.is_file() {
                if !(name.ends_with(".py") || name.ends_with(".pyi")) {
                    continue;
                }
                if let Some(cb) = hooks.on_before_open {
                    cb(&rel_path);
                }
                let mut opts = fs::OpenOptions::new();
                opts.read(true);
                #[cfg(windows)]
                {
                    use std::os::windows::fs::OpenOptionsExt;
                    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
                    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
                }
                let mut file = opts.open(&p).map_err(|source| {
                    if source.kind() == std::io::ErrorKind::NotFound {
                        SnapshotScanError::ConcurrentMutation {
                            path: rel_path.clone(),
                        }
                    } else {
                        SnapshotScanError::UnreadableEntry {
                            path: rel_path.clone(),
                            source,
                        }
                    }
                })?;
                let hmeta = file.metadata().map_err(|source| {
                    SnapshotScanError::UnreadableEntry {
                        path: rel_path.clone(),
                        source,
                    }
                })?;
                if hmeta.file_type().is_symlink() || !hmeta.is_file() {
                    return Err(SnapshotScanError::ConcurrentMutation { path: rel_path });
                }
                let mut bytes = Vec::with_capacity(hmeta.len() as usize);
                file.read_to_end(&mut bytes).map_err(|source| {
                    SnapshotScanError::UnreadableEntry {
                        path: rel_path.clone(),
                        source,
                    }
                })?;
                sources.insert(rel_path, bytes);
            } else {
                skipped_special_files.push(rel_path);
            }
        }
        Ok(())
    }

    walk_win(
        canon_root,
        canon_root,
        "",
        hooks,
        sources,
        skipped_symlinks,
        skipped_special_files,
    )
}
