use crate::StorageError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const MAX_MANIFEST_BYTES: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DurabilityStatus {
    Confirmed,
    UnconfirmedReuse { reason: String },
    DirSyncFailed { message: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcReport {
    pub deleted: Vec<u64>,
    pub retained: Vec<u64>,
    pub skipped_in_use: Vec<u64>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphManifest {
    pub schema_version: u32,
    pub generation_id: u64,
    pub snapshot_file: String,
    pub format_version: u32,
    pub abi_flags: u32,
    pub builder_semantics_ver: u32,
    pub payload_blake3: String,
    pub git_oid_len: u8,
    pub git_head_oid_hex: String,
    pub dirty_sig_hex: String,
    pub built_at_unix: u64,
    pub file_count: u32,
    pub node_count: u32,
    pub edge_count: u32,
    pub ast_coverage_bps: u16,
}

impl GraphManifest {
    pub fn to_bounded_json_bytes(&self) -> Result<Vec<u8>, StorageError> {
        validate_snapshot_rel_path(&self.snapshot_file)?;
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(StorageError::InvalidInput(format!(
                "manifest.json size {} exceeds {MAX_MANIFEST_BYTES} bytes",
                bytes.len()
            )));
        }
        Ok(bytes)
    }

    pub fn from_validated_json_bytes(bytes: &[u8]) -> Result<Self, StorageError> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(StorageError::InvalidInput(format!(
                "manifest.json size {} exceeds {MAX_MANIFEST_BYTES} bytes",
                bytes.len()
            )));
        }
        let manifest: Self = serde_json::from_slice(bytes)?;
        if manifest.schema_version != 1 {
            return Err(StorageError::InvalidInput(format!(
                "unsupported manifest schema_version {}",
                manifest.schema_version
            )));
        }
        let gen = validate_snapshot_rel_path(&manifest.snapshot_file)?;
        if gen != manifest.generation_id {
            return Err(StorageError::InvalidInput(format!(
                "manifest generation_id {} mismatches snapshot_file '{}'",
                manifest.generation_id, manifest.snapshot_file
            )));
        }
        Ok(manifest)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphWorktreeLayout {
    pub worktree_id: String,
    pub worktree_dir: PathBuf,
    pub lock_file: PathBuf,
    pub manifest_file: PathBuf,
    pub snapshots_dir: PathBuf,
    pub ir_cache_file: PathBuf,
}

fn validate_worktree_id(wt_id: &str) -> Result<(), StorageError> {
    if wt_id.is_empty()
        || wt_id == "."
        || wt_id.contains('/')
        || wt_id.contains('\\')
        || wt_id.contains("..")
        || wt_id.contains('\0')
    {
        return Err(StorageError::UnsafePath(format!(
            "invalid worktree_id '{wt_id}'"
        )));
    }
    Ok(())
}

impl GraphWorktreeLayout {
    pub fn new(graphs_dir: &Path, worktree_id: impl Into<String>) -> Result<Self, StorageError> {
        let wt_id = worktree_id.into();
        validate_worktree_id(&wt_id)?;
        let worktree_dir = graphs_dir.join(&wt_id);
        let lock_file = worktree_dir.join("build.lock");
        let manifest_file = worktree_dir.join("manifest.json");
        let snapshots_dir = worktree_dir.join("snapshots");
        let ir_cache_file = worktree_dir.join("ir_cache.sqlite");
        Ok(Self {
            worktree_id: wt_id,
            worktree_dir,
            lock_file,
            manifest_file,
            snapshots_dir,
            ir_cache_file,
        })
    }

    pub fn validate_derived_paths(&self) -> Result<(), StorageError> {
        validate_worktree_id(&self.worktree_id)?;
        if self.worktree_dir.parent().is_none()
            || self.worktree_dir.file_name() != Some(std::ffi::OsStr::new(&self.worktree_id))
        {
            return Err(StorageError::UnsafePath(format!(
                "worktree_dir {} does not end with worktree_id '{}'",
                self.worktree_dir.display(),
                self.worktree_id
            )));
        }
        if self.lock_file != self.worktree_dir.join("build.lock")
            || self.manifest_file != self.worktree_dir.join("manifest.json")
            || self.snapshots_dir != self.worktree_dir.join("snapshots")
            || self.ir_cache_file != self.worktree_dir.join("ir_cache.sqlite")
        {
            return Err(StorageError::UnsafePath(format!(
                "mutated GraphWorktreeLayout derived paths for '{}'",
                self.worktree_id
            )));
        }
        Ok(())
    }

    pub fn ensure_dirs(&self) -> Result<(), StorageError> {
        self.ensure_dirs_anchored().map(|_| ())
    }

    pub fn ensure_dirs_anchored(&self) -> Result<AnchoredWorktreeLayout, StorageError> {
        #[cfg(not(unix))]
        {
            let _ = self;
            Err(StorageError::UnsupportedPlatform(
                "fail-closed private graph cache directory creation requires Unix".to_string(),
            ))
        }
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            self.validate_derived_paths()?;
            let graphs_dir = self.worktree_dir.parent().ok_or_else(|| {
                StorageError::UnsafePath("worktree_dir has no parent graphs_dir".to_string())
            })?;
            let (graphs_fd, _, _) = ensure_strict_private_dir_fd(graphs_dir)?;
            let (wt_fd, wt_dev, wt_ino) = ensure_child_strict_private_dir(
                graphs_fd.as_raw_fd(),
                &self.worktree_id,
                &self.worktree_dir,
            )?;
            let (_snaps_fd, _, _) = ensure_child_strict_private_dir(
                wt_fd.as_raw_fd(),
                "snapshots",
                &self.snapshots_dir,
            )?;
            let wt = WorktreeDirHandle {
                wt_fd,
                dev: wt_dev,
                ino: wt_ino,
                worktree_dir: self.worktree_dir.clone(),
            };
            Ok(AnchoredWorktreeLayout {
                layout: self.clone(),
                wt,
            })
        }
    }

    pub fn snapshot_path(&self, generation_id: u64) -> PathBuf {
        self.snapshots_dir
            .join(format!("gen-{generation_id:06}.jev"))
    }

    pub fn snapshot_tmp_path(&self, generation_id: u64) -> PathBuf {
        self.snapshots_dir
            .join(format!("gen-{generation_id:06}.tmp"))
    }

    pub fn read_manifest(&self) -> Result<Option<GraphManifest>, StorageError> {
        let Some(mut file) = self.open_manifest_nofollow()? else {
            return Ok(None);
        };
        let mut buf = Vec::new();
        use std::io::Read;
        file.read_to_end(&mut buf)?;
        let manifest = GraphManifest::from_validated_json_bytes(&buf)?;
        Ok(Some(manifest))
    }

    /// Descriptor-anchored no-follow open of `manifest.json` inside `worktree_dir`.
    pub fn open_manifest_nofollow(&self) -> Result<Option<File>, StorageError> {
        WorktreeDirHandle::open(&self.worktree_dir)?.open_manifest_nofollow()
    }

    /// Descriptor-anchored no-follow open of `snapshots/gen-XXXXXX.jev` inside `worktree_dir`.
    pub fn open_snapshot_nofollow(&self, snapshot_file: &str) -> Result<File, StorageError> {
        WorktreeDirHandle::open(&self.worktree_dir)?.open_snapshot_nofollow(snapshot_file)
    }

    pub fn resolve_snapshot_path(&self, snapshot_file: &str) -> Result<PathBuf, StorageError> {
        let _gen = validate_snapshot_rel_path(snapshot_file)?;
        let name = snapshot_file
            .strip_prefix("snapshots/")
            .ok_or_else(|| StorageError::UnsafePath(snapshot_file.to_string()))?;
        Ok(self.snapshots_dir.join(name))
    }
}

#[cfg(unix)]
fn open_dir_componentwise_nofollow(path: &Path) -> Result<std::os::unix::io::OwnedFd, StorageError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    let slash = CString::new("/").expect("static slash");
    let root_raw = unsafe {
        libc::open(
            slash.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        return Err(StorageError::Io(std::io::Error::last_os_error()));
    }
    let mut cur_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };
    let mut depth = 0usize;

    for comp in abs.components() {
        match comp {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::ParentDir | std::path::Component::Prefix(_) => {
                return Err(StorageError::UnsafePath(format!(
                    "cache path {} contains unsupported path component",
                    path.display()
                )));
            }
            std::path::Component::Normal(seg) => {
                let seg_c = CString::new(seg.as_bytes())
                    .map_err(|_| StorageError::UnsafePath(path.display().to_string()))?;
                let next_raw = unsafe {
                    libc::openat(
                        cur_fd.as_raw_fd(),
                        seg_c.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if next_raw >= 0 {
                    cur_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
                    depth += 1;
                    continue;
                }
                let err = std::io::Error::last_os_error();
                let is_macos_os_alias = cfg!(target_os = "macos")
                    && depth == 0
                    && matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR))
                    && matches!(seg.to_str(), Some("var" | "tmp" | "etc"));
                if is_macos_os_alias {
                    let priv_c = CString::new("private").expect("static private");
                    let priv_raw = unsafe {
                        libc::openat(
                            cur_fd.as_raw_fd(),
                            priv_c.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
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
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if target_raw < 0 {
                        return Err(StorageError::Io(std::io::Error::last_os_error()));
                    }
                    cur_fd = unsafe { OwnedFd::from_raw_fd(target_raw) };
                    depth += 2;
                    continue;
                }
                if err.raw_os_error() == Some(libc::ELOOP)
                    || err.raw_os_error() == Some(libc::ENOTDIR)
                {
                    return Err(StorageError::UnsafePath(format!(
                        "cache path {} traverses symlink or non-directory at '{}'",
                        path.display(),
                        seg.to_string_lossy()
                    )));
                }
                return Err(StorageError::Io(err));
            }
        }
    }

    Ok(cur_fd)
}

/// Single-walk descriptor-anchored handle to `$JEV_CACHE_DIR/graphs/<worktree_id>/` (`0700`, owner UID).
#[cfg(unix)]
pub struct WorktreeDirHandle {
    wt_fd: std::os::unix::io::OwnedFd,
    dev: u64,
    ino: u64,
    worktree_dir: PathBuf,
}

#[cfg(not(unix))]
pub struct WorktreeDirHandle;

/// Opaque capability binding a validated `GraphWorktreeLayout` to its descriptor-anchored
/// `WorktreeDirHandle` (private immutable fields prevent mixing with mutated layouts).
pub struct AnchoredWorktreeLayout {
    layout: GraphWorktreeLayout,
    #[cfg(unix)]
    wt: WorktreeDirHandle,
}

impl AnchoredWorktreeLayout {
    pub fn layout(&self) -> &GraphWorktreeLayout {
        &self.layout
    }

    pub fn read_manifest(&self) -> Result<Option<GraphManifest>, StorageError> {
        #[cfg(not(unix))]
        {
            Err(StorageError::UnsupportedPlatform(
                "descriptor-anchored manifest read requires Unix".to_string(),
            ))
        }
        #[cfg(unix)]
        {
            self.wt.read_manifest()
        }
    }

    pub fn open_snapshot_nofollow(&self, snapshot_rel: &str) -> Result<File, StorageError> {
        let _ = self.layout.resolve_snapshot_path(snapshot_rel)?;
        #[cfg(not(unix))]
        {
            Err(StorageError::UnsupportedPlatform(
                "descriptor-anchored snapshot open requires Unix".to_string(),
            ))
        }
        #[cfg(unix)]
        {
            self.wt.open_snapshot_nofollow(snapshot_rel)
        }
    }

    #[cfg(unix)]
    pub(crate) fn worktree_handle(&self) -> &WorktreeDirHandle {
        &self.wt
    }

    #[cfg(unix)]
    pub fn dev_ino(&self) -> (u64, u64) {
        self.wt.dev_ino()
    }
}

impl WorktreeDirHandle {
    /// Walk `worktree_dir` componentwise with `O_NOFOLLOW` once and verify `0700` + owner UID.
    pub fn open(worktree_dir: &Path) -> Result<Self, StorageError> {
        #[cfg(not(unix))]
        {
            let _ = worktree_dir;
            Err(StorageError::UnsupportedPlatform(
                "descriptor-anchored worktree handle requires Unix".to_string(),
            ))
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            use std::os::unix::io::{AsRawFd, FromRawFd};

            let wt_fd = open_dir_componentwise_nofollow(worktree_dir)?;
            let wt_file = unsafe { File::from_raw_fd(wt_fd.as_raw_fd()) };
            let wt_meta_res = wt_file.metadata();
            std::mem::forget(wt_file);
            let wt_meta = wt_meta_res?;
            let uid = unsafe { libc::geteuid() };
            if wt_meta.file_type().is_symlink() || !wt_meta.is_dir() {
                return Err(StorageError::UnsafePath(format!(
                    "worktree cache dir {} is not a directory",
                    worktree_dir.display()
                )));
            }
            if wt_meta.uid() != uid || (wt_meta.mode() & 0o077) != 0 {
                return Err(StorageError::UnsafePath(format!(
                    "worktree cache dir {} has unsafe ownership/permissions",
                    worktree_dir.display()
                )));
            }
            Ok(Self {
                wt_fd,
                dev: wt_meta.dev(),
                ino: wt_meta.ino(),
                worktree_dir: worktree_dir.to_path_buf(),
            })
        }
    }

    pub fn open_manifest_nofollow(&self) -> Result<Option<File>, StorageError> {
        #[cfg(not(unix))]
        {
            Err(StorageError::UnsupportedPlatform(
                "descriptor-anchored no-follow manifest open requires Unix".to_string(),
            ))
        }
        #[cfg(unix)]
        {
            match self.open_leaf_nofollow(None, "manifest.json") {
                Ok(f) => Ok(Some(f)),
                Err(StorageError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        }
    }

    pub fn read_manifest(&self) -> Result<Option<GraphManifest>, StorageError> {
        let Some(mut file) = self.open_manifest_nofollow()? else {
            return Ok(None);
        };
        let mut buf = Vec::new();
        use std::io::Read;
        Read::by_ref(&mut file)
            .take((MAX_MANIFEST_BYTES as u64) + 1)
            .read_to_end(&mut buf)?;
        let manifest = GraphManifest::from_validated_json_bytes(&buf)?;
        Ok(Some(manifest))
    }

    pub fn open_snapshot_nofollow(&self, snapshot_file: &str) -> Result<File, StorageError> {
        let _gen = validate_snapshot_rel_path(snapshot_file)?;
        let name = snapshot_file
            .strip_prefix("snapshots/")
            .ok_or_else(|| StorageError::UnsafePath(snapshot_file.to_string()))?;
        #[cfg(not(unix))]
        {
            let _ = name;
            Err(StorageError::UnsupportedPlatform(
                "descriptor-anchored no-follow snapshot open requires Unix".to_string(),
            ))
        }
        #[cfg(unix)]
        {
            self.open_leaf_nofollow(Some("snapshots"), name)
        }
    }

    #[cfg(unix)]
    pub(crate) fn as_raw_fd(&self) -> std::os::unix::io::RawFd {
        use std::os::unix::io::AsRawFd;
        self.wt_fd.as_raw_fd()
    }

    #[cfg(unix)]
    pub(crate) fn dev_ino(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }

    #[cfg(unix)]
    pub(crate) fn canonical_path(&self) -> Result<PathBuf, StorageError> {
        use std::ffi::CStr;
        use std::os::unix::ffi::OsStringExt;
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::AsRawFd;

        let fd = self.wt_fd.as_raw_fd();
        let resolved: PathBuf = {
            #[cfg(target_os = "macos")]
            {
                let mut buf = vec![0u8; libc::PATH_MAX as usize];
                let rc = unsafe { libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr()) };
                if rc < 0 {
                    return Err(StorageError::Io(std::io::Error::last_os_error()));
                }
                let cstr = CStr::from_bytes_until_nul(&buf).map_err(|_| {
                    StorageError::UnsafePath("F_GETPATH returned unterminated path".to_string())
                })?;
                PathBuf::from(std::ffi::OsString::from_vec(cstr.to_bytes().to_vec()))
            }
            #[cfg(not(target_os = "macos"))]
            {
                std::fs::read_link(format!("/proc/self/fd/{fd}"))?
            }
        };

        let lmeta = std::fs::symlink_metadata(&resolved)?;
        if lmeta.dev() != self.dev || lmeta.ino() != self.ino {
            return Err(StorageError::UnsafePath(format!(
                "canonical path {} inode mismatch for worktree dir {}",
                resolved.display(),
                self.worktree_dir.display()
            )));
        }
        Ok(resolved)
    }

    #[cfg(unix)]
    fn open_leaf_nofollow(&self, subdir: Option<&str>, leaf_name: &str) -> Result<File, StorageError> {
        use std::ffi::CString;
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

        let uid = unsafe { libc::geteuid() };
        let parent_owned: Option<OwnedFd> = if let Some(sub) = subdir {
            let sub_c = CString::new(sub.as_bytes())
                .map_err(|_| StorageError::UnsafePath(sub.to_string()))?;
            let sub_raw = unsafe {
                libc::openat(
                    self.wt_fd.as_raw_fd(),
                    sub_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if sub_raw < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ELOOP)
                    || err.raw_os_error() == Some(libc::ENOTDIR)
                {
                    return Err(StorageError::UnsafePath(format!(
                        "snapshots dir under {} is a symlink or non-directory",
                        self.worktree_dir.display()
                    )));
                }
                return Err(StorageError::Io(err));
            }
            let sub_fd = unsafe { OwnedFd::from_raw_fd(sub_raw) };
            let sub_file = unsafe { File::from_raw_fd(sub_fd.as_raw_fd()) };
            let sub_meta_res = sub_file.metadata();
            std::mem::forget(sub_file);
            let sub_meta = sub_meta_res?;
            if sub_meta.uid() != uid || (sub_meta.mode() & 0o077) != 0 {
                return Err(StorageError::UnsafePath(format!(
                    "snapshots dir under {} has unsafe ownership/permissions {:o}",
                    self.worktree_dir.display(),
                    sub_meta.mode() & 0o777
                )));
            }
            Some(sub_fd)
        } else {
            None
        };

        let dir_fd = parent_owned
            .as_ref()
            .map_or_else(|| self.wt_fd.as_raw_fd(), |f| f.as_raw_fd());
        let leaf_c = CString::new(leaf_name.as_bytes())
            .map_err(|_| StorageError::UnsafePath(leaf_name.to_string()))?;
        let leaf_raw = unsafe {
            libc::openat(
                dir_fd,
                leaf_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if leaf_raw < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(StorageError::UnsafePath(format!(
                    "cache file '{leaf_name}' is a symlink"
                )));
            }
            return Err(StorageError::Io(err));
        }
        let file = unsafe { File::from_raw_fd(leaf_raw) };
        let meta = file.metadata()?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(StorageError::UnsafePath(format!(
                "cache file '{leaf_name}' is not a regular file"
            )));
        }
        if meta.uid() != uid {
            return Err(StorageError::UnsafePath(format!(
                "cache file '{leaf_name}' is not owned by current user"
            )));
        }
        let mode_bits = meta.mode() & 0o777;
        if subdir == Some("snapshots") {
            if (mode_bits & 0o277) != 0 {
                return Err(StorageError::UnsafePath(format!(
                    "snapshot file '{leaf_name}' has unsafe mode {mode_bits:04o} (expected read-only 0400)"
                )));
            }
        } else if (mode_bits & 0o077) != 0 {
            return Err(StorageError::UnsafePath(format!(
                "manifest file '{leaf_name}' has unsafe mode {mode_bits:04o} (expected 0600)"
            )));
        }
        Ok(file)
    }
}

/// Strictly validate `snapshots/gen-<digits>.jev` without path traversal.
pub fn validate_snapshot_rel_path(rel: &str) -> Result<u64, StorageError> {
    if rel.contains('\\') || rel.contains("..") || rel.contains('\0') {
        return Err(StorageError::UnsafePath(format!(
            "unsafe snapshot_file '{rel}'"
        )));
    }
    let rest = rel
        .strip_prefix("snapshots/gen-")
        .and_then(|s| s.strip_suffix(".jev"))
        .ok_or_else(|| StorageError::UnsafePath(format!("invalid snapshot_file '{rel}'")))?;
    if rest.len() < 6 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return Err(StorageError::UnsafePath(format!(
            "invalid generation digits in snapshot_file '{rel}'"
        )));
    }
    rest.parse::<u64>()
        .map_err(|_| StorageError::UnsafePath(format!("invalid generation id in '{rel}'")))
}

fn parse_gen_filename(name: &str, ext: &str) -> Option<u64> {
    let inner = name.strip_prefix("gen-")?.strip_suffix(ext)?;
    if inner.len() < 6 || !inner.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    inner.parse::<u64>().ok()
}

/// Ensure directory tree exists with creation-time 0700 permissions on Unix and no symlink traversal.
pub fn ensure_strict_private_dir(path: &Path) -> Result<(), StorageError> {
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(StorageError::UnsupportedPlatform(
            "fail-closed private graph cache directory creation requires Unix".to_string(),
        ))
    }
    #[cfg(unix)]
    {
        ensure_strict_private_dir_fd(path).map(|_| ())
    }
}

#[cfg(unix)]
fn verify_strict_private_dir_fd(
    fd: std::os::unix::io::RawFd,
    display: &Path,
) -> Result<(u64, u64), StorageError> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::FromRawFd;

    let dir_file = unsafe { File::from_raw_fd(fd) };
    let meta_res = dir_file.metadata();
    std::mem::forget(dir_file);
    let meta = meta_res?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(StorageError::UnsafePath(format!(
            "target directory {} is not a real directory",
            display.display()
        )));
    }
    let uid = unsafe { libc::geteuid() };
    if meta.uid() != uid {
        return Err(StorageError::UnsafePath(format!(
            "directory {} is not owned by current user",
            display.display()
        )));
    }
    if (meta.mode() & 0o077) != 0 {
        let rc = unsafe { libc::fchmod(fd, 0o700) };
        if rc != 0 {
            return Err(StorageError::Io(std::io::Error::last_os_error()));
        }
        let dir_file2 = unsafe { File::from_raw_fd(fd) };
        let after_res = dir_file2.metadata();
        std::mem::forget(dir_file2);
        let after = after_res?;
        if (after.mode() & 0o077) != 0 {
            return Err(StorageError::UnsafePath(format!(
                "failed to enforce 0700 permissions on {}",
                display.display()
            )));
        }
        return Ok((after.dev(), after.ino()));
    }
    Ok((meta.dev(), meta.ino()))
}

#[cfg(unix)]
fn ensure_child_strict_private_dir(
    parent_fd: std::os::unix::io::RawFd,
    name: &str,
    display: &Path,
) -> Result<(std::os::unix::io::OwnedFd, u64, u64), StorageError> {
    use std::ffi::CString;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(StorageError::UnsafePath(format!(
            "invalid directory component '{name}' under {}",
            display.display()
        )));
    }
    let name_c = CString::new(name.as_bytes())
        .map_err(|_| StorageError::UnsafePath(display.display().to_string()))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let raw = unsafe { libc::openat(parent_fd, name_c.as_ptr(), flags) };
    let fd = if raw >= 0 {
        unsafe { OwnedFd::from_raw_fd(raw) }
    } else {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            let mk_rc = unsafe { libc::mkdirat(parent_fd, name_c.as_ptr(), 0o700) };
            if mk_rc != 0 {
                let mk_err = std::io::Error::last_os_error();
                if mk_err.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(StorageError::Io(mk_err));
                }
            }
            let reopen_raw = unsafe { libc::openat(parent_fd, name_c.as_ptr(), flags) };
            if reopen_raw < 0 {
                let rerr = std::io::Error::last_os_error();
                if rerr.raw_os_error() == Some(libc::ELOOP)
                    || rerr.raw_os_error() == Some(libc::ENOTDIR)
                {
                    return Err(StorageError::UnsafePath(format!(
                        "cache path {} component '{}' is a symlink or non-directory",
                        display.display(),
                        name
                    )));
                }
                return Err(StorageError::Io(rerr));
            }
            unsafe { OwnedFd::from_raw_fd(reopen_raw) }
        } else if err.raw_os_error() == Some(libc::ELOOP)
            || err.raw_os_error() == Some(libc::ENOTDIR)
        {
            return Err(StorageError::UnsafePath(format!(
                "cache path {} traverses symlink or non-directory at '{}'",
                display.display(),
                name
            )));
        } else {
            return Err(StorageError::Io(err));
        }
    };
    let (dev, ino) = verify_strict_private_dir_fd(fd.as_raw_fd(), display)?;
    Ok((fd, dev, ino))
}

#[cfg(unix)]
pub(crate) fn ensure_strict_private_dir_fd(
    path: &Path,
) -> Result<(std::os::unix::io::OwnedFd, u64, u64), StorageError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    let slash = CString::new("/").expect("static slash");
    let root_raw = unsafe {
        libc::open(
            slash.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        return Err(StorageError::Io(std::io::Error::last_os_error()));
    }
    let mut cur_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };
    let mut depth = 0usize;

    for comp in abs.components() {
        match comp {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::ParentDir | std::path::Component::Prefix(_) => {
                return Err(StorageError::UnsafePath(format!(
                    "cache path {} contains unsupported path component",
                    path.display()
                )));
            }
            std::path::Component::Normal(seg) => {
                let seg_c = CString::new(seg.as_bytes())
                    .map_err(|_| StorageError::UnsafePath(path.display().to_string()))?;
                let next_raw = unsafe {
                    libc::openat(
                        cur_fd.as_raw_fd(),
                        seg_c.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if next_raw >= 0 {
                    cur_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
                    depth += 1;
                    continue;
                }
                let err = std::io::Error::last_os_error();
                let is_macos_os_alias = cfg!(target_os = "macos")
                    && depth == 0
                    && matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR))
                    && matches!(seg.to_str(), Some("var" | "tmp" | "etc"));
                if is_macos_os_alias {
                    let priv_c = CString::new("private").expect("static private");
                    let priv_raw = unsafe {
                        libc::openat(
                            cur_fd.as_raw_fd(),
                            priv_c.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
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
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if target_raw < 0 {
                        return Err(StorageError::Io(std::io::Error::last_os_error()));
                    }
                    cur_fd = unsafe { OwnedFd::from_raw_fd(target_raw) };
                    depth += 2;
                    continue;
                }
                if err.kind() == std::io::ErrorKind::NotFound {
                    let mk_rc =
                        unsafe { libc::mkdirat(cur_fd.as_raw_fd(), seg_c.as_ptr(), 0o700) };
                    if mk_rc != 0 {
                        let mk_err = std::io::Error::last_os_error();
                        if mk_err.kind() != std::io::ErrorKind::AlreadyExists {
                            return Err(StorageError::Io(mk_err));
                        }
                    }
                    let reopen_raw = unsafe {
                        libc::openat(
                            cur_fd.as_raw_fd(),
                            seg_c.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if reopen_raw < 0 {
                        let rerr = std::io::Error::last_os_error();
                        if rerr.raw_os_error() == Some(libc::ELOOP)
                            || rerr.raw_os_error() == Some(libc::ENOTDIR)
                        {
                            return Err(StorageError::UnsafePath(format!(
                                "cache path {} component '{}' is a symlink or non-directory",
                                path.display(),
                                seg.to_string_lossy()
                            )));
                        }
                        return Err(StorageError::Io(rerr));
                    }
                    cur_fd = unsafe { OwnedFd::from_raw_fd(reopen_raw) };
                    depth += 1;
                    continue;
                }
                if err.raw_os_error() == Some(libc::ELOOP)
                    || err.raw_os_error() == Some(libc::ENOTDIR)
                {
                    return Err(StorageError::UnsafePath(format!(
                        "cache path {} traverses symlink or non-directory at '{}'",
                        path.display(),
                        seg.to_string_lossy()
                    )));
                }
                return Err(StorageError::Io(err));
            }
        }
    }

    let (dev, ino) = verify_strict_private_dir_fd(cur_fd.as_raw_fd(), path)?;
    Ok((cur_fd, dev, ino))
}

/// Open a regular file read-only without following symlinks (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`).
pub fn open_nofollow_regular_readonly(path: &Path) -> Result<File, StorageError> {
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(StorageError::UnsupportedPlatform(
            "fail-closed no-follow regular file open requires Unix".to_string(),
        ))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let mut opts = OpenOptions::new();
        opts.read(true);
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);

        let file = opts.open(path)?;
        let meta = file.metadata()?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(StorageError::UnsafePath(format!(
                "path {} is not a regular file",
                path.display()
            )));
        }
        let uid = unsafe { libc::geteuid() };
        if meta.uid() != uid {
            return Err(StorageError::UnsafePath(format!(
                "path {} is not owned by current user",
                path.display()
            )));
        }
        Ok(file)
    }
}

/// Create a private temporary file (`O_CREAT | O_EXCL`, `0600` on Unix, no-follow).
pub fn create_private_tmp_file(path: &Path) -> Result<File, StorageError> {
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(StorageError::UnsupportedPlatform(
            "fail-closed private temporary file creation requires Unix".to_string(),
        ))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = OpenOptions::new();
        opts.create_new(true).read(true).write(true);
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        Ok(opts.open(path)?)
    }
}

/// Mark a finalized snapshot file read-only (`0400` on Unix) before syncing and renaming.
pub fn finalize_readonly_file(file: &File) -> Result<(), StorageError> {
    #[cfg(not(unix))]
    {
        let _ = file;
        Err(StorageError::UnsupportedPlatform(
            "fail-closed read-only snapshot finalization requires Unix".to_string(),
        ))
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o400) };
        if rc != 0 {
            return Err(StorageError::Io(std::io::Error::last_os_error()));
        }
        file.sync_all()?;
        Ok(())
    }
}

/// Fsync a directory to persist rename/unlink metadata on POSIX.
pub fn sync_dir(dir: &Path) -> Result<(), StorageError> {
    #[cfg(unix)]
    {
        let fd = open_dir_componentwise_nofollow(dir)?;
        let d = File::from(fd);
        d.sync_all()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Err(StorageError::UnsupportedPlatform(
            "durable directory fsync requires Unix".to_string(),
        ))
    }
}

pub struct PreparedManifestTmp(tempfile::NamedTempFile);

/// Pre-commit: create and fsync `.manifest.json.tmp.*` via `tempfile::NamedTempFile` (`0600` on Unix).
pub fn prepare_manifest_tmp(
    worktree_dir: &Path,
    manifest_bytes: &[u8],
) -> Result<PreparedManifestTmp, StorageError> {
    #[cfg(not(unix))]
    {
        let _ = (worktree_dir, manifest_bytes);
        Err(StorageError::UnsupportedPlatform(
            "fail-closed manifest preparation requires Unix".to_string(),
        ))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut named = tempfile::Builder::new()
            .prefix(".manifest.json.tmp.")
            .tempfile_in(worktree_dir)?;
        fs::set_permissions(named.path(), fs::Permissions::from_mode(0o600))?;
        named.write_all(manifest_bytes)?;
        named.as_file().sync_all()?;
        Ok(PreparedManifestTmp(named))
    }
}

/// Atomic Commit Point: replace `manifest.json` with prepared temporary file (`persist` = atomic replace).
pub fn commit_manifest_tmp(
    tmp: PreparedManifestTmp,
    manifest_path: &Path,
) -> Result<(), StorageError> {
    #[cfg(not(unix))]
    {
        let _ = (tmp, manifest_path);
        Err(StorageError::UnsupportedPlatform(
            "atomic manifest commit requires Unix".to_string(),
        ))
    }
    #[cfg(unix)]
    {
        tmp.0.persist(manifest_path).map_err(|e| StorageError::Io(e.error))?;
        Ok(())
    }
}

/// Post-commit durability confirmation (`sync_dir` on worktree directory).
pub fn confirm_dir_sync(worktree_dir: &Path) -> DurabilityStatus {
    match sync_dir(worktree_dir) {
        Ok(()) => DurabilityStatus::Confirmed,
        Err(e) => DurabilityStatus::DirSyncFailed {
            message: e.to_string(),
        },
    }
}

pub fn max_on_disk_generation_including_tmp(layout: &GraphWorktreeLayout) -> Result<u64, StorageError> {
    let entries = match fs::read_dir(&layout.snapshots_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(StorageError::Io(e)),
    };
    let mut max_gen = 0u64;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(g) = parse_gen_filename(name_str, ".jev")
            .or_else(|| parse_gen_filename(name_str, ".tmp"))
        {
            max_gen = max_gen.max(g);
        }
    }
    Ok(max_gen)
}

/// Clean orphaned `snapshots/*.tmp` files ONLY while caller holds `build.lock`.
pub fn cleanup_stale_tmp_under_lock(layout: &GraphWorktreeLayout) -> Result<usize, StorageError> {
    let entries = match fs::read_dir(&layout.snapshots_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(StorageError::Io(e)),
    };
    let mut removed = 0usize;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if parse_gen_filename(name_str, ".tmp").is_some() {
            match fs::remove_file(entry.path()) {
                Ok(()) => removed += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(StorageError::Io(e)),
            }
        }
    }
    Ok(removed)
}

/// Post-lock Safe GC (ADR-003 + P1-GC-2A4-01):
/// - Re-reads & validates `manifest.json` first; aborts with 0 deletions if missing or invalid.
/// - Never touches `*.tmp`.
/// - Protects `current_manifest_gen`, `published_by_me`, and `keep_recent` recent gens `<= upper_bound`.
/// - Strictly ignores any `gen > min(published_by_me, current_manifest_gen)`.
pub fn gc_old_generations(
    layout: &GraphWorktreeLayout,
    published_by_me: u64,
    keep_recent: usize,
) -> GcReport {
    gc_old_generations_with_unlink(layout, published_by_me, keep_recent, |p| fs::remove_file(p))
}

pub fn gc_old_generations_with_unlink<F>(
    layout: &GraphWorktreeLayout,
    published_by_me: u64,
    keep_recent: usize,
    mut unlink_fn: F,
) -> GcReport
where
    F: FnMut(&Path) -> std::io::Result<()>,
{
    let mut report = GcReport::default();
    let manifest = match layout.read_manifest() {
        Ok(Some(m)) => m,
        Ok(None) => {
            report
                .warnings
                .push("GC aborted: manifest.json missing".to_string());
            return report;
        }
        Err(e) => {
            report
                .warnings
                .push(format!("GC aborted: invalid manifest.json: {e}"));
            return report;
        }
    };

    let upper_bound = published_by_me.min(manifest.generation_id);
    let entries = match fs::read_dir(&layout.snapshots_dir) {
        Ok(rd) => rd,
        Err(e) => {
            report
                .warnings
                .push(format!("GC aborted: failed to read snapshots dir: {e}"));
            return report;
        }
    };

    let mut eligible_gens: Vec<(u64, PathBuf)> = Vec::new();
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                report.warnings.push(format!("GC dir entry error: {e}"));
                continue;
            }
        };
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(gen_id) = parse_gen_filename(name_str, ".jev") {
            if gen_id <= upper_bound {
                eligible_gens.push((gen_id, entry.path()));
            }
        }
    }

    eligible_gens.sort_by_key(|a| std::cmp::Reverse(a.0));
    let mut retained_set: BTreeSet<u64> = BTreeSet::new();
    retained_set.insert(manifest.generation_id);
    retained_set.insert(published_by_me);
    for (gen_id, _) in eligible_gens.iter().take(keep_recent.max(1)) {
        retained_set.insert(*gen_id);
    }

    for (gen_id, path) in eligible_gens {
        if gen_id < upper_bound && !retained_set.contains(&gen_id) {
            match unlink_fn(&path) {
                Ok(()) => report.deleted.push(gen_id),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e)
                    if e.raw_os_error() == Some(32)
                        || (cfg!(windows) && e.kind() == std::io::ErrorKind::PermissionDenied) =>
                {
                    report.skipped_in_use.push(gen_id);
                }
                Err(e) => {
                    report
                        .warnings
                        .push(format!("GC failed to remove gen-{gen_id:06}.jev: {e}"));
                }
            }
        } else {
            report.retained.push(gen_id);
        }
    }

    report.deleted.sort_unstable();
    report.retained.sort_unstable();
    report.skipped_in_use.sort_unstable();
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_manifest(gen_id: u64) -> GraphManifest {
        GraphManifest {
            schema_version: 1,
            generation_id: gen_id,
            snapshot_file: format!("snapshots/gen-{gen_id:06}.jev"),
            format_version: 2,
            abi_flags: 1,
            builder_semantics_ver: 1,
            payload_blake3: "0".repeat(64),
            git_oid_len: 0,
            git_head_oid_hex: String::new(),
            dirty_sig_hex: "0".repeat(32),
            built_at_unix: 1_764_096_000,
            file_count: 1,
            node_count: 1,
            edge_count: 0,
            ast_coverage_bps: 10_000,
        }
    }

    #[test]
    fn manifest_path_traversal_and_size_rejected() {
        let mut m = sample_manifest(1);
        m.snapshot_file = "../evil.jev".to_string();
        assert!(m.to_bounded_json_bytes().is_err());

        let m_ok = sample_manifest(42);
        let bytes = m_ok.to_bounded_json_bytes().unwrap();
        assert!(bytes.len() <= MAX_MANIFEST_BYTES);
        assert_eq!(GraphManifest::from_validated_json_bytes(&bytes).unwrap(), m_ok);
    }

    #[test]
    fn gc_abort_on_invalid_manifest_and_simulated_sharing_violation() {
        let tmp = TempDir::new().unwrap();
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_test").unwrap();
        layout.ensure_dirs().unwrap();
        for g in 1..=4u64 {
            fs::write(layout.snapshot_path(g), b"jev").unwrap();
        }

        // Missing manifest -> 0 deletions
        let r0 = gc_old_generations(&layout, 4, 2);
        assert!(r0.deleted.is_empty());
        assert!(!r0.warnings.is_empty());

        // Valid manifest at gen 4, keep_recent = 2 -> retains {4, 3}, deletes {1, 2}
        let m4 = sample_manifest(4);
        fs::write(&layout.manifest_file, m4.to_bounded_json_bytes().unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&layout.manifest_file, fs::Permissions::from_mode(0o600)).unwrap();
        }

        // Simulated Windows ERROR_SHARING_VIOLATION (OS error 32) on gen-000001.jev
        let r1 = gc_old_generations_with_unlink(&layout, 4, 2, |p| {
            if p.ends_with("gen-000001.jev") {
                Err(std::io::Error::from_raw_os_error(32))
            } else {
                fs::remove_file(p)
            }
        });
        assert_eq!(r1.deleted, vec![2]);
        assert_eq!(r1.skipped_in_use, vec![1]);
        assert_eq!(r1.retained, vec![3, 4]);
    }

    #[cfg(unix)]
    #[test]
    fn anchored_layout_validates_paths_aliases_and_rejects_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let layout = GraphWorktreeLayout::new(tmp.path(), "wt_anchored").unwrap();
        let anchored = layout.ensure_dirs_anchored().unwrap();
        assert_eq!(anchored.layout().worktree_id, "wt_anchored");
        assert!(anchored.read_manifest().unwrap().is_none());

        // macOS /var vs /private/var alias produces identical (dev, ino)
        if let Ok(canon_graphs) = std::fs::canonicalize(tmp.path()) {
            let layout_canon = GraphWorktreeLayout::new(&canon_graphs, "wt_anchored").unwrap();
            let anchored_canon = layout_canon.ensure_dirs_anchored().unwrap();
            assert_eq!(anchored.dev_ino(), anchored_canon.dev_ino());
        }

        // Mutated layout rejection
        let mut bad = layout.clone();
        bad.lock_file = tmp.path().join("other.lock");
        assert!(matches!(bad.ensure_dirs_anchored(), Err(StorageError::UnsafePath(_))));

        let mut bad_wt = layout.clone();
        bad_wt.worktree_id = "../escape".to_string();
        assert!(matches!(bad_wt.ensure_dirs_anchored(), Err(StorageError::UnsafePath(_))));

        // Symlink rejection on worktree_dir
        let tmp_sym = tempfile::tempdir().unwrap();
        let real_dir = tmp_sym.path().join("real_wt");
        std::fs::create_dir_all(&real_dir).unwrap();
        let sym_wt = GraphWorktreeLayout::new(tmp_sym.path(), "sym_wt").unwrap();
        symlink(&real_dir, &sym_wt.worktree_dir).unwrap();
        assert!(matches!(sym_wt.ensure_dirs_anchored(), Err(StorageError::UnsafePath(_))));

        // Symlink rejection on manifest.json and snapshots/gen-000001.jev
        let target = tmp.path().join("outside.bin");
        std::fs::write(&target, b"{}").unwrap();
        symlink(&target, &layout.manifest_file).unwrap();
        assert!(matches!(anchored.read_manifest(), Err(StorageError::UnsafePath(_))));
        symlink(&target, layout.snapshot_path(1)).unwrap();
        assert!(matches!(
            anchored.open_snapshot_nofollow("snapshots/gen-000001.jev"),
            Err(StorageError::UnsafePath(_))
        ));
    }
}