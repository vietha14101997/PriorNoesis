use directories::{BaseDirs, ProjectDirs};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PathError {
    #[error("failed to create directory {path}: {source}")]
    CreateDir {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed atomic write to {path}: {source}")]
    AtomicWrite {
        path: PathBuf,
        source: std::io::Error,
    },
}

/// Resolved 3-tier OS paths (Config / Durable Data / Rebuildable Cache) per ADR-002.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPaths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub api_key_file: PathBuf,
    pub policy_file: PathBuf,
    pub state_db_file: PathBuf,
    pub cache_db_file: PathBuf,
    pub backups_dir: PathBuf,
    pub migrations_dir: PathBuf,
    pub graphs_dir: PathBuf,
}

impl ResolvedPaths {
    /// Resolve 3-tier paths with optional workspace for HOME-as-workspace cache safety (IBC #6).
    pub fn resolve(workspace: Option<&Path>) -> Self {
        let base_dirs = BaseDirs::new();
        let proj_dirs = ProjectDirs::from("ai", "typesafe", "jev-suite");

        let home_dir = base_dirs
            .as_ref()
            .map(|b| b.home_dir().to_path_buf())
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
            .unwrap_or_else(std::env::temp_dir);

        let config_dir = env_path("JEV_CONFIG_DIR").unwrap_or_else(|| home_dir.join(".config").join("jev"));

        let data_dir = env_path("JEV_DATA_DIR").unwrap_or_else(|| {
            if let Some(ref pd) = proj_dirs {
                pd.data_local_dir().to_path_buf()
            } else if let Some(ref bd) = base_dirs {
                bd.data_local_dir().join("jev-suite")
            } else {
                home_dir.join(".local").join("share").join("jev-suite")
            }
        });

        let mut cache_dir = env_path("JEV_CACHE_DIR").unwrap_or_else(|| {
            if let Some(xdg) = env_path("XDG_CACHE_HOME") {
                xdg.join("jev-suite")
            } else if let Some(ref pd) = proj_dirs {
                pd.cache_dir().to_path_buf()
            } else if let Some(ref bd) = base_dirs {
                bd.cache_dir().join("jev-suite")
            } else {
                home_dir.join(".cache").join("jev-suite")
            }
        });

        // IBC #6 & L6-A1 (#56): If workspace canonicalizes to $HOME OR resolved fallback cache_dir
        // (no explicit JEV_CACHE_DIR or XDG_CACHE_HOME) lands inside canonical workspace, route cache
        // outside workspace into owner-private temp root. Explicit XDG_CACHE_HOME inside --repo is
        // preserved so CLI storage preflight rejects it fail-closed (IN_REPO_CACHE_BLOCKED).
        if env_path("JEV_CACHE_DIR").is_none() && env_path("XDG_CACHE_HOME").is_none() {
            if let Some(ws) = workspace {
                if let Ok(ws_canon) = fs::canonicalize(ws) {
                    let home_is_ws = fs::canonicalize(&home_dir)
                        .is_ok_and(|home_canon| ws_canon == home_canon);
                    if home_is_ws || path_is_within_workspace(&cache_dir, &ws_canon) {
                        cache_dir = owner_private_temp_cache_dir();
                    }
                }
            }
        }

        let api_key_file =
            env_path("JEV_API_KEY_FILE").unwrap_or_else(|| config_dir.join("api_key"));
        let policy_file =
            env_path("JEV_POLICY_FILE").unwrap_or_else(|| config_dir.join("policy.json"));
        let state_db_file = data_dir.join("state.sqlite");
        let cache_db_file = cache_dir.join("cache.sqlite");
        let backups_dir = data_dir.join("backups");
        let migrations_dir = data_dir.join("migrations");
        let graphs_dir = cache_dir.join("graphs");

        Self {
            config_dir,
            data_dir,
            cache_dir,
            api_key_file,
            policy_file,
            state_db_file,
            cache_db_file,
            backups_dir,
            migrations_dir,
            graphs_dir,
        }
    }
}

fn env_path(var: &str) -> Option<PathBuf> {
    let raw = crate::envcompat::var(var).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(expand_tilde(trimmed))
}

#[cfg(unix)]
pub fn current_euid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: POSIX `geteuid()` takes no arguments and is always safe to call.
    unsafe { geteuid() }
}

const MAX_SYMLINK_DEPTH: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PathResolutionError {
    #[error("symlink loop encountered while resolving path '{path}'")]
    SymlinkLoop { path: PathBuf },
    #[error("failed resolving path component '{path}': {message}")]
    MetadataFailure { path: PathBuf, message: String },
}

#[derive(Debug, Clone)]
enum PendingSeg {
    Parent,
    Normal(OsString),
}

fn push_root_prefix(resolved: &mut PathBuf, path: &Path) {
    for comp in path.components() {
        match comp {
            Component::Prefix(pref) => resolved.push(pref.as_os_str()),
            Component::RootDir => resolved.push(comp.as_os_str()),
            _ => break,
        }
    }
}

fn collect_relative_segs(path: &Path) -> Vec<PendingSeg> {
    let mut out = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
            Component::ParentDir => out.push(PendingSeg::Parent),
            Component::Normal(s) => out.push(PendingSeg::Normal(s.to_os_string())),
        }
    }
    out
}

/// Resolve `path` component-by-component, chasing intermediate and dangling leaf symlinks and
/// normalizing `..` segments over non-existent descendants. Fails closed on symlink loops or
/// non-`NotFound` metadata/permission errors.
pub fn resolve_path_fail_closed(path: &Path) -> Result<PathBuf, PathResolutionError> {
    let abs_input = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let cwd = std::env::current_dir().map_err(|e| PathResolutionError::MetadataFailure {
            path: path.to_path_buf(),
            message: format!("failed determining current_dir: {e}"),
        })?;
        cwd.join(path)
    };

    let mut resolved = PathBuf::new();
    push_root_prefix(&mut resolved, &abs_input);
    let mut queue: VecDeque<PendingSeg> = collect_relative_segs(&abs_input).into();
    let mut missing_depth: usize = 0;
    let mut symlink_hops: usize = 0;

    while let Some(seg) = queue.pop_front() {
        match seg {
            PendingSeg::Parent => {
                resolved.pop();
                missing_depth = missing_depth.saturating_sub(1);
            }
            PendingSeg::Normal(name) => {
                if missing_depth > 0 {
                    resolved.push(name);
                    missing_depth += 1;
                    continue;
                }
                let cand = resolved.join(&name);
                match fs::symlink_metadata(&cand) {
                    Ok(md) => {
                        if md.file_type().is_symlink() {
                            symlink_hops += 1;
                            if symlink_hops > MAX_SYMLINK_DEPTH {
                                return Err(PathResolutionError::SymlinkLoop { path: cand });
                            }
                            let target = fs::read_link(&cand).map_err(|e| {
                                PathResolutionError::MetadataFailure {
                                    path: cand.clone(),
                                    message: e.to_string(),
                                }
                            })?;
                            let target_segs = collect_relative_segs(&target);
                            if target.is_absolute() {
                                resolved = PathBuf::new();
                                push_root_prefix(&mut resolved, &target);
                                missing_depth = 0;
                            }
                            for tseg in target_segs.into_iter().rev() {
                                queue.push_front(tseg);
                            }
                        } else {
                            resolved = fs::canonicalize(&cand).map_err(|e| {
                                PathResolutionError::MetadataFailure {
                                    path: cand.clone(),
                                    message: e.to_string(),
                                }
                            })?;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        resolved = cand;
                        missing_depth += 1;
                    }
                    Err(e) => {
                        return Err(PathResolutionError::MetadataFailure {
                            path: cand,
                            message: e.to_string(),
                        });
                    }
                }
            }
        }
    }

    Ok(resolved)
}

/// Canonicalize `path` via its nearest existing ancestor and re-append non-existent tail components.
pub fn canonical_nearest_existing(path: &Path) -> PathBuf {
    resolve_path_fail_closed(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Return `Ok(true)` if `path` (resolving intermediate and dangling leaf symlinks and lexical `..`)
/// lies at or inside `canonical_workspace`, failing closed (`Err`) on loops or metadata errors.
pub fn path_is_within_workspace_checked(
    path: &Path,
    canonical_workspace: &Path,
) -> Result<bool, PathResolutionError> {
    let resolved_ws = resolve_path_fail_closed(canonical_workspace)?;
    let resolved_path = resolve_path_fail_closed(path)?;
    Ok(resolved_path.starts_with(&resolved_ws))
}

/// Return true if `path` (resolving symlinked ancestors/leaf targets) lies at or inside
/// `canonical_workspace`, or if containment resolution fails (fail-closed default).
pub fn path_is_within_workspace(path: &Path, canonical_workspace: &Path) -> bool {
    path_is_within_workspace_checked(path, canonical_workspace).unwrap_or(true)
}

/// Deterministic owner-private temporary cache root outside $HOME / workspace.
pub fn owner_private_temp_cache_dir() -> PathBuf {
    #[cfg(unix)]
    {
        std::env::temp_dir().join(format!("jev-cache-uid-{}", current_euid()))
    }
    #[cfg(not(unix))]
    {
        let disc = std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_else(|_| "user".to_string());
        std::env::temp_dir().join(format!("jev-cache-{disc}"))
    }
}

pub fn expand_tilde(raw: &str) -> PathBuf {
    if raw == "~" || raw.starts_with("~/") || raw.starts_with("~\\") {
        if let Some(bd) = BaseDirs::new() {
            let rest = raw.strip_prefix('~').unwrap_or("");
            let rest = rest.trim_start_matches(['/', '\\']);
            return if rest.is_empty() {
                bd.home_dir().to_path_buf()
            } else {
                bd.home_dir().join(rest)
            };
        }
    }
    PathBuf::from(raw)
}

/// Compute lowercase 64-char SHA-256 hex digest.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Resolve the active home directory, honoring `HOME` overrides on Unix before OS fallbacks.
pub fn resolve_home_dir() -> PathBuf {
    #[cfg(unix)]
    {
        if let Some(h) = env_path("HOME") {
            return h;
        }
    }
    BaseDirs::new()
        .map(|b| b.home_dir().to_path_buf())
        .or_else(|| env_path("HOME"))
        .unwrap_or_else(std::env::temp_dir)
}

/// Platform default directory for native binary placement (`~/.local/bin` on macOS/Linux).
pub fn default_bin_dir() -> PathBuf {
    #[cfg(unix)]
    {
        resolve_home_dir().join(".local").join("bin")
    }
    #[cfg(not(unix))]
    {
        BaseDirs::new()
            .map(|b| b.data_local_dir().join("jev-suite").join("bin"))
            .unwrap_or_else(|| resolve_home_dir().join(".local").join("bin"))
    }
}

/// Resolve installation binary directory with precedence:
/// explicit `--bin-dir` > `JEV_BIN_DIR` > platform default (`~/.local/bin` on macOS/Linux).
pub fn resolve_bin_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        if let Some(s) = p.to_str() {
            return expand_tilde(s);
        }
        return p.to_path_buf();
    }
    env_path("JEV_BIN_DIR").unwrap_or_else(default_bin_dir)
}

static TMP_ATOMIC_SEQ: AtomicU64 = AtomicU64::new(0);

fn ensure_safe_dir_ancestors(dir: &Path, private_leaf: bool) -> Result<(), PathError> {
    for anc in dir.ancestors() {
        if anc.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(anc) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    let is_macos_root_alias = cfg!(target_os = "macos")
                        && anc.parent() == Some(Path::new("/"))
                        && matches!(anc.file_name().and_then(|n| n.to_str()), Some("tmp" | "var" | "etc"));
                    if !is_macos_root_alias {
                        return Err(PathError::AtomicWrite {
                            path: dir.to_path_buf(),
                            source: std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                format!("unsafe symlink ancestor '{}'", anc.display()),
                            ),
                        });
                    }
                } else if !md.is_dir() {
                    return Err(PathError::AtomicWrite {
                        path: dir.to_path_buf(),
                        source: std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("unsafe non-directory ancestor '{}'", anc.display()),
                        ),
                    });
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(PathError::AtomicWrite {
                    path: dir.to_path_buf(),
                    source,
                });
            }
        }
    }
    fs::create_dir_all(dir).map_err(|source| PathError::CreateDir {
        path: dir.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    if private_leaf {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|source| {
            PathError::CreateDir {
                path: dir.to_path_buf(),
                source,
            }
        })?;
    }
    #[cfg(not(unix))]
    let _ = private_leaf;
    Ok(())
}

/// Ensure a directory exists with safe ancestry and private 0700 permissions on Unix.
pub fn ensure_private_dir(path: &Path) -> Result<(), PathError> {
    ensure_safe_dir_ancestors(path, true)
}

/// Validate that an existing file's security metadata can be safely replaced under a quiet host.
pub fn validate_existing_file_security(path: &Path, md: &fs::Metadata) -> std::io::Result<()> {
    if md.file_type().is_symlink() || !md.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing symlink or non-regular file at '{}'", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if md.nlink() > 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing to replace file with {} hardlinks at '{}'",
                    md.nlink(),
                    path.display()
                ),
            ));
        }
        if md.uid() != current_euid() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to replace file owned by uid {} (expected {}) at '{}'",
                    md.uid(),
                    current_euid(),
                    path.display()
                ),
            ));
        }
        if (md.permissions().mode() & 0o7000) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing to replace file with setuid/setgid/sticky mode bits at '{}'",
                    path.display()
                ),
            ));
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt as MacosMetadataExt;
        const UF_IMMUTABLE: u32 = 0x0000_0002;
        const SF_IMMUTABLE: u32 = 0x0002_0000;
        if (md.st_flags() & (UF_IMMUTABLE | SF_IMMUTABLE)) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("refusing to replace immutable file at '{}'", path.display()),
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn verify_fd_ownership_and_mode(
    file: &fs::File,
    expected_uid: u32,
    expected_gid: u32,
    expected_mode: Option<u32>,
) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let md = file.metadata()?;
    if !md.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "temporary replacement target is not a regular file",
        ));
    }
    if md.uid() != expected_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "owner UID mismatch before rename (expected {}, actual {})",
                expected_uid,
                md.uid()
            ),
        ));
    }
    if md.gid() != expected_gid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "group ownership GID mismatch before rename (expected {}, actual {})",
                expected_gid,
                md.gid()
            ),
        ));
    }
    if let Some(m) = expected_mode {
        let actual_m = md.permissions().mode() & 0o777;
        if actual_m != (m & 0o777) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "mode mismatch before rename (expected {:o}, actual {:o})",
                    m & 0o777,
                    actual_m
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn preserve_group_ownership(
    src_uid: u32,
    src_gid: u32,
    dst_file: &fs::File,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;
    let dst_md = dst_file.metadata()?;
    if dst_md.gid() != src_gid {
        extern "C" {
            fn fchown(fd: i32, owner: u32, group: u32) -> i32;
        }
        const NO_UID_CHANGE: u32 = u32::MAX;
        // SAFETY: `dst_file` is a valid open regular file descriptor; `u32::MAX` leaves UID unchanged per POSIX.
        let rc = unsafe { fchown(dst_file.as_raw_fd(), NO_UID_CHANGE, src_gid) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    verify_fd_ownership_and_mode(dst_file, src_uid, src_gid, None)
}

#[cfg(target_os = "macos")]
fn copy_macos_security_metadata(src_fd: &fs::File, dst_fd: &fs::File) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    const COPYFILE_ACL: u32 = 1 << 0;
    const COPYFILE_XATTR: u32 = 1 << 2;
    extern "C" {
        fn fcopyfile(
            from_fd: i32,
            to_fd: i32,
            state: *mut std::ffi::c_void,
            flags: u32,
        ) -> i32;
    }
    // SAFETY: Both file descriptors are open regular files owned by the current process;
    // `state` is null per <copyfile.h> documented contract.
    let rc = unsafe {
        fcopyfile(
            src_fd.as_raw_fd(),
            dst_fd.as_raw_fd(),
            std::ptr::null_mut(),
            COPYFILE_ACL | COPYFILE_XATTR,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn open_existing_source_checked(path: &Path) -> std::io::Result<Option<fs::File>> {
    match fs::symlink_metadata(path) {
        Ok(md) => {
            validate_existing_file_security(path, &md)?;
            let mut opts = OpenOptions::new();
            opts.read(true);
            #[cfg(target_os = "macos")]
            {
                use std::os::unix::fs::OpenOptionsExt;
                const O_NOFOLLOW: i32 = 0x0000_0100;
                opts.custom_flags(O_NOFOLLOW);
            }
            #[cfg(all(unix, not(target_os = "macos")))]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(0);
            }
            let file = opts.open(path)?;
            let fd_md = file.metadata()?;
            validate_existing_file_security(path, &fd_md)?;
            Ok(Some(file))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn write_atomic_with_temp_path(
    path: &Path,
    tmp_path: &Path,
    bytes: &[u8],
    effective_mode: u32,
    existing_src: Option<fs::File>,
) -> Result<(), PathError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Restrictive mode at inode creation time before writing any payload bytes.
        opts.mode(0o600);
    }
    let mut f = opts.open(tmp_path).map_err(|source| PathError::AtomicWrite {
        path: path.to_path_buf(),
        source,
    })?;

    // Only unlink `tmp_path` on failure because this call exclusively created it above.
    let write_res = (|| -> std::io::Result<()> {
        f.write_all(bytes)?;
        #[cfg(unix)]
        let expected_owner: Option<(u32, u32)> = {
            use std::os::unix::fs::MetadataExt;
            if let Some(ref src_fd) = existing_src {
                let src_md = src_fd.metadata()?;
                preserve_group_ownership(src_md.uid(), src_md.gid(), &f)?;
                Some((src_md.uid(), src_md.gid()))
            } else {
                None
            }
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(effective_mode))?;
        }
        #[cfg(not(unix))]
        let _ = effective_mode;
        #[cfg(target_os = "macos")]
        if let Some(ref src_fd) = existing_src {
            copy_macos_security_metadata(src_fd, &f)?;
        }
        f.sync_all()?;
        #[cfg(unix)]
        if let Some((expected_uid, expected_gid)) = expected_owner {
            verify_fd_ownership_and_mode(&f, expected_uid, expected_gid, Some(effective_mode))?;
        }
        drop(existing_src);
        drop(f);
        fs::rename(tmp_path, path)?;
        Ok(())
    })();

    if let Err(source) = write_res {
        let _ = fs::remove_file(tmp_path);
        return Err(PathError::AtomicWrite {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

fn write_atomic_temp_rename(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<(), PathError> {
    let existing_src = open_existing_source_checked(path).map_err(|source| PathError::AtomicWrite {
        path: path.to_path_buf(),
        source,
    })?;

    let effective_mode = match mode {
        Some(m) => m,
        None => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Some(ref f) = existing_src {
                    f.metadata()
                        .map_err(|source| PathError::AtomicWrite {
                            path: path.to_path_buf(),
                            source,
                        })?
                        .permissions()
                        .mode()
                        & 0o777
                } else {
                    0o644
                }
            }
            #[cfg(not(unix))]
            {
                0o644
            }
        }
    };

    let pid = std::process::id();
    let seq = TMP_ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{pid}.{seq}.{nanos}"));

    write_atomic_with_temp_path(path, &tmp_path, bytes, effective_mode, existing_src)
}

/// Atomically write a file in the same parent directory with 0600 permissions from creation on Unix.
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), PathError> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    write_atomic_temp_rename(path, bytes, Some(0o600))
}

/// Atomically write a regular file without modifying existing parent directory permissions.
/// Refuses symlink, hardlink, foreign-owner, special-mode, or unpreservable metadata targets fail-closed.
pub fn write_atomic_mode(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<(), PathError> {
    if let Some(parent) = path.parent() {
        ensure_safe_dir_ancestors(parent, false)?;
    }
    write_atomic_temp_rename(path, bytes, mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_as_workspace_routes_cache_outside_home() {
        if let Some(bd) = BaseDirs::new() {
            let home = bd.home_dir().to_path_buf();
            // Only assert when JEV_CACHE_DIR isn't externally set
            if crate::envcompat::var_os("JEV_CACHE_DIR").is_none() {
                let p = ResolvedPaths::resolve(Some(&home));
                assert!(!p.cache_dir.starts_with(&home));
            }
        }
    }

    #[test]
    fn write_atomic_mode_preserves_parent_and_file_mode_and_rejects_symlink() {
        let tmp = tempfile::TempDir::new().unwrap();
        let parent = tmp.path().join("host_dir");
        fs::create_dir_all(&parent).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let target = parent.join("cfg.json");
        write_atomic_mode(&target, b"{\"a\":1}\n", Some(0o640)).unwrap();
        write_atomic_mode(&target, b"{\"a\":2}\n", None).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"{\"a\":2}\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&parent).unwrap().permissions().mode() & 0o777, 0o755);
            assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o640);

            let outside = tmp.path().join("outside.txt");
            fs::write(&outside, b"keep").unwrap();
            let link = parent.join("link.json");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            assert!(write_atomic_mode(&link, b"bad", Some(0o644)).is_err());
            assert_eq!(fs::read(&outside).unwrap(), b"keep");
        }
    }

    #[test]
    fn exclusive_temp_path_never_truncates_follows_or_removes_preexisting() {
        let tmp = tempfile::TempDir::new().unwrap();
        let target = tmp.path().join("target.txt");
        let existing_tmp = tmp.path().join(".target.txt.tmp.preexisting");
        fs::write(&existing_tmp, b"keep-tmp").unwrap();

        let err = write_atomic_with_temp_path(&target, &existing_tmp, b"new", 0o600, None).unwrap_err();
        assert!(err.to_string().contains("failed atomic write"));
        assert!(!target.exists());
        assert_eq!(fs::read(&existing_tmp).unwrap(), b"keep-tmp");

        #[cfg(unix)]
        {
            let outside = tmp.path().join("outside.txt");
            fs::write(&outside, b"outside-keep").unwrap();
            let link_tmp = tmp.path().join(".target.txt.tmp.link");
            std::os::unix::fs::symlink(&outside, &link_tmp).unwrap();
            assert!(write_atomic_with_temp_path(&target, &link_tmp, b"new", 0o600, None).is_err());
            assert!(fs::symlink_metadata(&link_tmp).unwrap().file_type().is_symlink());
            assert_eq!(fs::read(&outside).unwrap(), b"outside-keep");
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_hardlinks_special_bits_and_writes_private_mode() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::TempDir::new().unwrap();
        let priv_file = tmp.path().join("priv_dir/secret.key");
        write_private_atomic(&priv_file, b"top-secret").unwrap();
        assert_eq!(fs::metadata(&priv_file).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(
            fs::metadata(priv_file.parent().unwrap()).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let hard_a = tmp.path().join("hard_a.json");
        let hard_b = tmp.path().join("hard_b.json");
        fs::write(&hard_a, b"orig").unwrap();
        fs::hard_link(&hard_a, &hard_b).unwrap();
        assert!(write_atomic_mode(&hard_a, b"mutated", None).is_err());
        assert_eq!(fs::read(&hard_a).unwrap(), b"orig");
        assert_eq!(fs::read(&hard_b).unwrap(), b"orig");

        let sgid_file = tmp.path().join("sgid.json");
        fs::write(&sgid_file, b"sgid-orig").unwrap();
        fs::set_permissions(&sgid_file, fs::Permissions::from_mode(0o2640)).unwrap();
        if (fs::metadata(&sgid_file).unwrap().permissions().mode() & 0o7000) != 0 {
            assert!(write_atomic_mode(&sgid_file, b"overwrite", None).is_err());
            assert_eq!(fs::read(&sgid_file).unwrap(), b"sgid-orig");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_preserves_xattr_and_acl_across_atomic_replace() {
        use std::ffi::CString;
        extern "C" {
            fn setxattr(
                path: *const std::ffi::c_char,
                name: *const std::ffi::c_char,
                value: *const std::ffi::c_void,
                size: usize,
                position: u32,
                options: i32,
            ) -> i32;
            fn getxattr(
                path: *const std::ffi::c_char,
                name: *const std::ffi::c_char,
                value: *mut std::ffi::c_void,
                size: usize,
                position: u32,
                options: i32,
            ) -> isize;
            fn acl_get_file(path: *const std::ffi::c_char, acl_type: i32) -> *mut std::ffi::c_void;
            fn acl_free(obj: *mut std::ffi::c_void) -> i32;
        }
        const ACL_TYPE_EXTENDED: i32 = 0x0000_0100;

        let tmp = tempfile::TempDir::new().unwrap();
        let target = tmp.path().join("meta.json");
        fs::write(&target, b"v1").unwrap();

        let c_path = CString::new(target.to_string_lossy().as_bytes()).unwrap();
        let c_name = CString::new("user.jev_meta").unwrap();
        let val = b"keep-xattr-v1";
        let set_rc = unsafe {
            setxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                val.as_ptr().cast(),
                val.len(),
                0,
                0,
            )
        };
        assert_eq!(set_rc, 0);

        let chmod_acl = std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow read", target.to_str().unwrap()])
            .status()
            .unwrap();
        let had_acl = if chmod_acl.success() {
            let acl = unsafe { acl_get_file(c_path.as_ptr(), ACL_TYPE_EXTENDED) };
            let non_null = !acl.is_null();
            if non_null {
                unsafe { acl_free(acl) };
            }
            non_null
        } else {
            false
        };

        write_atomic_mode(&target, b"v2", Some(0o640)).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"v2");

        let mut buf = [0u8; 64];
        let got_len = unsafe {
            getxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                0,
            )
        };
        assert_eq!(got_len, val.len() as isize);
        assert_eq!(&buf[..val.len()], val);

        if had_acl {
            let acl_after = unsafe { acl_get_file(c_path.as_ptr(), ACL_TYPE_EXTENDED) };
            assert!(!acl_after.is_null(), "extended ACL must be preserved across replacement");
            unsafe { acl_free(acl_after) };
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_group_ownership_preservation_and_refusal() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::os::unix::io::AsRawFd;

        extern "C" {
            fn getgroups(gidsetsize: i32, grouplist: *mut u32) -> i32;
            fn fchown(fd: i32, owner: u32, group: u32) -> i32;
        }

        let tmp = tempfile::TempDir::new().unwrap();
        let target = tmp.path().join("group_cfg.json");
        fs::write(&target, b"v1").unwrap();
        let parent_gid = fs::metadata(tmp.path()).unwrap().gid();

        // If the current user belongs to a supplementary GID different from `parent_gid`,
        // assign that supplementary GID cleanly without sudo and verify atomic replacement keeps it.
        let n_groups = unsafe { getgroups(0, std::ptr::null_mut()) };
        let mut gids = if n_groups > 0 {
            vec![0u32; n_groups as usize]
        } else {
            Vec::new()
        };
        if !gids.is_empty() {
            let got = unsafe { getgroups(n_groups, gids.as_mut_ptr()) };
            if got > 0 {
                gids.truncate(got as usize);
            } else {
                gids.clear();
            }
        }
        if let Some(&alt_gid) = gids.iter().find(|&&g| g != parent_gid) {
            let f = fs::File::open(&target).unwrap();
            let rc = unsafe { fchown(f.as_raw_fd(), u32::MAX, alt_gid) };
            if rc == 0 {
                drop(f);
                assert_eq!(fs::metadata(&target).unwrap().gid(), alt_gid);
                write_atomic_mode(&target, b"v2-keep-gid", Some(0o640)).unwrap();
                let after = fs::metadata(&target).unwrap();
                assert_eq!(after.gid(), alt_gid);
                assert_eq!(after.permissions().mode() & 0o777, 0o640);
            }
        }

        // Deterministic unit control: pre-rename group mismatch must always fail closed,
        // and unprivileged fchown to an unowned GID must refuse replacement.
        let probe = tmp.path().join("probe.tmp");
        let probe_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)
            .unwrap();
        let actual_gid = probe_file.metadata().unwrap().gid();
        let impossible_gid = actual_gid.wrapping_add(13_371);
        let mismatch_err =
            verify_fd_ownership_and_mode(&probe_file, current_euid(), impossible_gid, None)
                .unwrap_err();
        assert_eq!(mismatch_err.kind(), std::io::ErrorKind::PermissionDenied);

        if current_euid() != 0 && !gids.contains(&impossible_gid) {
            let unpriv_err =
                preserve_group_ownership(current_euid(), impossible_gid, &probe_file).unwrap_err();
            assert!(matches!(
                unpriv_err.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::InvalidInput
            ));
        }
    }
}
