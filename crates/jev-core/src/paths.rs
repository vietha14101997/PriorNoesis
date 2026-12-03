use directories::{BaseDirs, ProjectDirs};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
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
    let raw = std::env::var(var).ok()?;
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

/// Ensure a directory exists with private 0700 permissions on Unix.
pub fn ensure_private_dir(path: &Path) -> Result<(), PathError> {
    fs::create_dir_all(path).map_err(|source| PathError::CreateDir {
        path: path.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn write_atomic_temp_rename(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<(), PathError> {
    let pid = std::process::id();
    let tid = format!("{:?}", std::thread::current().id());
    let clean_tid: String = tid.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{pid}.{clean_tid}"));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        #[cfg(unix)]
        if let Some(m) = mode {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(m))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(PathError::AtomicWrite {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

/// Atomically write a file in the same parent directory with 0600 permissions on Unix.
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), PathError> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    write_atomic_temp_rename(path, bytes, Some(0o600))
}

/// Atomically write a regular file without modifying existing parent directory permissions.
/// Refuses symlink or directory targets fail-closed and preserves existing Unix file mode when `mode` is `None`.
pub fn write_atomic_mode(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<(), PathError> {
    if let Some(parent) = path.parent() {
        if let Ok(md) = fs::symlink_metadata(parent) {
            if md.file_type().is_symlink() || !md.is_dir() {
                return Err(PathError::AtomicWrite {
                    path: path.to_path_buf(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("unsafe non-directory or symlink parent '{}'", parent.display()),
                    ),
                });
            }
        }
        fs::create_dir_all(parent).map_err(|source| PathError::CreateDir {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    let mut effective_mode = mode;
    match fs::symlink_metadata(path) {
        Ok(md) => {
            if md.file_type().is_symlink() || md.is_dir() {
                return Err(PathError::AtomicWrite {
                    path: path.to_path_buf(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("refusing to overwrite symlink or directory at '{}'", path.display()),
                    ),
                });
            }
            #[cfg(unix)]
            if effective_mode.is_none() {
                use std::os::unix::fs::PermissionsExt;
                effective_mode = Some(md.permissions().mode() & 0o777);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if effective_mode.is_none() {
                effective_mode = Some(0o644);
            }
        }
        Err(source) => {
            return Err(PathError::AtomicWrite {
                path: path.to_path_buf(),
                source,
            });
        }
    }

    write_atomic_temp_rename(path, bytes, effective_mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_as_workspace_routes_cache_outside_home() {
        if let Some(bd) = BaseDirs::new() {
            let home = bd.home_dir().to_path_buf();
            // Only assert when JEV_CACHE_DIR isn't externally set
            if std::env::var_os("JEV_CACHE_DIR").is_none() {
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
}
