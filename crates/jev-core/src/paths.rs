use directories::{BaseDirs, ProjectDirs};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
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

/// Canonicalize `path` via its nearest existing ancestor and re-append non-existent tail components.
pub fn canonical_nearest_existing(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = path.to_path_buf();
    loop {
        if let Ok(canon) = fs::canonicalize(&cur) {
            let mut out = canon;
            for seg in missing.into_iter().rev() {
                out.push(seg);
            }
            return out;
        }
        let Some(name) = cur.file_name().map(|n| n.to_os_string()) else {
            return path.to_path_buf();
        };
        missing.push(name);
        if !cur.pop() {
            return path.to_path_buf();
        }
    }
}

/// Return true if `path` (resolving symlinked existing ancestors) lies at or inside `canonical_workspace`.
pub fn path_is_within_workspace(path: &Path, canonical_workspace: &Path) -> bool {
    canonical_nearest_existing(path).starts_with(canonical_workspace)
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

/// Atomically write a file in the same parent directory with 0600 permissions on Unix.
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), PathError> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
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
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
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
}
