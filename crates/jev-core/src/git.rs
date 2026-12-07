use crate::short_sha256_16;
use directories::BaseDirs;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc, Arc, LazyLock, OnceLock,
};
use std::time::{Duration, Instant};

static SKIP_SCAN_DIRS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        ".git",
        ".agents",
        ".gemini",
        ".devin",
        ".claude",
        ".codex",
        ".cursor",
        ".windsurf",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        "graphify-out",
        ".next",
        "coverage",
        ".pytest_cache",
        ".mypy_cache",
        "vendor",
        "target",
        ".tox",
    ]
    .into_iter()
    .collect()
});

static COMMIT_SHA_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9a-fA-F]{7,64}$").expect("valid regex"));

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubRepoSnapshot {
    pub name: String,
    pub branch: String,
    pub head_sha: String,
    pub dirty_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSnapshot {
    pub repo_root: String,
    pub state_key: String,
    pub branch: String,
    pub head_sha: String,
    pub head_full_sha: String,
    pub dirty_count: usize,
    pub sub_repos: Vec<SubRepoSnapshot>,
    pub is_direct_git: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreContext {
    pub effective_code_root: PathBuf,
    pub store_key: String,
    pub store_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitVerification {
    pub commit_exists: bool,
    pub oid: Option<String>,
    pub touches_anchor: bool,
    pub touched_files: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AncestryStatus {
    Ancestor,
    NonAncestor,
    Unknown,
}

pub fn nearest_git_or_cwd(start: Option<&Path>) -> String {
    let cur_raw = match start {
        Some(p) => p.to_path_buf(),
        None => match std::env::current_dir() {
            Ok(d) => d,
            Err(_) => return String::new(),
        },
    };
    let mut cur = fs::canonicalize(&cur_raw).unwrap_or(cur_raw);
    if cur.is_file() {
        if let Some(p) = cur.parent() {
            cur = p.to_path_buf();
        }
    }
    if let Some(gr) = find_nearest_git_root(&cur) {
        return gr.to_string_lossy().into_owned();
    }
    cur.to_string_lossy().into_owned()
}

pub fn find_nearest_git_root(start: &Path) -> Option<PathBuf> {
    let mut cur = fs::canonicalize(start).unwrap_or_else(|_| start.to_path_buf());
    if cur.is_file() {
        cur = cur.parent()?.to_path_buf();
    }
    let home = BaseDirs::new().and_then(|b| fs::canonicalize(b.home_dir()).ok());
    let mut cursor: Option<&Path> = Some(&cur);
    while let Some(folder) = cursor {
        if let Some(ref h) = home {
            if folder == h {
                break;
            }
        }
        if folder.parent().is_none() {
            break;
        }
        if folder.join(".git").exists() {
            return Some(folder.to_path_buf());
        }
        cursor = folder.parent();
    }
    None
}

/// Resolve `($GIT_DIR, $GIT_COMMON_DIR)` name-agnostically across linked worktrees using `gix-discover` or `.git` files.
pub fn resolve_git_dirs(git_root: &Path) -> Option<(PathBuf, PathBuf)> {
    let gdir = if let Ok((repo_path, _trust)) = gix_discover::upwards(git_root) {
        let (dir, _) = repo_path.into_repository_and_work_tree_directories();
        let canon = fs::canonicalize(&dir).unwrap_or(dir);
        canon.is_dir().then_some(canon)
    } else {
        None
    }
    .or_else(|| {
        let git_entry = git_root.join(".git");
        if git_entry.is_dir() {
            Some(fs::canonicalize(&git_entry).unwrap_or(git_entry))
        } else if git_entry.is_file() {
            fs::read_to_string(&git_entry).ok().and_then(|txt| {
                let trimmed = txt.trim();
                let rest = trimmed.strip_prefix("gitdir:")?.trim();
                let cand = git_root.join(rest);
                let canon = fs::canonicalize(&cand).unwrap_or(cand);
                canon.is_dir().then_some(canon)
            })
        } else {
            None
        }
    })?;

    let commondir_file = gdir.join("commondir");
    if commondir_file.is_file() {
        if let Ok(rel) = fs::read_to_string(&commondir_file) {
            let rel_t = rel.trim();
            if !rel_t.is_empty() {
                let cpath = fs::canonicalize(gdir.join(rel_t)).unwrap_or_else(|_| gdir.join(rel_t));
                if cpath.is_dir() {
                    return Some((gdir, cpath));
                }
            }
        }
    }
    Some((gdir.clone(), gdir))
}

/// Resolve `$GIT_COMMON_DIR` name-agnostically across linked worktrees using `gix-discover` or `.git` files.
pub fn resolve_git_common_dir(git_root: &Path) -> Option<PathBuf> {
    resolve_git_dirs(git_root).map(|(_, common)| common)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedChildRepoDiscovery {
    pub repos: Vec<(String, PathBuf)>,
    pub dirs_visited: usize,
    pub entries_scanned: usize,
    pub truncated: bool,
}

pub fn discover_child_git_repos_bounded(
    container: &Path,
    max_depth: usize,
    max_repos: usize,
    max_dirs: usize,
    max_entries: usize,
) -> BoundedChildRepoDiscovery {
    let mut found = Vec::new();
    let mut dirs_visited = 0usize;
    let mut entries_scanned = 0usize;
    let mut truncated = false;
    if !container.is_dir() {
        return BoundedChildRepoDiscovery {
            repos: found,
            dirs_visited,
            entries_scanned,
            truncated,
        };
    }
    if max_repos == 0 || max_dirs == 0 || max_entries == 0 || max_depth == 0 {
        return BoundedChildRepoDiscovery {
            repos: found,
            dirs_visited,
            entries_scanned,
            truncated: true,
        };
    }

    #[allow(clippy::too_many_arguments)]
    fn walk(
        root: &Path,
        cur: &Path,
        depth: usize,
        max_depth: usize,
        max_repos: usize,
        max_dirs: usize,
        max_entries: usize,
        out: &mut Vec<(String, PathBuf)>,
        dirs_visited: &mut usize,
        entries_scanned: &mut usize,
        truncated: &mut bool,
    ) {
        if depth > max_depth {
            return;
        }
        if out.len() >= max_repos || *dirs_visited >= max_dirs || *entries_scanned >= max_entries {
            *truncated = true;
            return;
        }
        *dirs_visited += 1;
        let Ok(mut rd) = fs::read_dir(cur) else {
            *truncated = true;
            return;
        };
        let mut children: Vec<PathBuf> = Vec::new();
        while let Some(item) = rd.next() {
            if *entries_scanned >= max_entries {
                *truncated = true;
                break;
            }
            *entries_scanned += 1;
            let Ok(entry) = item else {
                continue;
            };
            let path = entry.path();
            if path.is_dir() {
                children.push(path);
            }
        }
        children.sort();
        for child in children {
            let Some(name) = child.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if SKIP_SCAN_DIRS.contains(name) {
                continue;
            }
            if name.starts_with('.') && name != ".trees" && name != ".worktrees" {
                continue;
            }
            if out.len() >= max_repos {
                *truncated = true;
                return;
            }
            if child.join(".git").exists() {
                if let Ok(rel) = child.strip_prefix(root) {
                    let rel_posix = rel.to_string_lossy().replace('\\', "/");
                    out.push((rel_posix, child));
                }
            } else if depth < max_depth {
                if *dirs_visited >= max_dirs || *entries_scanned >= max_entries {
                    *truncated = true;
                    return;
                }
                walk(
                    root,
                    &child,
                    depth + 1,
                    max_depth,
                    max_repos,
                    max_dirs,
                    max_entries,
                    out,
                    dirs_visited,
                    entries_scanned,
                    truncated,
                );
            }
        }
    }

    walk(
        container,
        container,
        1,
        max_depth,
        max_repos,
        max_dirs,
        max_entries,
        &mut found,
        &mut dirs_visited,
        &mut entries_scanned,
        &mut truncated,
    );
    BoundedChildRepoDiscovery {
        repos: found,
        dirs_visited,
        entries_scanned,
        truncated,
    }
}

pub fn discover_child_git_repos(container: &Path, max_depth: usize) -> Vec<(String, PathBuf)> {
    discover_child_git_repos_bounded(container, max_depth, usize::MAX, usize::MAX, usize::MAX).repos
}

fn resolve_direct_git_store_context_canonical(target: &Path) -> Option<StoreContext> {
    let git_root = find_nearest_git_root(target)?;
    let key = match resolve_git_common_dir(&git_root) {
        Some(cdir) => format!("git::{}", cdir.display()),
        None => format!("git::{}", git_root.display()),
    };
    let digest = short_sha256_16(&key);
    Some(StoreContext {
        effective_code_root: git_root,
        store_key: key,
        store_digest: digest,
    })
}

/// Resolve authoritative `StoreContext` ONLY when `repo_or_path` is directly inside a Git repository
/// (zero container directory enumeration).
pub fn resolve_direct_git_store_context(repo_or_path: &Path) -> Option<StoreContext> {
    let target = fs::canonicalize(repo_or_path).unwrap_or_else(|_| repo_or_path.to_path_buf());
    resolve_direct_git_store_context_canonical(&target)
}

fn build_container_store_context(base_dir: PathBuf, child_roots: &[(String, PathBuf)]) -> StoreContext {
    let mut common_dirs: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut seen = HashSet::new();
    for (_, cr) in child_roots {
        if let Some(cd) = resolve_git_common_dir(cr) {
            let cd_s = cd.to_string_lossy().into_owned();
            if seen.insert(cd_s) {
                common_dirs.push((cr.clone(), cd));
            }
        }
    }

    if common_dirs.len() == 1 {
        let primary_cr = child_roots
            .iter()
            .find(|(_, cr)| cr.join(".git").is_dir())
            .map(|(_, cr)| cr.clone())
            .unwrap_or_else(|| common_dirs[0].0.clone());
        let key = format!("git::{}", common_dirs[0].1.display());
        let digest = short_sha256_16(&key);
        return StoreContext {
            effective_code_root: primary_cr,
            store_key: key,
            store_digest: digest,
        };
    }

    let key = format!("dir::{}", base_dir.display());
    let digest = short_sha256_16(&key);
    StoreContext {
        effective_code_root: base_dir,
        store_key: key,
        store_digest: digest,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedStoreContextResolution {
    pub resolved: Option<StoreContext>,
    pub discovered_child_repos: Vec<PathBuf>,
    pub dirs_visited: usize,
    pub entries_scanned: usize,
    pub truncated: bool,
}

/// Bounded automatic store-context resolution: never infers a container-level `git::` or `dir::`
/// namespace when directory discovery was truncated (`resolved: None`), while returning all
/// independently discovered child `.git` repositories.
pub fn resolve_store_context_bounded_detailed(
    repo_or_path: &Path,
    max_depth: usize,
    max_repos: usize,
    max_dirs: usize,
    max_entries: usize,
) -> BoundedStoreContextResolution {
    let target = fs::canonicalize(repo_or_path).unwrap_or_else(|_| repo_or_path.to_path_buf());
    if let Some(ctx) = resolve_direct_git_store_context_canonical(&target) {
        return BoundedStoreContextResolution {
            resolved: Some(ctx),
            discovered_child_repos: Vec::new(),
            dirs_visited: 0,
            entries_scanned: 0,
            truncated: false,
        };
    }

    let base_dir = if target.is_file() {
        target.parent().unwrap_or(&target).to_path_buf()
    } else {
        target
    };
    let disc = discover_child_git_repos_bounded(&base_dir, max_depth, max_repos, max_dirs, max_entries);
    let discovered_child_repos: Vec<PathBuf> = disc.repos.iter().map(|(_, p)| p.clone()).collect();
    let resolved = if disc.truncated {
        None
    } else {
        Some(build_container_store_context(base_dir, &disc.repos))
    };
    BoundedStoreContextResolution {
        resolved,
        discovered_child_repos,
        dirs_visited: disc.dirs_visited,
        entries_scanned: disc.entries_scanned,
        truncated: disc.truncated,
    }
}

pub fn resolve_store_context_bounded(
    repo_or_path: &Path,
    max_depth: usize,
    max_repos: usize,
    max_dirs: usize,
    max_entries: usize,
) -> BoundedStoreContextResolution {
    resolve_store_context_bounded_detailed(repo_or_path, max_depth, max_repos, max_dirs, max_entries)
}

/// Authoritative shared workspace namespace resolver: preserves complete container child-repo
/// inspection without introducing truncation-dependent durable namespace drift.
pub fn resolve_store_context(repo_or_path: &Path) -> StoreContext {
    let target = fs::canonicalize(repo_or_path).unwrap_or_else(|_| repo_or_path.to_path_buf());
    if let Some(ctx) = resolve_direct_git_store_context_canonical(&target) {
        return ctx;
    }

    let base_dir = if target.is_file() {
        target.parent().unwrap_or(&target).to_path_buf()
    } else {
        target
    };
    let child_roots = discover_child_git_repos(&base_dir, 2);
    build_container_store_context(base_dir, &child_roots)
}

fn inspect_single_git(git_root: &Path, include_dirty: bool) -> (String, String, String, usize) {
    let mut branch = "HEAD".to_string();
    let mut head_short = String::new();
    let mut head_full = String::new();
    let mut dirty = 0usize;
    let mut gix_ok = false;

    if let Ok((repo_path, _)) = gix_discover::upwards(git_root) {
        let (git_dir, _) = repo_path.into_repository_and_work_tree_directories();
        let common_dir = resolve_git_common_dir(git_root).unwrap_or_else(|| git_dir.clone());
        let store = gix_ref::file::Store::at(
            common_dir,
            gix_ref::store::init::Options::default(),
        );
        // Read HEAD from git_dir (per-worktree HEAD!)
        if let Ok(head_txt) = fs::read_to_string(git_dir.join("HEAD")) {
            gix_ok = true;
            let t = head_txt.trim();
            if let Some(ref_name) = t.strip_prefix("ref: ") {
                let ref_name = ref_name.trim();
                branch = ref_name
                    .strip_prefix("refs/heads/")
                    .unwrap_or(ref_name)
                    .to_string();
                if let Ok(Some(r)) = store.try_find(ref_name) {
                    if let Some(id) = r.target.try_id() {
                        head_full = id.to_string();
                        head_short = head_full.chars().take(7).collect();
                    }
                }
            } else if t.len() >= 7 && t.chars().all(|c| c.is_ascii_hexdigit()) {
                head_full = t.to_string();
                head_short = t.chars().take(7).collect();
            }
        }
    }

    if !gix_ok {
        if let Ok(out) = Command::new("git")
            .args(["-C", &git_root.to_string_lossy(), "rev-parse", "--abbrev-ref", "HEAD"])
            .output()
        {
            if out.status.success() {
                let b = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !b.is_empty() {
                    branch = b;
                }
            }
        }
        if let Ok(out) = Command::new("git")
            .args(["-C", &git_root.to_string_lossy(), "rev-parse", "HEAD"])
            .output()
        {
            if out.status.success() {
                let h = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !h.is_empty() {
                    head_full = h.clone();
                    head_short = h.chars().take(7).collect();
                }
            }
        }
    }

    if include_dirty {
        if let Ok(out) = Command::new("git")
            .args(["-C", &git_root.to_string_lossy(), "status", "--porcelain"])
            .output()
        {
            if out.status.success() {
                dirty = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .filter(|ln| !ln.trim().is_empty())
                    .count();
            }
        }
    }

    (branch, head_short, head_full, dirty)
}

/// Capture git state for a workspace root. Set `include_dirty = false` on hot hook paths to avoid spawning `git status`.
pub fn git_snapshot(root: &Path, include_dirty: bool) -> GitSnapshot {
    let canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let root_str = canon.to_string_lossy().into_owned();
    if canon.join(".git").exists() {
        let (branch, head_sha, head_full_sha, dirty_count) = inspect_single_git(&canon, include_dirty);
        return GitSnapshot {
            repo_root: root_str.clone(),
            state_key: format!("{root_str}::{branch}"),
            branch,
            head_sha,
            head_full_sha,
            dirty_count,
            sub_repos: Vec::new(),
            is_direct_git: true,
        };
    }

    let sub_candidates = discover_child_git_repos(&canon, 2);
    if !sub_candidates.is_empty() {
        let mut sub_repos = Vec::new();
        for (rel_name, sroot) in sub_candidates.into_iter().take(12) {
            let (b, h, _, d) = inspect_single_git(&sroot, include_dirty);
            sub_repos.push(SubRepoSnapshot {
                name: rel_name,
                branch: b,
                head_sha: h,
                dirty_count: d,
            });
        }
        let branch_summary: String = sub_repos
            .iter()
            .take(4)
            .map(|sr| format!("{}:{}", sr.name, sr.branch))
            .collect::<Vec<_>>()
            .join(", ");
        let sha_summary: String = sub_repos
            .iter()
            .take(4)
            .filter(|sr| !sr.head_sha.is_empty())
            .map(|sr| format!("{}@{}", sr.name, sr.head_sha))
            .collect::<Vec<_>>()
            .join(", ");
        let total_dirty: usize = sub_repos.iter().map(|sr| sr.dirty_count).sum();
        return GitSnapshot {
            repo_root: root_str.clone(),
            state_key: format!("{root_str}::__multi_workspace__"),
            branch: format!("workspace[{branch_summary}]"),
            head_sha: sha_summary,
            head_full_sha: String::new(),
            dirty_count: total_dirty,
            sub_repos,
            is_direct_git: false,
        };
    }

    GitSnapshot {
        repo_root: root_str.clone(),
        state_key: format!("{root_str}::default"),
        branch: "default".to_string(),
        head_sha: String::new(),
        head_full_sha: String::new(),
        dirty_count: 0,
        sub_repos: Vec::new(),
        is_direct_git: false,
    }
}

pub fn list_dirty_files(root: &Path) -> Vec<String> {
    let mut files = Vec::new();
    if let Ok(out) = Command::new("git")
        .args(["-C", &root.to_string_lossy(), "status", "--porcelain"])
        .output()
    {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if line.len() > 3 {
                    let rel = line[3..]
                        .trim()
                        .split(" -> ")
                        .last()
                        .unwrap_or("")
                        .trim_matches('"')
                        .to_string();
                    if !rel.is_empty() && !rel.starts_with("graphify-out") {
                        files.push(rel);
                        if files.len() >= 8 {
                            break;
                        }
                    }
                }
            }
        }
    }
    files
}

fn parse_nul_name_status(raw_bytes: &[u8]) -> HashSet<String> {
    let tokens: Vec<&[u8]> = raw_bytes.split(|&b| b == 0).filter(|t| !t.is_empty()).collect();
    let mut touched = HashSet::new();
    let mut idx = 0usize;
    while idx < tokens.len() {
        let status = String::from_utf8_lossy(tokens[idx]);
        idx += 1;
        let code = status.chars().next().unwrap_or(' ').to_ascii_uppercase();
        if code == 'R' || code == 'C' {
            if idx + 1 < tokens.len() {
                let old_p = String::from_utf8_lossy(tokens[idx])
                    .replace('\\', "/")
                    .trim_start_matches("./")
                    .to_string();
                let new_p = String::from_utf8_lossy(tokens[idx + 1])
                    .replace('\\', "/")
                    .trim_start_matches("./")
                    .to_string();
                if !old_p.is_empty() {
                    touched.insert(old_p);
                }
                if !new_p.is_empty() {
                    touched.insert(new_p);
                }
                idx += 2;
            } else {
                break;
            }
        } else if idx < tokens.len() {
            let p = String::from_utf8_lossy(tokens[idx])
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_string();
            if !p.is_empty() {
                touched.insert(p);
            }
            idx += 1;
        } else {
            break;
        }
    }
    touched
}

pub fn verify_commit_reference(
    repo_root: &Path,
    raw_sha: &str,
    anchor_files: &HashSet<String>,
) -> CommitVerification {
    if !COMMIT_SHA_RE.is_match(raw_sha) {
        return CommitVerification {
            commit_exists: false,
            oid: None,
            touches_anchor: false,
            touched_files: Vec::new(),
        };
    }
    let root_s = repo_root.to_string_lossy().into_owned();
    let Ok(out) = Command::new("git")
        .args(["-C", &root_s, "rev-parse", "--verify", "--quiet", &format!("{raw_sha}^{{commit}}")])
        .output()
    else {
        return CommitVerification {
            commit_exists: false,
            oid: None,
            touches_anchor: false,
            touched_files: Vec::new(),
        };
    };
    if !out.status.success() {
        return CommitVerification {
            commit_exists: false,
            oid: None,
            touches_anchor: false,
            touched_files: Vec::new(),
        };
    }
    let oid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if oid.is_empty() {
        return CommitVerification {
            commit_exists: false,
            oid: None,
            touches_anchor: false,
            touched_files: Vec::new(),
        };
    }

    let parent_count = Command::new("git")
        .args(["-C", &root_s, "rev-list", "--parents", "-n", "1", &oid])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).split_whitespace().count())
        .unwrap_or(1);

    let diff_out = if parent_count >= 3 {
        Command::new("git")
            .args([
                "-C",
                &root_s,
                "diff",
                "--name-status",
                "-M",
                "-z",
                &format!("{oid}^1"),
                &oid,
            ])
            .output()
    } else {
        Command::new("git")
            .args([
                "-C",
                &root_s,
                "diff-tree",
                "--root",
                "--no-commit-id",
                "--name-status",
                "-M",
                "-r",
                "-z",
                &oid,
            ])
            .output()
    };

    let touched = match diff_out {
        Ok(o) if o.status.success() && !o.stdout.is_empty() => parse_nul_name_status(&o.stdout),
        _ => HashSet::new(),
    };

    let norm_anchors: HashSet<String> = anchor_files
        .iter()
        .filter(|f| !f.is_empty())
        .map(|f| f.replace('\\', "/").trim_start_matches("./").to_string())
        .collect();
    let touches_anchor = !norm_anchors.is_empty() && norm_anchors.intersection(&touched).next().is_some();
    let mut touched_files: Vec<String> = touched.into_iter().collect();
    touched_files.sort();
    touched_files.truncate(40);

    CommitVerification {
        commit_exists: true,
        oid: Some(oid),
        touches_anchor,
        touched_files,
    }
}

pub const MIN_GIT_NO_LAZY_FETCH_VERSION: (u32, u32, u32) = (2, 38, 0);

static CACHED_LOCAL_GIT_VERSION: OnceLock<(u32, u32, u32)> = OnceLock::new();
static CACHED_GIT_ALLOW_PROTOCOL_ENFORCED: OnceLock<bool> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GitLocalConfigSafety {
    PlainLocal,
    RequiresStrictGuard,
    UnverifiedFailClosed,
}

fn build_isolated_local_git_command(
    repo_root: Option<&Path>,
    args: &[&str],
    allow_protocol_val: &str,
) -> Command {
    let mut cmd = Command::new("git");
    for var in [
        "GIT_CONFIG",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_GLOBAL",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_PROXY_COMMAND",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "GIT_EXEC_PATH",
    ] {
        cmd.env_remove(var);
    }
    cmd.env("GIT_ALLOW_PROTOCOL", allow_protocol_val)
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null");
    if let Some(root) = repo_root {
        cmd.args([
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.file.allow=never",
            "-c",
            "core.fsmonitor=false",
            "-C",
        ])
        .arg(root);
    }
    cmd.args(args);
    cmd
}

/// Parse `git --version` output (e.g., `git version 2.53.0` or `git version 2.39.5 (Apple Git-154)`)
/// into `(major, minor, patch)`. Returns `None` if unrecognized.
pub fn parse_git_version(raw: &str) -> Option<(u32, u32, u32)> {
    let ver_tok = raw
        .split_whitespace()
        .find(|tok| tok.chars().next().is_some_and(|c| c.is_ascii_digit()))?;
    let mut parts = ver_tok.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor_raw = parts.next()?;
    let minor_digits: String = minor_raw.chars().take_while(|c| c.is_ascii_digit()).collect();
    if minor_digits.is_empty() {
        return None;
    }
    let minor: u32 = minor_digits.parse().ok()?;
    let patch = match parts.next() {
        Some(p_raw) => {
            let p_digits: String = p_raw.chars().take_while(|c| c.is_ascii_digit()).collect();
            if p_digits.is_empty() {
                0
            } else {
                p_digits.parse().ok()?
            }
        }
        None => 0,
    };
    Some((major, minor, patch))
}

fn detect_local_git_version(timeout_ms: Option<u64>) -> Option<(u32, u32, u32)> {
    if let Some(&cached) = CACHED_LOCAL_GIT_VERSION.get() {
        return Some(cached);
    }
    let mut cmd = build_isolated_local_git_command(None, &["--version"], "");
    let eff_timeout = Some(timeout_ms.unwrap_or(250).max(1));
    let (code, stdout) = run_command_bounded_stdout(&mut cmd, eff_timeout, 256)?;
    if code != Some(0) {
        return None;
    }
    let parsed = parse_git_version(&String::from_utf8_lossy(&stdout))?;
    let _ = CACHED_LOCAL_GIT_VERSION.set(parsed);
    Some(parsed)
}

fn verify_git_allow_protocol_enforced_uncached(timeout_ms: Option<u64>) -> bool {
    let mut cmd = build_isolated_local_git_command(
        None,
        &[
            "-c",
            "protocol.file.allow=always",
            "ls-remote",
            "file:///__jev_local_protocol_probe_nonexistent__",
        ],
        "",
    );
    let eff_timeout = Some(timeout_ms.unwrap_or(500).max(1));
    let Some((code, _stdout, stderr)) =
        run_command_bounded_stdio(&mut cmd, eff_timeout, 512, Some(1024))
    else {
        return false;
    };
    if !matches!(code, Some(c) if c != 0) {
        return false;
    }
    let stderr_lower = String::from_utf8_lossy(&stderr).to_ascii_lowercase();
    stderr_lower.contains("not allowed")
        && (stderr_lower.contains("transport")
            || stderr_lower.contains("protocol")
            || stderr_lower.contains("file"))
}

fn verify_git_allow_protocol_enforced(timeout_ms: Option<u64>) -> bool {
    if let Some(&true) = CACHED_GIT_ALLOW_PROTOCOL_ENFORCED.get() {
        return true;
    }
    let ok = verify_git_allow_protocol_enforced_uncached(timeout_ms);
    if ok {
        let _ = CACHED_GIT_ALLOW_PROTOCOL_ENFORCED.set(true);
    }
    ok
}

fn raw_config_has_suspect_keywords(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("promisor")
        || lower.contains("partialclone")
        || lower.contains("protocol.")
        || lower.contains("[protocol")
        || lower.contains("worktreeconfig")
        || lower.contains("uploadpack")
        || lower.contains("sshcommand")
        || lower.contains("fsmonitor")
        || lower.contains("[include")
    {
        return true;
    }
    lower.lines().map(str::trim).any(|ln| {
        ln.starts_with('[')
            && (ln.contains("include") || ln.contains("protocol") || ln.contains("extensions"))
    })
}

fn effective_config_list_has_suspect_keys(raw_null: &[u8]) -> bool {
    for entry in raw_null.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let key_bytes = match entry.iter().position(|&b| b == b'\n') {
            Some(idx) => &entry[..idx],
            None => entry,
        };
        let key_lower = String::from_utf8_lossy(key_bytes).to_ascii_lowercase();
        if key_lower.contains("promisor")
            || key_lower.contains("partialclone")
            || key_lower.contains("worktreeconfig")
            || key_lower.contains("uploadpack")
            || key_lower.contains("sshcommand")
            || key_lower.contains("fsmonitor")
            || key_lower.starts_with("protocol.")
        {
            return true;
        }
    }
    false
}

fn assess_effective_git_config(
    repo_root: &Path,
    timeout_ms: Option<u64>,
) -> Option<GitLocalConfigSafety> {
    let (git_dir, common_dir) = resolve_git_dirs(repo_root)?;
    let mut saw_promisor_pack = false;
    let pack_dir = common_dir.join("objects").join("pack");
    if pack_dir.exists() {
        let Ok(entries) = fs::read_dir(&pack_dir) else {
            return Some(GitLocalConfigSafety::UnverifiedFailClosed);
        };
        for ent in entries {
            match ent {
                Ok(e) => {
                    if e.path()
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("promisor"))
                    {
                        saw_promisor_pack = true;
                        break;
                    }
                }
                Err(_) => return Some(GitLocalConfigSafety::UnverifiedFailClosed),
            }
        }
    }

    const MAX_RAW_CFG_BYTES: usize = 262_144;
    let cfg_path = common_dir.join("config");
    let Ok(cfg_meta) = fs::metadata(&cfg_path) else {
        return Some(GitLocalConfigSafety::UnverifiedFailClosed);
    };
    if cfg_meta.len() > MAX_RAW_CFG_BYTES as u64 {
        return Some(GitLocalConfigSafety::UnverifiedFailClosed);
    }
    let Ok(cfg_raw) = fs::read_to_string(&cfg_path) else {
        return Some(GitLocalConfigSafety::UnverifiedFailClosed);
    };
    let mut suspect_raw = raw_config_has_suspect_keywords(&cfg_raw);

    let wt_cfg_path = git_dir.join("config.worktree");
    let has_worktree_config = wt_cfg_path.exists();
    if has_worktree_config {
        let Ok(wt_meta) = fs::metadata(&wt_cfg_path) else {
            return Some(GitLocalConfigSafety::UnverifiedFailClosed);
        };
        if wt_meta.len() > MAX_RAW_CFG_BYTES as u64 {
            return Some(GitLocalConfigSafety::UnverifiedFailClosed);
        }
        let Ok(wt_raw) = fs::read_to_string(&wt_cfg_path) else {
            return Some(GitLocalConfigSafety::UnverifiedFailClosed);
        };
        if raw_config_has_suspect_keywords(&wt_raw) {
            suspect_raw = true;
        }
    }

    if !saw_promisor_pack && !has_worktree_config && !suspect_raw {
        return Some(GitLocalConfigSafety::PlainLocal);
    }

    let eff_timeout = Some(timeout_ms.unwrap_or(500).max(1));
    let mut cmd = build_isolated_local_git_command(None, &["-C"], "");
    cmd.arg(repo_root)
        .args(["config", "--includes", "--list", "--null"]);
    let Some((code, stdout)) = run_command_bounded_stdout(&mut cmd, eff_timeout, MAX_RAW_CFG_BYTES)
    else {
        return Some(GitLocalConfigSafety::UnverifiedFailClosed);
    };
    if code != Some(0) {
        return Some(GitLocalConfigSafety::UnverifiedFailClosed);
    }
    if saw_promisor_pack
        || has_worktree_config
        || suspect_raw
        || effective_config_list_has_suspect_keys(&stdout)
    {
        Some(GitLocalConfigSafety::RequiresStrictGuard)
    } else {
        Some(GitLocalConfigSafety::PlainLocal)
    }
}

/// Inspect effective local Git repository metadata (including `.promisor` packs, shared `config`,
/// `config.worktree`, and `--includes` expansion) without spawning remote operations.
/// Returns `None` when `repo_root` is not inside a resolvable Git dir, `Some(false)` only when verified
/// plain local, and `Some(true)` for promisor/partial-clone/include/protocol-override/unverified config.
pub fn repo_has_promisor_or_unverified_config(repo_root: &Path) -> Option<bool> {
    assess_effective_git_config(repo_root, Some(500))
        .map(|s| !matches!(s, GitLocalConfigSafety::PlainLocal))
}

fn spawn_bounded_reader(
    mut pipe: impl Read + Send + 'static,
    cap: usize,
    overflowed: Arc<AtomicBool>,
) -> mpsc::Receiver<std::io::Result<(Vec<u8>, bool)>> {
    let (tx, rx) = mpsc::channel::<std::io::Result<(Vec<u8>, bool)>>();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let res = loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break Ok((buf, false)),
                Ok(n) => {
                    if buf.len().saturating_add(n) > cap {
                        overflowed.store(true, Ordering::Release);
                        break Ok((buf, true));
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(e) => break Err(e),
            }
        };
        let _ = tx.send(res);
    });
    rx
}

fn run_command_bounded_stdio(
    cmd: &mut Command,
    timeout_ms: Option<u64>,
    max_stdout_bytes: usize,
    capture_stderr_bytes: Option<usize>,
) -> Option<(Option<i32>, Vec<u8>, Vec<u8>)> {
    cmd.stdin(Stdio::null()).stdout(Stdio::piped());
    if capture_stderr_bytes.is_some() {
        cmd.stderr(Stdio::piped());
    } else {
        cmd.stderr(Stdio::null());
    }
    let mut child = cmd.spawn().ok()?;
    let stdout = child.stdout.take()?;
    let overflowed = Arc::new(AtomicBool::new(false));
    let rx_out = spawn_bounded_reader(stdout, max_stdout_bytes.max(1), Arc::clone(&overflowed));
    let rx_err = match capture_stderr_bytes {
        Some(err_cap) => {
            let stderr = child.stderr.take()?;
            Some(spawn_bounded_reader(
                stderr,
                err_cap.max(1),
                Arc::clone(&overflowed),
            ))
        }
        None => None,
    };

    let start = Instant::now();
    let deadline = timeout_ms.map(Duration::from_millis);
    let status = loop {
        if overflowed.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            drop(rx_out);
            drop(rx_err);
            return None;
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if let Some(limit) = deadline {
                    if start.elapsed() >= limit {
                        let _ = child.kill();
                        let _ = child.wait();
                        drop(rx_out);
                        drop(rx_err);
                        return None;
                    }
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(rx_out);
                drop(rx_err);
                return None;
            }
        }
    };

    let out_buf = if let Some(limit) = deadline {
        let rem = limit.saturating_sub(start.elapsed());
        if rem.is_zero() {
            return None;
        }
        match rx_out.recv_timeout(rem) {
            Ok(Ok((buf, false))) => buf,
            _ => return None,
        }
    } else {
        match rx_out.recv() {
            Ok(Ok((buf, false))) => buf,
            _ => return None,
        }
    };

    let err_buf = match rx_err {
        Some(rx) => {
            if let Some(limit) = deadline {
                let rem = limit.saturating_sub(start.elapsed());
                if rem.is_zero() {
                    return None;
                }
                match rx.recv_timeout(rem) {
                    Ok(Ok((buf, false))) => buf,
                    _ => return None,
                }
            } else {
                match rx.recv() {
                    Ok(Ok((buf, false))) => buf,
                    _ => return None,
                }
            }
        }
        None => Vec::new(),
    };

    Some((status.code(), out_buf, err_buf))
}

fn run_command_bounded_stdout(
    cmd: &mut Command,
    timeout_ms: Option<u64>,
    max_stdout_bytes: usize,
) -> Option<(Option<i32>, Vec<u8>)> {
    let (code, out, _) = run_command_bounded_stdio(cmd, timeout_ms, max_stdout_bytes, None)?;
    Some((code, out))
}

fn run_git_bounded_stdout(
    repo_root: &Path,
    args: &[&str],
    timeout_ms: Option<u64>,
    max_stdout_bytes: usize,
) -> Option<(Option<i32>, Vec<u8>)> {
    let mut cmd = build_isolated_local_git_command(Some(repo_root), args, "");
    run_command_bounded_stdout(&mut cmd, timeout_ms, max_stdout_bytes)
}

fn is_shallow_git_repo_bounded(
    repo_root: &Path,
    timeout_ms: Option<u64>,
    max_stdout_bytes: usize,
) -> Option<bool> {
    let (code, stdout) = run_git_bounded_stdout(
        repo_root,
        &["rev-parse", "--is-shallow-repository"],
        timeout_ms,
        max_stdout_bytes,
    )?;
    if code != Some(0) {
        return None;
    }
    match String::from_utf8_lossy(&stdout).trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

#[allow(dead_code)]
fn eval_git_ancestry_with_version(
    repo_root: &Path,
    commit_sha: &str,
    target_ref: &str,
    timeout_ms: Option<u64>,
    max_stdout_bytes: usize,
    git_version_override: Option<Option<(u32, u32, u32)>>,
) -> AncestryStatus {
    eval_git_ancestry_with_overrides(
        repo_root,
        commit_sha,
        target_ref,
        timeout_ms,
        max_stdout_bytes,
        git_version_override,
        None,
    )
}

fn eval_git_ancestry_with_overrides(
    repo_root: &Path,
    commit_sha: &str,
    target_ref: &str,
    timeout_ms: Option<u64>,
    max_stdout_bytes: usize,
    git_version_override: Option<Option<(u32, u32, u32)>>,
    protocol_guard_override: Option<bool>,
) -> AncestryStatus {
    let trimmed = commit_sha.trim();
    let target_trimmed = target_ref.trim();
    if !COMMIT_SHA_RE.is_match(trimmed)
        || target_trimmed.is_empty()
        || target_trimmed.starts_with('-')
    {
        return AncestryStatus::Unknown;
    }
    let start = Instant::now();
    let cfg_timeout = timeout_ms.map(|ms| ms.saturating_sub(start.elapsed().as_millis() as u64));
    if matches!(cfg_timeout, Some(0)) {
        return AncestryStatus::Unknown;
    }
    let Some(cfg_safety) = assess_effective_git_config(repo_root, cfg_timeout) else {
        return AncestryStatus::Unknown;
    };
    match cfg_safety {
        GitLocalConfigSafety::UnverifiedFailClosed => return AncestryStatus::Unknown,
        GitLocalConfigSafety::RequiresStrictGuard => {
            let ver_timeout =
                timeout_ms.map(|ms| ms.saturating_sub(start.elapsed().as_millis() as u64));
            if matches!(ver_timeout, Some(0)) {
                return AncestryStatus::Unknown;
            }
            let ver = git_version_override.unwrap_or_else(|| detect_local_git_version(ver_timeout));
            if ver.is_none_or(|v| v < MIN_GIT_NO_LAZY_FETCH_VERSION) {
                return AncestryStatus::Unknown;
            }
            let proto_timeout =
                timeout_ms.map(|ms| ms.saturating_sub(start.elapsed().as_millis() as u64));
            if matches!(proto_timeout, Some(0)) {
                return AncestryStatus::Unknown;
            }
            let enforced = protocol_guard_override
                .unwrap_or_else(|| verify_git_allow_protocol_enforced(proto_timeout));
            if !enforced {
                return AncestryStatus::Unknown;
            }
        }
        GitLocalConfigSafety::PlainLocal => {}
    }
    let merge_timeout = match timeout_ms {
        Some(ms) => {
            let rem = ms.saturating_sub(start.elapsed().as_millis() as u64);
            if rem == 0 {
                return AncestryStatus::Unknown;
            }
            Some(rem)
        }
        None => None,
    };
    let Some((code, _)) = run_git_bounded_stdout(
        repo_root,
        &["merge-base", "--is-ancestor", trimmed, target_trimmed],
        merge_timeout,
        max_stdout_bytes,
    ) else {
        return AncestryStatus::Unknown;
    };
    match code {
        Some(0) => AncestryStatus::Ancestor,
        Some(1) => {
            let shallow_timeout = match timeout_ms {
                Some(ms) => {
                    let rem = ms.saturating_sub(start.elapsed().as_millis() as u64);
                    if rem == 0 {
                        return AncestryStatus::Unknown;
                    }
                    Some(rem)
                }
                None => None,
            };
            match is_shallow_git_repo_bounded(repo_root, shallow_timeout, max_stdout_bytes.max(16))
            {
                Some(false) => AncestryStatus::NonAncestor,
                _ => AncestryStatus::Unknown,
            }
        }
        _ => AncestryStatus::Unknown,
    }
}

fn eval_git_ancestry_impl(
    repo_root: &Path,
    commit_sha: &str,
    target_ref: &str,
    timeout_ms: Option<u64>,
    max_stdout_bytes: usize,
) -> AncestryStatus {
    eval_git_ancestry_with_version(
        repo_root,
        commit_sha,
        target_ref,
        timeout_ms,
        max_stdout_bytes,
        None,
    )
}

pub fn check_git_ancestry(repo_root: &Path, commit_sha: &str, target_ref: &str) -> AncestryStatus {
    eval_git_ancestry_impl(repo_root, commit_sha, target_ref, None, 64)
}

pub fn check_git_ancestry_bounded(
    repo_root: &Path,
    commit_sha: &str,
    target_ref: &str,
    timeout_ms: u64,
    max_stdout_bytes: usize,
) -> AncestryStatus {
    eval_git_ancestry_impl(
        repo_root,
        commit_sha,
        target_ref,
        Some(timeout_ms),
        max_stdout_bytes,
    )
}

/// Canonical per-worktree identifier (`wt_<blake3_128_hex>`), distinct from `$GIT_COMMON_DIR`-shared `store_key`.
pub fn derive_worktree_id(root: &Path) -> Result<String, std::io::Error> {
    let canon = fs::canonicalize(root)?;
    let hash = blake3::hash(canon.to_string_lossy().as_bytes());
    Ok(format!("wt_{}", hex::encode(&hash.as_bytes()[..16])))
}

/// Result of reading the Git HEAD object ID for CSR `IndexHeader` population (D4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitHeadOidResult {
    Sha1([u8; 20]),
    Sha256([u8; 32]),
    NotGitRepo,
    UnbornHead,
}

impl GitHeadOidResult {
    /// Convert to `(git_oid_len, git_head_oid)` header fields.
    pub fn to_header_fields(&self) -> (u8, [u8; 32]) {
        let mut out = [0u8; 32];
        match self {
            Self::Sha1(bytes) => {
                out[..20].copy_from_slice(bytes);
                (20, out)
            }
            Self::Sha256(bytes) => {
                out.copy_from_slice(bytes);
                (32, out)
            }
            Self::NotGitRepo | Self::UnbornHead => (0, out),
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GitOidError {
    #[error("git discovery failed: {0}")]
    DiscoverFailed(String),
    #[error("invalid git HEAD: {0}")]
    InvalidHead(String),
    #[error("git ref lookup failed: {0}")]
    RefLookupFailed(String),
    #[error("git object format mismatch: expected {expected_hex_len} hex chars, got {actual_hex_len}")]
    ObjectFormatMismatch {
        expected_hex_len: usize,
        actual_hex_len: usize,
    },
    #[error("cyclic symbolic ref detected at '{0}'")]
    CyclicSymRef(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RepoObjectFormat {
    Sha1,
    Sha256,
}

fn detect_repo_object_format(common_dir: &Path) -> Result<RepoObjectFormat, GitOidError> {
    let cfg_path = common_dir.join("config");
    let cfg = fs::read_to_string(&cfg_path).map_err(|e| {
        GitOidError::DiscoverFailed(format!("failed to read {}: {e}", cfg_path.display()))
    })?;
    let mut in_extensions = false;
    for raw_line in cfg.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim();
            in_extensions = section.eq_ignore_ascii_case("extensions");
            continue;
        }
        if in_extensions {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim().eq_ignore_ascii_case("objectformat") {
                    let val = v.trim().to_ascii_lowercase();
                    return match val.as_str() {
                        "sha1" => Ok(RepoObjectFormat::Sha1),
                        "sha256" => Ok(RepoObjectFormat::Sha256),
                        other => Err(GitOidError::DiscoverFailed(format!(
                            "unsupported git extensions.objectformat '{other}'"
                        ))),
                    };
                }
            }
        }
    }
    Ok(RepoObjectFormat::Sha1)
}

fn decode_oid_hex(hex_str: &str, fmt: RepoObjectFormat) -> Result<GitHeadOidResult, GitOidError> {
    let trimmed = hex_str.trim();
    let expected_hex_len = match fmt {
        RepoObjectFormat::Sha1 => 40,
        RepoObjectFormat::Sha256 => 64,
    };
    if trimmed.len() != expected_hex_len {
        return Err(GitOidError::ObjectFormatMismatch {
            expected_hex_len,
            actual_hex_len: trimmed.len(),
        });
    }
    let decoded = hex::decode(trimmed).map_err(|e| {
        GitOidError::InvalidHead(format!("invalid hex OID '{trimmed}': {e}"))
    })?;
    match fmt {
        RepoObjectFormat::Sha1 => {
            let mut arr = [0u8; 20];
            arr.copy_from_slice(&decoded);
            Ok(GitHeadOidResult::Sha1(arr))
        }
        RepoObjectFormat::Sha256 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&decoded);
            Ok(GitHeadOidResult::Sha256(arr))
        }
    }
}

fn read_loose_ref(
    git_dir: &Path,
    common_dir: &Path,
    ref_name: &str,
) -> Result<Option<String>, GitOidError> {
    if ref_name.is_empty()
        || ref_name.starts_with('/')
        || ref_name.contains("..")
        || ref_name.contains('\0')
    {
        return Err(GitOidError::InvalidHead(format!(
            "unsafe symbolic ref target '{ref_name}'"
        )));
    }
    // Check per-worktree git_dir first (e.g., worktree-local refs), then common_dir.
    for base in [git_dir, common_dir] {
        let cand = base.join(ref_name);
        match fs::read_to_string(&cand) {
            Ok(s) => return Ok(Some(s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(GitOidError::RefLookupFailed(format!(
                    "failed to read ref {}: {e}",
                    cand.display()
                )))
            }
        }
    }
    Ok(None)
}

fn read_packed_ref(common_dir: &Path, ref_name: &str) -> Result<Option<String>, GitOidError> {
    let packed_path = common_dir.join("packed-refs");
    let raw = match fs::read_to_string(&packed_path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(GitOidError::RefLookupFailed(format!(
                "failed to read packed-refs {}: {e}",
                packed_path.display()
            )))
        }
    };
    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
            continue;
        }
        let Some((oid, name)) = line.split_once(' ') else {
            return Err(GitOidError::RefLookupFailed(format!(
                "malformed packed-refs line in {}",
                packed_path.display()
            )));
        };
        if name.trim() == ref_name {
            return Ok(Some(oid.trim().to_string()));
        }
    }
    Ok(None)
}

/// Read the raw Git HEAD OID bytes (SHA-1 20B, SHA-256 32B, or 0B for confirmed non-Git / unborn HEAD).
/// Fail-closed on any Git discovery, HEAD, or ref lookup error.
pub fn read_git_head_oid_bytes(root: &Path) -> Result<GitHeadOidResult, GitOidError> {
    let canon = fs::canonicalize(root).map_err(|e| {
        GitOidError::DiscoverFailed(format!("failed to canonicalize {}: {e}", root.display()))
    })?;

    let (repo_path, _) = match gix_discover::upwards(&canon) {
        Ok(ok) => ok,
        Err(gix_discover::upwards::Error::NoGitRepository { .. }) => {
            return Ok(GitHeadOidResult::NotGitRepo);
        }
        Err(e) => return Err(GitOidError::DiscoverFailed(e.to_string())),
    };

    let (git_dir_raw, _) = repo_path.into_repository_and_work_tree_directories();
    let git_dir = fs::canonicalize(&git_dir_raw).unwrap_or(git_dir_raw);
    let commondir_file = git_dir.join("commondir");
    let common_dir = if commondir_file.is_file() {
        let rel = fs::read_to_string(&commondir_file).map_err(|e| {
            GitOidError::DiscoverFailed(format!("failed to read {}: {e}", commondir_file.display()))
        })?;
        let trimmed = rel.trim();
        if trimmed.is_empty() {
            return Err(GitOidError::DiscoverFailed(format!(
                "empty commondir file {}",
                commondir_file.display()
            )));
        }
        let joined = git_dir.join(trimmed);
        fs::canonicalize(&joined).map_err(|e| {
            GitOidError::DiscoverFailed(format!(
                "invalid commondir target {}: {e}",
                joined.display()
            ))
        })?
    } else {
        git_dir.clone()
    };

    let fmt = detect_repo_object_format(&common_dir)?;
    let head_path = git_dir.join("HEAD");
    let mut cur_val = fs::read_to_string(&head_path).map_err(|e| {
        GitOidError::InvalidHead(format!("failed to read {}: {e}", head_path.display()))
    })?;
    if cur_val.trim().is_empty() {
        return Err(GitOidError::InvalidHead(format!(
            "empty HEAD at {}",
            head_path.display()
        )));
    }

    let mut seen_refs = HashSet::new();
    for _depth in 0..8 {
        let trimmed = cur_val.trim();
        if let Some(rest) = trimmed.strip_prefix("ref:") {
            let ref_name = rest.trim();
            if !seen_refs.insert(ref_name.to_string()) {
                return Err(GitOidError::CyclicSymRef(ref_name.to_string()));
            }
            if let Some(next_val) = read_loose_ref(&git_dir, &common_dir, ref_name)? {
                if next_val.trim().is_empty() {
                    return Err(GitOidError::RefLookupFailed(format!(
                        "empty loose ref '{ref_name}'"
                    )));
                }
                cur_val = next_val;
                continue;
            }
            if let Some(packed_oid) = read_packed_ref(&common_dir, ref_name)? {
                return decode_oid_hex(&packed_oid, fmt);
            }
            return Ok(GitHeadOidResult::UnbornHead);
        } else {
            return decode_oid_hex(trimmed, fmt);
        }
    }

    Err(GitOidError::CyclicSymRef("HEAD symref depth exceeded".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn run_git(dir: &Path, args: &[&str]) -> std::process::Output {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    #[test]
    fn p2a4_t30_worktree_id_and_real_git_oid_variants() {
        // 1. Non-Git directory -> NotGitRepo (git_oid_len = 0)
        let non_git = TempDir::new().unwrap();
        let res_nongit = read_git_head_oid_bytes(non_git.path()).unwrap();
        assert_eq!(res_nongit, GitHeadOidResult::NotGitRepo);
        assert_eq!(res_nongit.to_header_fields(), (0, [0u8; 32]));

        // 2. Real SHA-1 repo: unborn HEAD -> UnbornHead, then committed -> 20B SHA-1, plus linked worktree
        let sha1_repo = TempDir::new().unwrap();
        run_git(sha1_repo.path(), &["init", "--object-format=sha1"]);
        run_git(sha1_repo.path(), &["config", "user.email", "test@example.com"]);
        run_git(sha1_repo.path(), &["config", "user.name", "Tester"]);
        let res_unborn = read_git_head_oid_bytes(sha1_repo.path()).unwrap();
        assert_eq!(res_unborn, GitHeadOidResult::UnbornHead);
        assert_eq!(res_unborn.to_header_fields(), (0, [0u8; 32]));

        fs::write(sha1_repo.path().join("a.py"), "x = 1\n").unwrap();
        run_git(sha1_repo.path(), &["add", "a.py"]);
        run_git(sha1_repo.path(), &["commit", "-m", "init"]);
        let head1_hex = String::from_utf8_lossy(
            &run_git(sha1_repo.path(), &["rev-parse", "HEAD"]).stdout,
        )
        .trim()
        .to_string();
        let res_sha1 = read_git_head_oid_bytes(sha1_repo.path()).unwrap();
        let (len1, bytes1) = res_sha1.to_header_fields();
        assert_eq!(len1, 20);
        assert_eq!(hex::encode(&bytes1[..20]), head1_hex);
        assert_eq!(&bytes1[20..], &[0u8; 12]);

        // Linked worktree has distinct worktree_id but shared store_key
        let wt_dir = TempDir::new().unwrap();
        let wt_path = wt_dir.path().join("linked_wt");
        run_git(
            sha1_repo.path(),
            &["worktree", "add", "-b", "wt-branch", &wt_path.to_string_lossy()],
        );
        let id_main = derive_worktree_id(sha1_repo.path()).unwrap();
        let id_wt = derive_worktree_id(&wt_path).unwrap();
        assert_ne!(id_main, id_wt);
        assert_eq!(
            resolve_store_context(sha1_repo.path()).store_key,
            resolve_store_context(&wt_path).store_key
        );
        assert_eq!(read_git_head_oid_bytes(&wt_path).unwrap(), res_sha1);

        // 3. Real SHA-256 repo -> 32B SHA-256
        let sha256_repo = TempDir::new().unwrap();
        run_git(sha256_repo.path(), &["init", "--object-format=sha256"]);
        run_git(sha256_repo.path(), &["config", "user.email", "test@example.com"]);
        run_git(sha256_repo.path(), &["config", "user.name", "Tester"]);
        fs::write(sha256_repo.path().join("b.py"), "y = 2\n").unwrap();
        run_git(sha256_repo.path(), &["add", "b.py"]);
        run_git(sha256_repo.path(), &["commit", "-m", "init256"]);
        let head256_hex = String::from_utf8_lossy(
            &run_git(sha256_repo.path(), &["rev-parse", "HEAD"]).stdout,
        )
        .trim()
        .to_string();
        let res_sha256 = read_git_head_oid_bytes(sha256_repo.path()).unwrap();
        let (len256, bytes256) = res_sha256.to_header_fields();
        assert_eq!(len256, 32);
        assert_eq!(hex::encode(bytes256), head256_hex);

        // 4. Corrupt .git/HEAD -> fail closed Err
        fs::write(sha1_repo.path().join(".git").join("HEAD"), "not-a-valid-head\n").unwrap();
        assert!(read_git_head_oid_bytes(sha1_repo.path()).is_err());
    }

    #[test]
    fn memory_03a_git_ancestry_three_state_sha256_and_shallow_safeguard() {
        // 1. Non-git dir & unborn HEAD -> Unknown
        let non_git = TempDir::new().unwrap();
        assert_eq!(
            check_git_ancestry(non_git.path(), "01234567", "HEAD"),
            AncestryStatus::Unknown
        );
        let unborn = TempDir::new().unwrap();
        run_git(unborn.path(), &["init", "-b", "main"]);
        assert_eq!(
            check_git_ancestry(unborn.path(), "01234567", "HEAD"),
            AncestryStatus::Unknown
        );

        // 2. Real SHA-1 repo with diverged branches
        let sha1 = TempDir::new().unwrap();
        run_git(sha1.path(), &["init", "-b", "main"]);
        run_git(sha1.path(), &["config", "user.email", "t@e.com"]);
        run_git(sha1.path(), &["config", "user.name", "T"]);
        fs::write(sha1.path().join("f.txt"), "c1\n").unwrap();
        run_git(sha1.path(), &["add", "f.txt"]);
        run_git(sha1.path(), &["commit", "-m", "c1"]);
        let c1 = String::from_utf8_lossy(&run_git(sha1.path(), &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();

        fs::write(sha1.path().join("f.txt"), "c2\n").unwrap();
        run_git(sha1.path(), &["add", "f.txt"]);
        run_git(sha1.path(), &["commit", "-m", "c2"]);
        let c2 = String::from_utf8_lossy(&run_git(sha1.path(), &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();

        run_git(sha1.path(), &["checkout", "-b", "feat_b", &c1]);
        fs::write(sha1.path().join("f.txt"), "b1\n").unwrap();
        run_git(sha1.path(), &["add", "f.txt"]);
        run_git(sha1.path(), &["commit", "-m", "b1"]);
        let feat_b_head = String::from_utf8_lossy(&run_git(sha1.path(), &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();

        run_git(sha1.path(), &["checkout", "-b", "feat_a", &c2]);
        assert_eq!(check_git_ancestry(sha1.path(), &c1, "HEAD"), AncestryStatus::Ancestor);
        assert_eq!(
            check_git_ancestry_bounded(sha1.path(), &format!("  {c2}  "), "HEAD", 500, 4096),
            AncestryStatus::Ancestor
        );
        assert_eq!(
            check_git_ancestry(sha1.path(), &feat_b_head, "HEAD"),
            AncestryStatus::NonAncestor
        );
        assert_eq!(
            check_git_ancestry_bounded(sha1.path(), &feat_b_head, "HEAD", 500, 4096),
            AncestryStatus::NonAncestor
        );
        // Non-existent OID must return Unknown (never NonAncestor)
        let missing_oid = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        assert_eq!(
            check_git_ancestry(sha1.path(), missing_oid, "HEAD"),
            AncestryStatus::Unknown
        );
        assert_eq!(
            check_git_ancestry_bounded(sha1.path(), missing_oid, "HEAD", 500, 4096),
            AncestryStatus::Unknown
        );
        // Invalid syntax -> Unknown
        assert_eq!(
            check_git_ancestry(sha1.path(), "not-hex!", "HEAD"),
            AncestryStatus::Unknown
        );

        // 3. Real SHA-256 repo (64-hex OIDs)
        let sha256 = TempDir::new().unwrap();
        run_git(sha256.path(), &["init", "-b", "main", "--object-format=sha256"]);
        run_git(sha256.path(), &["config", "user.email", "t@e.com"]);
        run_git(sha256.path(), &["config", "user.name", "T"]);
        fs::write(sha256.path().join("s.txt"), "s1\n").unwrap();
        run_git(sha256.path(), &["add", "s.txt"]);
        run_git(sha256.path(), &["commit", "-m", "s1"]);
        let s1 = String::from_utf8_lossy(&run_git(sha256.path(), &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();
        assert_eq!(s1.len(), 64);

        run_git(sha256.path(), &["checkout", "-b", "alt"]);
        fs::write(sha256.path().join("s.txt"), "s_alt\n").unwrap();
        run_git(sha256.path(), &["add", "s.txt"]);
        run_git(sha256.path(), &["commit", "-m", "s_alt"]);
        let s_alt = String::from_utf8_lossy(&run_git(sha256.path(), &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();

        run_git(sha256.path(), &["checkout", "main"]);
        fs::write(sha256.path().join("s.txt"), "s_main\n").unwrap();
        run_git(sha256.path(), &["add", "s.txt"]);
        run_git(sha256.path(), &["commit", "-m", "s_main"]);
        assert_eq!(check_git_ancestry(sha256.path(), &s1, "HEAD"), AncestryStatus::Ancestor);
        assert_eq!(
            check_git_ancestry_bounded(sha256.path(), &s_alt, "HEAD", 500, 4096),
            AncestryStatus::NonAncestor
        );

        // 4. Local shallow clone (strictly file://, zero network): shallow boundary must yield Unknown
        let upstream = TempDir::new().unwrap();
        run_git(upstream.path(), &["init", "-b", "main"]);
        run_git(upstream.path(), &["config", "user.email", "t@e.com"]);
        run_git(upstream.path(), &["config", "user.name", "T"]);
        fs::write(upstream.path().join("h.txt"), "1\n").unwrap();
        run_git(upstream.path(), &["add", "h.txt"]);
        run_git(upstream.path(), &["commit", "-m", "one"]);
        let old_commit = String::from_utf8_lossy(&run_git(upstream.path(), &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();
        run_git(upstream.path(), &["checkout", "-b", "alt_shallow"]);
        fs::write(upstream.path().join("h.txt"), "alt\n").unwrap();
        run_git(upstream.path(), &["add", "h.txt"]);
        run_git(upstream.path(), &["commit", "-m", "alt_shallow"]);
        let alt_shallow_commit =
            String::from_utf8_lossy(&run_git(upstream.path(), &["rev-parse", "HEAD"]).stdout)
                .trim()
                .to_string();
        run_git(upstream.path(), &["checkout", "main"]);
        fs::write(upstream.path().join("h.txt"), "2\n").unwrap();
        run_git(upstream.path(), &["add", "h.txt"]);
        run_git(upstream.path(), &["commit", "-m", "two"]);
        let tip_commit = String::from_utf8_lossy(&run_git(upstream.path(), &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();

        let clone_parent = TempDir::new().unwrap();
        let shallow_dir = clone_parent.path().join("shallow");
        let up_canon = fs::canonicalize(upstream.path()).unwrap();
        let file_url = format!("file://{}", up_canon.display());
        run_git(
            clone_parent.path(),
            &["clone", "--depth=1", &file_url, &shallow_dir.to_string_lossy()],
        );
        // Tip is known Ancestor even in depth=1 clone
        assert_eq!(
            check_git_ancestry(&shallow_dir, &tip_commit, "HEAD"),
            AncestryStatus::Ancestor
        );
        // Fetch `alt_shallow` shallowly so the commit EXISTS locally in the shallow repo
        // (`git merge-base --is-ancestor` exits 1 rather than missing-object 128), proving
        // `is_shallow_git_repo_bounded` converts exit 1 into `Unknown` instead of false `NonAncestor`.
        run_git(
            &shallow_dir,
            &["fetch", "--depth=1", &file_url, "alt_shallow"],
        );
        let shallow_fetched_alt =
            String::from_utf8_lossy(&run_git(&shallow_dir, &["rev-parse", "FETCH_HEAD"]).stdout)
                .trim()
                .to_string();
        assert_eq!(shallow_fetched_alt, alt_shallow_commit);
        assert_eq!(
            check_git_ancestry(&shallow_dir, &shallow_fetched_alt, "HEAD"),
            AncestryStatus::Unknown
        );
        assert_eq!(
            check_git_ancestry_bounded(&shallow_dir, &shallow_fetched_alt, "HEAD", 500, 4096),
            AncestryStatus::Unknown
        );
        // Shallow-grafted parent or unreached commit MUST return Unknown (never false NonAncestor!)
        assert_eq!(
            check_git_ancestry(&shallow_dir, &old_commit, "HEAD"),
            AncestryStatus::Unknown
        );
        assert_eq!(
            check_git_ancestry_bounded(&shallow_dir, &feat_b_head, "HEAD", 500, 4096),
            AncestryStatus::Unknown
        );
    }

    #[test]
    fn memory_03a_r1_git_bounded_pipes_timeout_and_partial_clone_no_lazy_fetch() {
        // 1. Large stderr (>256 KiB, exceeding 64 KiB OS pipe buffer) must NOT deadlock
        for timeout in [None, Some(2000)] {
            let mut cmd = Command::new("/bin/sh");
            cmd.args([
                "-c",
                "head -c 262144 /dev/zero | tr '\\0' 'e' >&2; printf 'ok\\n'",
            ]);
            let res = run_command_bounded_stdout(&mut cmd, timeout, 64);
            assert_eq!(res, Some((Some(0), b"ok\n".to_vec())));
        }

        // 2. Large stdout (>256 KiB) exceeding cap=64 must terminate via overflow and return None
        for timeout in [None, Some(2000)] {
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", "head -c 262144 /dev/zero | tr '\\0' 'o'"]);
            let res = run_command_bounded_stdout(&mut cmd, timeout, 64);
            assert_eq!(res, None, "stdout overflow must yield None");
        }

        // 3. Timeout kills slow child and returns None quickly
        let t0 = Instant::now();
        let mut slow_cmd = Command::new("/bin/sh");
        slow_cmd.args(["-c", "sleep 5"]);
        let slow_res = run_command_bounded_stdout(&mut slow_cmd, Some(50), 64);
        assert_eq!(slow_res, None);
        assert!(t0.elapsed() < Duration::from_secs(2));

        // 4. Isolated synthetic single-branch partial clone (`--filter=blob:none`) + GIT_NO_LAZY_FETCH=1
        let tmp = TempDir::new().unwrap();
        let upstream = tmp.path().join("upstream");
        fs::create_dir_all(&upstream).unwrap();
        run_git(&upstream, &["init", "-b", "main"]);
        run_git(&upstream, &["config", "user.email", "t@e.com"]);
        run_git(&upstream, &["config", "user.name", "T"]);
        run_git(&upstream, &["config", "uploadpack.allowfilter", "true"]);
        fs::write(upstream.join("a.txt"), "1\n").unwrap();
        run_git(&upstream, &["add", "a.txt"]);
        run_git(&upstream, &["commit", "-m", "c1"]);
        let c1 = String::from_utf8_lossy(&run_git(&upstream, &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();

        run_git(&upstream, &["checkout", "-b", "other"]);
        fs::write(upstream.join("a.txt"), "other\n").unwrap();
        run_git(&upstream, &["add", "a.txt"]);
        run_git(&upstream, &["commit", "-m", "c_other"]);
        let c_other = String::from_utf8_lossy(&run_git(&upstream, &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();

        run_git(&upstream, &["checkout", "main"]);
        fs::write(upstream.join("a.txt"), "2\n").unwrap();
        run_git(&upstream, &["add", "a.txt"]);
        run_git(&upstream, &["commit", "-m", "c2"]);

        let partial = tmp.path().join("partial");
        let up_canon = fs::canonicalize(&upstream).unwrap();
        let file_url = format!("file://{}", up_canon.display());
        let clone_out = Command::new("git")
            .args([
                "clone",
                "--filter=blob:none",
                "--single-branch",
                "--branch",
                "main",
                &file_url,
                &partial.to_string_lossy(),
            ])
            .output()
            .unwrap();
        assert!(clone_out.status.success(), "{:?}", clone_out);

        // Configure remote.origin.uploadpack to record any promisor lazy-fetch attempt
        let marker = tmp.path().join("lazy_fetch_attempted");
        let hook = tmp.path().join("fake_upload_pack.sh");
        fs::write(
            &hook,
            format!("#!/bin/sh\ntouch {}\nexit 99\n", marker.display()),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&hook).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&hook, perms).unwrap();
        }
        run_git(&partial, &["config", "remote.origin.uploadpack", &hook.to_string_lossy()]);

        // Option-like target_ref is safely rejected
        assert_eq!(check_git_ancestry(&partial, &c1, "--help"), AncestryStatus::Unknown);

        // Ancestor commit succeeds without promisor fetch
        assert_eq!(check_git_ancestry(&partial, &c1, "HEAD"), AncestryStatus::Ancestor);
        assert_eq!(
            check_git_ancestry_bounded(&partial, &c1, "HEAD", 500, 64),
            AncestryStatus::Ancestor
        );

        // Missing unfetched commit returns Unknown WITHOUT triggering promisor lazy fetch
        assert_eq!(check_git_ancestry(&partial, &c_other, "HEAD"), AncestryStatus::Unknown);
        assert_eq!(
            check_git_ancestry_bounded(&partial, &c_other, "HEAD", 500, 64),
            AncestryStatus::Unknown
        );
        assert!(!marker.exists(), "promisor lazy fetch must never be triggered");
    }

    #[test]
    fn memory_05a_b1_b6_git_descendant_stdout_deadline_and_version_gated_local_observation() {
        // B1-B3: Normal ancestor, non-ancestor, missing SHA, non-git dir, and shallow repo
        let tmp = TempDir::new().unwrap();
        let non_git = tmp.path().join("non_git");
        fs::create_dir_all(&non_git).unwrap();
        assert_eq!(
            repo_has_promisor_or_unverified_config(&non_git),
            None
        );
        assert_eq!(
            check_git_ancestry_bounded(&non_git, "abcdef1", "HEAD", 250, 64),
            AncestryStatus::Unknown
        );

        let repo = tmp.path().join("repo_b");
        fs::create_dir_all(&repo).unwrap();
        run_git(&repo, &["init", "-b", "main"]);
        run_git(&repo, &["config", "user.email", "t@e.com"]);
        run_git(&repo, &["config", "user.name", "T"]);
        fs::write(repo.join("f.txt"), "v1\n").unwrap();
        run_git(&repo, &["add", "f.txt"]);
        run_git(&repo, &["commit", "-m", "c1"]);
        let c1 = String::from_utf8_lossy(&run_git(&repo, &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();
        run_git(&repo, &["checkout", "-b", "side"]);
        fs::write(repo.join("f.txt"), "side\n").unwrap();
        run_git(&repo, &["add", "f.txt"]);
        run_git(&repo, &["commit", "-m", "c_side"]);
        let c_side = String::from_utf8_lossy(&run_git(&repo, &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();
        run_git(&repo, &["checkout", "main"]);
        fs::write(repo.join("f.txt"), "v2\n").unwrap();
        run_git(&repo, &["add", "f.txt"]);
        run_git(&repo, &["commit", "-m", "c2"]);

        assert_eq!(
            repo_has_promisor_or_unverified_config(&repo),
            Some(false)
        );
        assert_eq!(
            check_git_ancestry_bounded(&repo, &c1, "HEAD", 500, 64),
            AncestryStatus::Ancestor
        );
        assert_eq!(
            check_git_ancestry_bounded(&repo, &c_side, "HEAD", 500, 64),
            AncestryStatus::NonAncestor
        );
        assert_eq!(
            check_git_ancestry_bounded(&repo, "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef", "HEAD", 500, 64),
            AncestryStatus::Unknown
        );

        // B4: Oversized stdout and stderr stay bounded
        let mut cmd_err = Command::new("/bin/sh");
        cmd_err.args(["-c", "head -c 131072 /dev/zero | tr '\\0' 'x' >&2; printf 'ok\\n'"]);
        assert_eq!(
            run_command_bounded_stdout(&mut cmd_err, Some(1000), 64),
            Some((Some(0), b"ok\n".to_vec()))
        );
        let mut cmd_out = Command::new("/bin/sh");
        cmd_out.args(["-c", "head -c 131072 /dev/zero | tr '\\0' 'y'"]);
        assert_eq!(
            run_command_bounded_stdout(&mut cmd_out, Some(1000), 64),
            None
        );

        // B5: Direct child exits immediately while descendant keeps stdout pipe open past deadline
        let t0 = Instant::now();
        let mut desc_cmd = Command::new("/bin/sh");
        desc_cmd.args(["-c", "sleep 2 & printf 'early\\n'; exit 0"]);
        let desc_res = run_command_bounded_stdout(&mut desc_cmd, Some(100), 4096);
        let elapsed = t0.elapsed();
        assert_eq!(
            desc_res, None,
            "descendant holding stdout past deadline must return None without hanging"
        );
        assert!(
            elapsed < Duration::from_millis(800),
            "descendant-held stdout timeout exceeded bound: {:?}",
            elapsed
        );

        // B6: Git version parser + partial clone / promisor local-only & unsupported-version fail-closed guard
        assert_eq!(parse_git_version("git version 2.37.9"), Some((2, 37, 9)));
        assert_eq!(parse_git_version("git version 2.38.0"), Some((2, 38, 0)));
        assert_eq!(parse_git_version("git version 2.38"), Some((2, 38, 0)));
        assert_eq!(
            parse_git_version("git version 2.39.5 (Apple Git-154)"),
            Some((2, 39, 5))
        );
        assert_eq!(parse_git_version("git version 2.53.0"), Some((2, 53, 0)));
        assert_eq!(parse_git_version("unknown"), None);

        let up = tmp.path().join("up_b6");
        fs::create_dir_all(&up).unwrap();
        run_git(&up, &["init", "-b", "main"]);
        run_git(&up, &["config", "user.email", "t@e.com"]);
        run_git(&up, &["config", "user.name", "T"]);
        run_git(&up, &["config", "uploadpack.allowfilter", "true"]);
        fs::write(up.join("p.txt"), "1\n").unwrap();
        run_git(&up, &["add", "p.txt"]);
        run_git(&up, &["commit", "-m", "p1"]);
        let pc1 = String::from_utf8_lossy(&run_git(&up, &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();
        run_git(&up, &["checkout", "-b", "unfetched"]);
        fs::write(up.join("p.txt"), "u\n").unwrap();
        run_git(&up, &["add", "p.txt"]);
        run_git(&up, &["commit", "-m", "pu"]);
        let pc_unfetched = String::from_utf8_lossy(&run_git(&up, &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();
        run_git(&up, &["checkout", "main"]);

        let partial = tmp.path().join("partial_b6");
        let file_url = format!("file://{}", fs::canonicalize(&up).unwrap().display());
        let cl = Command::new("git")
            .args([
                "clone",
                "--filter=blob:none",
                "--single-branch",
                "--branch",
                "main",
                &file_url,
                &partial.to_string_lossy(),
            ])
            .output()
            .unwrap();
        assert!(cl.status.success(), "{:?}", cl);
        assert_eq!(
            repo_has_promisor_or_unverified_config(&partial),
            Some(true),
            "partial clone must be detected as promisor repo"
        );

        let fetch_marker = tmp.path().join("b6_fetch_marker");
        let hook_sh = tmp.path().join("b6_fake_uploadpack.sh");
        fs::write(
            &hook_sh,
            format!("#!/bin/sh\ntouch {}\nexit 99\n", fetch_marker.display()),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&hook_sh).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&hook_sh, perms).unwrap();
        }
        run_git(
            &partial,
            &["config", "remote.origin.uploadpack", &hook_sh.to_string_lossy()],
        );

        // Simulated older Git (< 2.38.0) or Unknown version MUST fail closed before spawning git
        assert_eq!(
            eval_git_ancestry_with_version(
                &partial,
                &pc1,
                "HEAD",
                Some(500),
                64,
                Some(Some((2, 37, 0))),
            ),
            AncestryStatus::Unknown
        );
        assert_eq!(
            eval_git_ancestry_with_version(&partial, &pc1, "HEAD", Some(500), 64, Some(None)),
            AncestryStatus::Unknown
        );

        // Real supported local Git (>= 2.38.0) resolves present local commit & returns Unknown for missing without fetching
        assert_eq!(
            check_git_ancestry_bounded(&partial, &pc1, "HEAD", 500, 64),
            AncestryStatus::Ancestor
        );
        assert_eq!(
            check_git_ancestry_bounded(&partial, &pc_unfetched, "HEAD", 500, 64),
            AncestryStatus::Unknown
        );
        assert!(!fetch_marker.exists(), "B6 must never trigger any remote/promisor fetch");
    }

    #[test]
    fn memory_05a_r1_b1_b6_effective_config_protocol_override_and_local_guard() {
        let tmp = TempDir::new().unwrap();

        // B1: Partial clone with explicit `protocol.file.allow = always` + malicious uploadpack hook
        let up = tmp.path().join("up_r1");
        fs::create_dir_all(&up).unwrap();
        run_git(&up, &["init", "-b", "main"]);
        run_git(&up, &["config", "user.email", "t@e.com"]);
        run_git(&up, &["config", "user.name", "T"]);
        run_git(&up, &["config", "uploadpack.allowfilter", "true"]);
        fs::write(up.join("f.txt"), "v1\n").unwrap();
        run_git(&up, &["add", "f.txt"]);
        run_git(&up, &["commit", "-m", "c1"]);
        let c1 = String::from_utf8_lossy(&run_git(&up, &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();
        run_git(&up, &["checkout", "-b", "unfetched"]);
        fs::write(up.join("f.txt"), "v2\n").unwrap();
        run_git(&up, &["add", "f.txt"]);
        run_git(&up, &["commit", "-m", "c2"]);
        let c_unfetched = String::from_utf8_lossy(&run_git(&up, &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();
        run_git(&up, &["checkout", "main"]);

        let partial = tmp.path().join("partial_override");
        let file_url = format!("file://{}", fs::canonicalize(&up).unwrap().display());
        let cl = Command::new("git")
            .args([
                "clone",
                "--filter=blob:none",
                "--single-branch",
                "--branch",
                "main",
                &file_url,
                &partial.to_string_lossy(),
            ])
            .output()
            .unwrap();
        assert!(cl.status.success(), "{:?}", cl);
        run_git(&partial, &["config", "protocol.file.allow", "always"]);
        let marker_b1 = tmp.path().join("r1_b1_marker");
        let hook_b1 = tmp.path().join("r1_b1_uploadpack.sh");
        fs::write(
            &hook_b1,
            format!("#!/bin/sh\ntouch {}\nexit 99\n", marker_b1.display()),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&hook_b1).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&hook_b1, perms).unwrap();
        }
        run_git(
            &partial,
            &["config", "remote.origin.uploadpack", &hook_b1.to_string_lossy()],
        );
        assert_eq!(repo_has_promisor_or_unverified_config(&partial), Some(true));
        assert_eq!(
            check_git_ancestry_bounded(&partial, &c1, "HEAD", 1000, 64),
            AncestryStatus::Ancestor
        );
        assert_eq!(
            check_git_ancestry_bounded(&partial, &c_unfetched, "HEAD", 1000, 64),
            AncestryStatus::Unknown
        );
        assert!(
            !marker_b1.exists(),
            "protocol.file.allow=always must not trigger remote uploadpack"
        );

        // B2a: extensions.worktreeConfig=true with promisor in per-worktree `config.worktree`
        let main_wt = tmp.path().join("main_wt");
        fs::create_dir_all(&main_wt).unwrap();
        run_git(&main_wt, &["init", "-b", "main"]);
        run_git(&main_wt, &["config", "user.email", "t@e.com"]);
        run_git(&main_wt, &["config", "user.name", "T"]);
        fs::write(main_wt.join("a.txt"), "1\n").unwrap();
        run_git(&main_wt, &["add", "a.txt"]);
        run_git(&main_wt, &["commit", "-m", "base"]);
        let wt2 = tmp.path().join("linked_wt");
        run_git(
            &main_wt,
            &["worktree", "add", "-b", "feat", &wt2.to_string_lossy()],
        );
        assert_eq!(repo_has_promisor_or_unverified_config(&wt2), Some(false));
        run_git(&main_wt, &["config", "extensions.worktreeConfig", "true"]);
        let (wt2_git_dir, _) = resolve_git_dirs(&wt2).unwrap();
        fs::write(
            wt2_git_dir.join("config.worktree"),
            "[remote \"origin\"]\n\tpromisor = true\n\tpartialclonefilter = blob:none\n",
        )
        .unwrap();
        assert_eq!(
            repo_has_promisor_or_unverified_config(&wt2),
            Some(true),
            "worktree config promisor must be detected via config.worktree / --includes"
        );

        // B2b: [include] in .git/config pulling protocol.file.allow + promisor from external file
        let inc_repo = tmp.path().join("inc_repo");
        fs::create_dir_all(&inc_repo).unwrap();
        run_git(&inc_repo, &["init", "-b", "main"]);
        run_git(&inc_repo, &["config", "user.email", "t@e.com"]);
        run_git(&inc_repo, &["config", "user.name", "T"]);
        fs::write(inc_repo.join("a.txt"), "1\n").unwrap();
        run_git(&inc_repo, &["add", "a.txt"]);
        run_git(&inc_repo, &["commit", "-m", "init"]);
        let ext_cfg = tmp.path().join("included.gitconfig");
        fs::write(
            &ext_cfg,
            "[protocol \"file\"]\n\tallow = always\n[remote \"origin\"]\n\tpromisor = true\n",
        )
        .unwrap();
        run_git(
            &inc_repo,
            &["config", "include.path", &ext_cfg.to_string_lossy()],
        );
        assert_eq!(
            repo_has_promisor_or_unverified_config(&inc_repo),
            Some(true),
            "included config setting protocol.file.allow/promisor must be detected"
        );

        // B3: Unverified / corrupt config fails closed to Unknown
        let broken_repo = tmp.path().join("broken_repo");
        fs::create_dir_all(&broken_repo).unwrap();
        run_git(&broken_repo, &["init", "-b", "main"]);
        run_git(&broken_repo, &["config", "user.email", "t@e.com"]);
        run_git(&broken_repo, &["config", "user.name", "T"]);
        fs::write(broken_repo.join("x.txt"), "x\n").unwrap();
        run_git(&broken_repo, &["add", "x.txt"]);
        run_git(&broken_repo, &["commit", "-m", "x"]);
        let x_sha = String::from_utf8_lossy(&run_git(&broken_repo, &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();
        fs::write(
            broken_repo.join(".git").join("config"),
            "[remote \"origin\"]\n\tpromisor = true\n[unclosed_section\n",
        )
        .unwrap();
        assert_eq!(repo_has_promisor_or_unverified_config(&broken_repo), Some(true));
        assert_eq!(
            check_git_ancestry_bounded(&broken_repo, &x_sha, "HEAD", 500, 64),
            AncestryStatus::Unknown
        );

        // B4: Isolated command builder scrubs GIT_CONFIG* and sets strict local-only env/flags
        let cmd = build_isolated_local_git_command(Some(&partial), &["status"], "");
        let envs: std::collections::HashMap<_, _> = cmd
            .get_envs()
            .map(|(k, v)| (k.to_string_lossy().into_owned(), v.map(|x| x.to_string_lossy().into_owned())))
            .collect();
        assert_eq!(envs.get("GIT_ALLOW_PROTOCOL").and_then(|v| v.as_deref()), Some(""));
        assert_eq!(envs.get("GIT_NO_LAZY_FETCH").and_then(|v| v.as_deref()), Some("1"));
        assert_eq!(envs.get("GIT_CONFIG_NOSYSTEM").and_then(|v| v.as_deref()), Some("1"));
        assert_eq!(envs.get("GIT_CONFIG_GLOBAL").and_then(|v| v.as_deref()), Some("/dev/null"));
        assert!(matches!(envs.get("GIT_CONFIG_PARAMETERS"), Some(None)));
        assert!(matches!(envs.get("GIT_SSH_COMMAND"), Some(None)));
        let args: Vec<String> = cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        assert!(args.windows(2).any(|w| w == ["-c", "protocol.file.allow=never"]));
        assert!(args.windows(2).any(|w| w == ["-c", "core.fsmonitor=false"]));

        // B5 & B6: Unverified live protocol guard fails closed; live probe succeeds against local git
        assert_eq!(
            eval_git_ancestry_with_overrides(
                &partial,
                &c1,
                "HEAD",
                Some(500),
                64,
                Some(Some((2, 53, 0))),
                Some(false),
            ),
            AncestryStatus::Unknown
        );
        assert!(
            verify_git_allow_protocol_enforced_uncached(Some(1000)),
            "live local git must enforce GIT_ALLOW_PROTOCOL=\"\" even over -c protocol.file.allow=always"
        );

        // Plain non-promisor repo with ONLY `protocol.file.allow = always` must still be flagged as RequiresStrictGuard
        let proto_only = tmp.path().join("proto_only");
        fs::create_dir_all(&proto_only).unwrap();
        run_git(&proto_only, &["init", "-b", "main"]);
        run_git(&proto_only, &["config", "user.email", "t@e.com"]);
        run_git(&proto_only, &["config", "user.name", "T"]);
        run_git(&proto_only, &["config", "protocol.file.allow", "always"]);
        assert_eq!(
            repo_has_promisor_or_unverified_config(&proto_only),
            Some(true),
            "plain repo with protocol.file.allow=always must be flagged for strict protocol guard"
        );
    }

    #[test]
    fn memory_05a_r1_a2_bounded_child_repo_discovery() {
        let tmp = TempDir::new().unwrap();
        let container = tmp.path().join("workspace_container");
        fs::create_dir_all(&container).unwrap();

        for i in 0..80 {
            fs::write(container.join(format!("noise_{:03}.txt", i)), "n").unwrap();
        }
        for i in 0..5 {
            let sub = container.join(format!("repo_{:02}", i));
            fs::create_dir_all(sub.join(".git")).unwrap();
        }

        let bounded = discover_child_git_repos_bounded(&container, 2, 2, 3, 25);
        assert!(bounded.entries_scanned <= 25, "entries_scanned={}", bounded.entries_scanned);
        assert!(bounded.dirs_visited <= 3, "dirs_visited={}", bounded.dirs_visited);
        assert!(bounded.repos.len() <= 2, "repos={}", bounded.repos.len());
        assert!(bounded.truncated, "must mark truncated when stopped early");

        // Resolve inside an actual git repo skips directory scan completely
        let single_repo = tmp.path().join("single_repo");
        fs::create_dir_all(&single_repo).unwrap();
        run_git(&single_repo, &["init", "-b", "main"]);
        let bres = resolve_store_context_bounded(&single_repo, 2, 8, 16, 128);
        assert!(bres.resolved.is_some());
        assert_eq!((bres.dirs_visited, bres.entries_scanned, bres.truncated), (0, 0, false));
    }

    #[test]
    fn memory_05a_r2_a1_a4_authoritative_namespace_preservation_and_bounded_resolution() {
        let tmp = TempDir::new().unwrap();

        // A1: Single child repository container retains its git::<common_dir> namespace
        let single_ws = tmp.path().join("single_ws");
        let child_one = single_ws.join("svc_one");
        fs::create_dir_all(&child_one).unwrap();
        run_git(&child_one, &["init", "-b", "main"]);
        let expected_cdir = resolve_git_common_dir(&child_one).unwrap();
        let expected_git_key = format!("git::{}", expected_cdir.display());
        assert_eq!(resolve_store_context(&single_ws).store_key, expected_git_key);

        // A3: Linked worktrees sharing one common directory (both direct & inside container) retain identical namespace
        let wt_ws = tmp.path().join("wt_ws");
        let wt_main = wt_ws.join("main_checkout");
        fs::create_dir_all(&wt_main).unwrap();
        run_git(&wt_main, &["init", "-b", "main"]);
        run_git(&wt_main, &["config", "user.email", "t@e.com"]);
        run_git(&wt_main, &["config", "user.name", "T"]);
        fs::write(wt_main.join("f.txt"), "1\n").unwrap();
        run_git(&wt_main, &["add", "f.txt"]);
        run_git(&wt_main, &["commit", "-m", "init"]);
        let wt_linked = wt_ws.join("linked_checkout");
        run_git(&wt_main, &["worktree", "add", "-b", "feat", &wt_linked.to_string_lossy()]);
        let k_main = resolve_store_context(&wt_main).store_key;
        let k_linked = resolve_store_context(&wt_linked).store_key;
        let k_container = resolve_store_context(&wt_ws).store_key;
        assert!(k_main.starts_with("git::"));
        assert_eq!(k_main, k_linked);
        assert_eq!(k_main, k_container);
        assert_eq!(
            resolve_direct_git_store_context(&wt_linked).unwrap().store_key,
            k_main
        );

        // A2: Multiple distinct child repositories retain dir::<container> namespace
        let multi_ws = tmp.path().join("multi_ws");
        let r_a = multi_ws.join("alpha_repo");
        let r_b = multi_ws.join("beta_repo");
        fs::create_dir_all(&r_a).unwrap();
        fs::create_dir_all(&r_b).unwrap();
        run_git(&r_a, &["init", "-b", "main"]);
        run_git(&r_b, &["init", "-b", "main"]);
        let canon_multi = fs::canonicalize(&multi_ws).unwrap();
        assert_eq!(
            resolve_store_context(&multi_ws).store_key,
            format!("dir::{}", canon_multi.display())
        );

        // A4: Large container (>4096 entries) with two distinct child repos keeps dir::<container>
        // under authoritative resolve_store_context (NOT misclassified as single-repo git::),
        // while bounded resolution returns resolved=None with truncated=true!
        let large_ws = tmp.path().join("large_ws");
        let lr_first = large_ws.join("000_first_repo");
        let lr_last = large_ws.join("zzz_second_repo");
        fs::create_dir_all(&lr_first).unwrap();
        fs::create_dir_all(&lr_last).unwrap();
        run_git(&lr_first, &["init", "-b", "main"]);
        run_git(&lr_last, &["init", "-b", "main"]);
        for i in 0..4_200 {
            fs::write(large_ws.join(format!("m_{i:04}.dat")), b"x").unwrap();
        }
        let canon_large = fs::canonicalize(&large_ws).unwrap();
        let auth_large = resolve_store_context(&large_ws);
        assert_eq!(
            auth_large.store_key,
            format!("dir::{}", canon_large.display()),
            "authoritative namespace must not truncate past 4096 entries"
        );
        let bounded_large = resolve_store_context_bounded_detailed(&large_ws, 2, 64, 256, 4_096);
        assert!(bounded_large.truncated);
        assert!(
            bounded_large.resolved.is_none(),
            "truncated bounded resolution must not invent an incomplete namespace"
        );
        assert!(
            resolve_direct_git_store_context(&lr_first)
                .unwrap()
                .store_key
                .starts_with("git::")
        );
    }
}
