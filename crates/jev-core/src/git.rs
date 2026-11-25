use crate::short_sha256_16;
use directories::BaseDirs;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;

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
    LazyLock::new(|| Regex::new(r"^[0-9a-fA-F]{7,40}$").expect("valid regex"));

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

/// Resolve `$GIT_COMMON_DIR` name-agnostically across linked worktrees using `gix-discover` or `.git` files.
pub fn resolve_git_common_dir(git_root: &Path) -> Option<PathBuf> {
    if let Ok((repo_path, _trust)) = gix_discover::upwards(git_root) {
        let (common, _) = repo_path.into_repository_and_work_tree_directories();
        let gdir = fs::canonicalize(&common).unwrap_or(common);
        let commondir_file = gdir.join("commondir");
        if commondir_file.is_file() {
            if let Ok(rel) = fs::read_to_string(&commondir_file) {
                let rel_t = rel.trim();
                if !rel_t.is_empty() {
                    let cpath = fs::canonicalize(gdir.join(rel_t)).unwrap_or_else(|_| gdir.join(rel_t));
                    if cpath.is_dir() {
                        return Some(cpath);
                    }
                }
            }
        }
        if gdir.is_dir() {
            return Some(gdir);
        }
    }

    let git_entry = git_root.join(".git");
    let gdir = if git_entry.is_dir() {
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
    }?;

    let commondir_file = gdir.join("commondir");
    if commondir_file.is_file() {
        if let Ok(rel) = fs::read_to_string(&commondir_file) {
            let rel_t = rel.trim();
            if !rel_t.is_empty() {
                let cpath = fs::canonicalize(gdir.join(rel_t)).unwrap_or_else(|_| gdir.join(rel_t));
                if cpath.is_dir() {
                    return Some(cpath);
                }
            }
        }
    }
    Some(gdir)
}

pub fn discover_child_git_repos(container: &Path, max_depth: usize) -> Vec<(String, PathBuf)> {
    let mut found = Vec::new();
    if !container.is_dir() {
        return found;
    }
    fn walk(root: &Path, cur: &Path, depth: usize, max_depth: usize, out: &mut Vec<(String, PathBuf)>) {
        if depth > max_depth {
            return;
        }
        let Ok(rd) = fs::read_dir(cur) else {
            return;
        };
        let mut children: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|x| x.path())).collect();
        children.sort();
        for child in children {
            if !child.is_dir() {
                continue;
            }
            let Some(name) = child.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if SKIP_SCAN_DIRS.contains(name) {
                continue;
            }
            if name.starts_with('.') && name != ".trees" && name != ".worktrees" {
                continue;
            }
            if child.join(".git").exists() {
                if let Ok(rel) = child.strip_prefix(root) {
                    let rel_posix = rel.to_string_lossy().replace('\\', "/");
                    out.push((rel_posix, child));
                }
            } else if depth < max_depth {
                walk(root, &child, depth + 1, max_depth, out);
            }
        }
    }
    walk(container, container, 1, max_depth, &mut found);
    found
}

pub fn resolve_store_context(repo_or_path: &Path) -> StoreContext {
    let target = fs::canonicalize(repo_or_path).unwrap_or_else(|_| repo_or_path.to_path_buf());
    if let Some(git_root) = find_nearest_git_root(&target) {
        let key = match resolve_git_common_dir(&git_root) {
            Some(cdir) => format!("git::{}", cdir.display()),
            None => format!("git::{}", git_root.display()),
        };
        let digest = short_sha256_16(&key);
        return StoreContext {
            effective_code_root: git_root,
            store_key: key,
            store_digest: digest,
        };
    }

    let base_dir = if target.is_file() {
        target.parent().unwrap_or(&target).to_path_buf()
    } else {
        target
    };
    let child_roots = discover_child_git_repos(&base_dir, 2);
    let mut common_dirs: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut seen = HashSet::new();
    for (_, cr) in &child_roots {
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

pub fn check_git_ancestry(repo_root: &Path, commit_sha: &str, target_ref: &str) -> AncestryStatus {
    if !COMMIT_SHA_RE.is_match(commit_sha) {
        return AncestryStatus::Unknown;
    }
    let root_s = repo_root.to_string_lossy().into_owned();
    match Command::new("git")
        .args(["-C", &root_s, "merge-base", "--is-ancestor", commit_sha, target_ref])
        .output()
    {
        Ok(out) => match out.status.code() {
            Some(0) => AncestryStatus::Ancestor,
            Some(1) => AncestryStatus::NonAncestor,
            _ => AncestryStatus::Unknown,
        },
        Err(_) => AncestryStatus::Unknown,
    }
}
