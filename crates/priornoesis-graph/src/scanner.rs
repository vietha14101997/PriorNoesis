use priornoesis_core::git::{read_git_head_oid_bytes, GitOidError};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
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
    #[error("unsupported platform for fail-closed symlink-free scanning: {0}")]
    UnsupportedPlatformNoFollow(String),
    #[error("non-canonical or duplicate relative path '{raw}' (normalized '{normalized}')")]
    PathNormalizationCollision { raw: String, normalized: String },
    #[error("worktree observation budget '{resource}' exceeded: actual {actual} > limit {limit}")]
    BudgetExceeded {
        resource: &'static str,
        actual: usize,
        limit: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanLimits {
    pub max_source_files: usize,
    pub max_total_source_bytes: usize,
    pub max_total_manifest_bytes: usize,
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

pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
pub const RESOLUTION_PROFILE_ID_V1: u32 = 1;
pub const GO_SEMANTICS_COMPAT_VER: u32 = 5;
pub const JAVA_SEMANTICS_COMPAT_VER: u32 = 1;
pub const CSHARP_SEMANTICS_COMPAT_VER: u32 = 1;
pub const C_SEMANTICS_COMPAT_VER: u32 = 3;
pub const CPP_SEMANTICS_COMPAT_VER: u32 = 3;
pub const BASH_SEMANTICS_COMPAT_VER: u32 = 1;
pub const KOTLIN_SEMANTICS_COMPAT_VER: u32 = 1;
pub const SWIFT_SEMANTICS_COMPAT_VER: u32 = 1;

pub use crate::cc_preproc::{
    is_c_candidate_path, is_c_header_path, is_c_source_admitted, is_cpp_candidate_path,
    is_cpp_header_path, is_cpp_source_admitted,
};

pub const LANG_MASK_PYTHON: u32 = 1 << 0;
pub const LANG_MASK_TYPESCRIPT: u32 = 1 << 1;
pub const LANG_MASK_JAVASCRIPT: u32 = 1 << 2;
pub const LANG_MASK_RUST: u32 = 1 << 3;
pub const LANG_MASK_GO: u32 = 1 << 4;
pub const LANG_MASK_JAVA: u32 = 1 << 5;
pub const LANG_MASK_CSHARP: u32 = 1 << 6;
pub const LANG_MASK_C: u32 = 1 << 7;
pub const LANG_MASK_CPP: u32 = 1 << 8;
pub const LANG_MASK_BASH: u32 = 1 << 9;
pub const LANG_MASK_KOTLIN: u32 = 1 << 10;
pub const LANG_MASK_SWIFT: u32 = 1 << 11;

pub fn enabled_tier1a_langs_mask() -> u32 {
    let mut mask = 0u32;
    if cfg!(feature = "lang-python") {
        mask |= LANG_MASK_PYTHON;
    }
    if cfg!(feature = "lang-typescript") {
        mask |= LANG_MASK_TYPESCRIPT;
    }
    if cfg!(feature = "lang-javascript") {
        mask |= LANG_MASK_JAVASCRIPT;
    }
    if cfg!(feature = "lang-rust") {
        mask |= LANG_MASK_RUST;
    }
    mask
}

pub fn compiled_langs_mask() -> u32 {
    crate::lang_registry::compiled_grammars_mask()
}

pub fn enabled_implemented_langs_mask() -> u32 {
    crate::lang_registry::enabled_implemented_langs_mask()
}

/// Conservative, language-aware directory exclusion helper (D6).
/// Never globally excludes legitimate source directories like `build`, `out`, `bin`, `obj`, or `vendor`
/// when their corresponding language/manifest context is absent.
#[allow(dead_code)]
pub(crate) fn should_skip_dir_for_context(
    dir_name: &str,
    sibling_names: &[&str],
    enabled_langs_mask: u32,
) -> bool {
    if IGNORED_DIRS.contains(&dir_name) {
        return true;
    }
    if (enabled_langs_mask & (LANG_MASK_JAVA | LANG_MASK_KOTLIN)) != 0 && dir_name == ".gradle" {
        return true;
    }
    if (enabled_langs_mask & LANG_MASK_CSHARP) != 0
        && matches!(dir_name, "bin" | "obj")
        && sibling_names.iter().any(|s| s.ends_with(".csproj"))
    {
        return true;
    }
    if (enabled_langs_mask & (LANG_MASK_C | LANG_MASK_CPP)) != 0
        && dir_name.starts_with("cmake-build-")
    {
        return true;
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanOptions {
    pub enabled_langs_mask: u32,
    pub resolution_profile_id: u32,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            enabled_langs_mask: enabled_implemented_langs_mask(),
            resolution_profile_id: RESOLUTION_PROFILE_ID_V1,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KotlinPhysicalInventory {
    pub rejected_kt_paths: BTreeSet<String>,
    pub colocated_java_paths: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SwiftPhysicalInventory {
    pub rejected_swift_paths: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceSourceSnapshot {
    pub digest: WorktreeSnapshotDigest,
    pub sources: BTreeMap<String, Vec<u8>>,
    pub manifests: BTreeMap<String, Vec<u8>>,
    pub c_rejected_header_paths: BTreeSet<String>,
    pub cpp_rejected_header_paths: BTreeSet<String>,
    pub kotlin_inventory: KotlinPhysicalInventory,
    pub swift_inventory: SwiftPhysicalInventory,
    pub skipped_symlinks: Vec<String>,
    pub skipped_special_files: Vec<String>,
}

/// Optional deterministic hook invoked immediately before opening a child entry or root component (for TOCTOU tests).
#[derive(Default)]
pub struct ScanHooks<'a> {
    pub on_before_open: Option<&'a dyn Fn(&str)>,
    pub on_before_root_component: Option<&'a dyn Fn(&str)>,
}

pub fn scan_python_worktree(root: &Path) -> Result<WorktreeSourceSnapshot, SnapshotScanError> {
    scan_python_worktree_with_hooks(root, &ScanHooks::default())
}

pub fn scan_python_worktree_with_hooks(
    root: &Path,
    hooks: &ScanHooks<'_>,
) -> Result<WorktreeSourceSnapshot, SnapshotScanError> {
    let mut sources = BTreeMap::new();
    let mut skipped_symlinks = Vec::new();
    let mut skipped_special_files = Vec::new();

    let resolved_root = scan_platform(
        root,
        hooks,
        &mut sources,
        &mut skipped_symlinks,
        &mut skipped_special_files,
    )?;

    let git_oid = read_git_head_oid_bytes(&resolved_root)?;
    let (git_oid_len, git_head_oid) = git_oid.to_header_fields();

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

pub fn scan_workspace_worktree(root: &Path) -> Result<WorkspaceSourceSnapshot, SnapshotScanError> {
    scan_workspace_worktree_with_options(root, &ScanHooks::default(), ScanOptions::default())
}

pub fn scan_workspace_worktree_with_hooks(
    root: &Path,
    hooks: &ScanHooks<'_>,
) -> Result<WorkspaceSourceSnapshot, SnapshotScanError> {
    scan_workspace_worktree_with_options(root, hooks, ScanOptions::default())
}

pub fn scan_workspace_worktree_with_options(
    root: &Path,
    hooks: &ScanHooks<'_>,
    opts: ScanOptions,
) -> Result<WorkspaceSourceSnapshot, SnapshotScanError> {
    scan_workspace_worktree_inner(root, hooks, opts, None)
}

pub fn scan_workspace_worktree_with_limits(
    root: &Path,
    hooks: &ScanHooks<'_>,
    opts: ScanOptions,
    limits: &ScanLimits,
) -> Result<WorkspaceSourceSnapshot, SnapshotScanError> {
    scan_workspace_worktree_inner(root, hooks, opts, Some(limits))
}

fn scan_workspace_worktree_inner(
    root: &Path,
    hooks: &ScanHooks<'_>,
    opts: ScanOptions,
    limits: Option<&ScanLimits>,
) -> Result<WorkspaceSourceSnapshot, SnapshotScanError> {
    let mut sources = BTreeMap::new();
    let mut manifests = BTreeMap::new();
    let mut c_rejected_header_paths = BTreeSet::new();
    let mut cpp_rejected_header_paths = BTreeSet::new();
    let mut kotlin_inventory = KotlinPhysicalInventory::default();
    let mut swift_inventory = SwiftPhysicalInventory::default();
    let mut skipped_symlinks = Vec::new();
    let mut skipped_special_files = Vec::new();

    let mut retain_mode = WorkspaceScanMode::Retain;
    let resolved_root = scan_platform_workspace(
        root,
        hooks,
        opts.enabled_langs_mask,
        limits,
        &mut sources,
        &mut manifests,
        &mut c_rejected_header_paths,
        &mut cpp_rejected_header_paths,
        &mut kotlin_inventory,
        &mut swift_inventory,
        &mut skipped_symlinks,
        &mut skipped_special_files,
        &mut retain_mode,
    )?;

    let git_oid = read_git_head_oid_bytes(&resolved_root)?;
    let (git_oid_len, git_head_oid) = git_oid.to_header_fields();

    let dirty_sig = compute_dirty_sig_v2(
        opts.enabled_langs_mask,
        opts.resolution_profile_id,
        git_oid_len,
        &git_head_oid,
        &manifests,
        &sources,
        &c_rejected_header_paths,
        &cpp_rejected_header_paths,
        &kotlin_inventory.rejected_kt_paths,
        &kotlin_inventory.colocated_java_paths,
        &swift_inventory.rejected_swift_paths,
    );
    let digest = WorktreeSnapshotDigest {
        git_oid_len,
        git_head_oid,
        dirty_sig,
        file_count: sources.len(),
    };

    Ok(WorkspaceSourceSnapshot {
        digest,
        sources,
        manifests,
        c_rejected_header_paths,
        cpp_rejected_header_paths,
        kotlin_inventory,
        swift_inventory,
        skipped_symlinks,
        skipped_special_files,
    })
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeInventoryEntry {
    pub rel_path: String,
    pub size_bytes: u64,
    pub content_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeInventory {
    pub digest: WorktreeSnapshotDigest,
    pub source_entries: Vec<WorktreeInventoryEntry>,
    pub manifest_entries: Vec<WorktreeInventoryEntry>,
    pub c_rejected_header_paths: BTreeSet<String>,
    pub cpp_rejected_header_paths: BTreeSet<String>,
    pub kotlin_inventory: KotlinPhysicalInventory,
    pub swift_inventory: SwiftPhysicalInventory,
    pub skipped_symlinks: Vec<String>,
    pub skipped_special_files: Vec<String>,
}

#[derive(Debug)]
struct StreamingInventoryBuilder {
    source_entries: Vec<WorktreeInventoryEntry>,
    manifest_entries: Vec<WorktreeInventoryEntry>,
    seen_sources: BTreeSet<String>,
    seen_manifests: BTreeSet<String>,
    read_buf: Vec<u8>,
}

impl StreamingInventoryBuilder {
    fn new() -> Self {
        Self {
            source_entries: Vec::new(),
            manifest_entries: Vec::new(),
            seen_sources: BTreeSet::new(),
            seen_manifests: BTreeSet::new(),
            read_buf: vec![0u8; 256 * 1024],
        }
    }
}

enum WorkspaceScanMode<'a> {
    Retain,
    Inventory(&'a mut StreamingInventoryBuilder),
}

struct StreamedFileDigest {
    len: u64,
    blake3: [u8; 32],
    retained_bytes: Option<Vec<u8>>,
}

fn read_file_streaming_digest(
    mut file: File,
    scratch: &mut [u8],
    retain_bytes: bool,
    max_read_bytes: Option<u64>,
) -> Result<StreamedFileDigest, std::io::Error> {
    let mut hasher = blake3::Hasher::new();
    let mut len = 0u64;
    let mut retained = retain_bytes.then(Vec::new);
    let cap = max_read_bytes.unwrap_or(u64::MAX);
    while len < cap {
        let n = file.read(scratch)?;
        if n == 0 {
            break;
        }
        let take = ((cap - len).min(n as u64)) as usize;
        hasher.update(&scratch[..take]);
        if let Some(out) = retained.as_mut() {
            out.extend_from_slice(&scratch[..take]);
        }
        len += take as u64;
        if take < n {
            break;
        }
    }
    Ok(StreamedFileDigest {
        len,
        blake3: *hasher.finalize().as_bytes(),
        retained_bytes: retained,
    })
}

#[allow(clippy::too_many_arguments)]
fn process_inventory_file(
    builder: &mut StreamingInventoryBuilder,
    file: File,
    rel_path: String,
    is_manifest: bool,
    limits: Option<&ScanLimits>,
    total_source_bytes: &mut usize,
    total_manifest_bytes: &mut usize,
    c_rejected_header_paths: &mut BTreeSet<String>,
    cpp_rejected_header_paths: &mut BTreeSet<String>,
    kotlin_inventory: &mut KotlinPhysicalInventory,
    swift_inventory: &mut SwiftPhysicalInventory,
) -> Result<bool, SnapshotScanError> {
    let needs_bytes = !is_manifest
        && (is_c_candidate_path(&rel_path)
            || is_cpp_candidate_path(&rel_path)
            || is_bash_candidate_path(&rel_path)
            || is_kotlin_candidate_path(&rel_path)
            || is_swift_candidate_path(&rel_path));
    let max_read = if is_manifest {
        let read_cap = if let Some(lim) = limits {
            let rem = lim
                .max_total_manifest_bytes
                .saturating_sub(*total_manifest_bytes);
            (MAX_MANIFEST_BYTES + 1).min((rem as u64).saturating_add(1))
        } else {
            MAX_MANIFEST_BYTES + 1
        };
        Some(read_cap)
    } else if let Some(lim) = limits {
        let rem = lim
            .max_total_source_bytes
            .saturating_sub(*total_source_bytes);
        Some((rem as u64).saturating_add(1))
    } else {
        None
    };
    let streamed = {
        let scratch = std::mem::take(&mut builder.read_buf);
        let mut scratch = scratch;
        let result = read_file_streaming_digest(file, &mut scratch[..], needs_bytes, max_read);
        builder.read_buf = scratch;
        result
    }
    .map_err(|source| SnapshotScanError::UnreadableEntry {
        path: rel_path.clone(),
        source,
    })?;
    let byte_len = usize::try_from(streamed.len).unwrap_or(usize::MAX);

    if is_manifest {
        if streamed.len > MAX_MANIFEST_BYTES {
            return Err(SnapshotScanError::UnreadableEntry {
                path: rel_path,
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "manifest exceeds MAX_MANIFEST_BYTES",
                ),
            });
        }
        if let Some(lim) = limits {
            let next_m = total_manifest_bytes.saturating_add(byte_len);
            if next_m > lim.max_total_manifest_bytes {
                return Err(SnapshotScanError::BudgetExceeded {
                    resource: "max_total_manifest_bytes",
                    actual: next_m,
                    limit: lim.max_total_manifest_bytes,
                });
            }
            *total_manifest_bytes = next_m;
        }
    } else {
        if let Some(lim) = limits {
            let next_s = total_source_bytes.saturating_add(byte_len);
            if next_s > lim.max_total_source_bytes {
                return Err(SnapshotScanError::BudgetExceeded {
                    resource: "max_observed_source_bytes",
                    actual: next_s,
                    limit: lim.max_total_source_bytes,
                });
            }
        }
        let bytes = streamed.retained_bytes.as_deref().unwrap_or(&[]);
        if is_c_candidate_path(&rel_path) && !is_c_source_admitted(&rel_path, bytes) {
            if is_c_header_path(&rel_path) {
                let norm_path = normalize_rel_path_str(&rel_path);
                if norm_path != rel_path || c_rejected_header_paths.contains(&norm_path) {
                    return Err(SnapshotScanError::PathNormalizationCollision {
                        raw: rel_path,
                        normalized: norm_path,
                    });
                }
                c_rejected_header_paths.insert(norm_path);
            }
            return Ok(false);
        }
        if is_cpp_candidate_path(&rel_path) && !is_cpp_source_admitted(&rel_path, bytes) {
            if is_cpp_header_path(&rel_path) {
                let norm_path = normalize_rel_path_str(&rel_path);
                if norm_path != rel_path || cpp_rejected_header_paths.contains(&norm_path) {
                    return Err(SnapshotScanError::PathNormalizationCollision {
                        raw: rel_path,
                        normalized: norm_path,
                    });
                }
                cpp_rejected_header_paths.insert(norm_path);
            }
            return Ok(false);
        }
        if is_bash_candidate_path(&rel_path) && !is_bash_source_admitted(&rel_path, bytes) {
            return Ok(false);
        }
        if is_kotlin_candidate_path(&rel_path) && !is_kotlin_source_admitted(&rel_path, bytes) {
            let norm_path = normalize_rel_path_str(&rel_path);
            if norm_path != rel_path || kotlin_inventory.rejected_kt_paths.contains(&norm_path) {
                return Err(SnapshotScanError::PathNormalizationCollision {
                    raw: rel_path,
                    normalized: norm_path,
                });
            }
            kotlin_inventory.rejected_kt_paths.insert(norm_path);
            return Ok(false);
        }
        if is_swift_candidate_path(&rel_path) && !is_swift_source_admitted(&rel_path, bytes) {
            let norm_path = normalize_rel_path_str(&rel_path);
            if norm_path != rel_path || swift_inventory.rejected_swift_paths.contains(&norm_path) {
                return Err(SnapshotScanError::PathNormalizationCollision {
                    raw: rel_path,
                    normalized: norm_path,
                });
            }
            swift_inventory.rejected_swift_paths.insert(norm_path);
            return Ok(false);
        }
    }

    let norm_path = normalize_rel_path_str(&rel_path);
    if is_manifest {
        if norm_path != rel_path || builder.seen_manifests.contains(&norm_path) {
            return Err(SnapshotScanError::PathNormalizationCollision {
                raw: rel_path,
                normalized: norm_path,
            });
        }
        builder.seen_manifests.insert(norm_path.clone());
        builder.manifest_entries.push(WorktreeInventoryEntry {
            rel_path: norm_path,
            size_bytes: streamed.len,
            content_blake3: streamed.blake3,
        });
    } else {
        if let Some(lim) = limits {
            if builder.source_entries.len() >= lim.max_source_files {
                return Err(SnapshotScanError::BudgetExceeded {
                    resource: "max_observed_worktree_files",
                    actual: builder.source_entries.len() + 1,
                    limit: lim.max_source_files,
                });
            }
            let next_s = total_source_bytes.saturating_add(byte_len);
            if next_s > lim.max_total_source_bytes {
                return Err(SnapshotScanError::BudgetExceeded {
                    resource: "max_observed_source_bytes",
                    actual: next_s,
                    limit: lim.max_total_source_bytes,
                });
            }
            *total_source_bytes = next_s;
        }
        if norm_path != rel_path || builder.seen_sources.contains(&norm_path) {
            return Err(SnapshotScanError::PathNormalizationCollision {
                raw: rel_path,
                normalized: norm_path,
            });
        }
        builder.seen_sources.insert(norm_path.clone());
        builder.source_entries.push(WorktreeInventoryEntry {
            rel_path: norm_path,
            size_bytes: streamed.len,
            content_blake3: streamed.blake3,
        });
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn compute_dirty_sig_v2_inventory(
    enabled_langs_mask: u32,
    resolution_profile_id: u32,
    git_oid_len: u8,
    git_head_oid: &[u8; 32],
    manifests: &[WorktreeInventoryEntry],
    sources: &[WorktreeInventoryEntry],
    c_rejected_header_paths: &BTreeSet<String>,
    cpp_rejected_header_paths: &BTreeSet<String>,
    kt_rejected_paths: &BTreeSet<String>,
    kt_colocated_java_paths: &BTreeSet<String>,
    swift_rejected_paths: &BTreeSet<String>,
) -> [u8; 16] {
    let mut h = blake3::Hasher::new();
    h.update(b"jev-dirty-sig-v2\0");
    h.update(&enabled_langs_mask.to_le_bytes());
    h.update(&resolution_profile_id.to_le_bytes());
    h.update(&[git_oid_len]);
    h.update(git_head_oid);
    h.update(&(manifests.len() as u64).to_le_bytes());
    for entry in manifests {
        h.update(&(entry.rel_path.len() as u32).to_le_bytes());
        h.update(entry.rel_path.as_bytes());
        h.update(&entry.size_bytes.to_le_bytes());
        h.update(&entry.content_blake3);
    }
    h.update(&(sources.len() as u64).to_le_bytes());
    for entry in sources {
        h.update(&(entry.rel_path.len() as u32).to_le_bytes());
        h.update(entry.rel_path.as_bytes());
        h.update(&entry.size_bytes.to_le_bytes());
        h.update(&entry.content_blake3);
    }
    let has_go_inputs = sources.iter().any(|e| e.rel_path.ends_with(".go"))
        || manifests.iter().any(|e| {
            let p = e.rel_path.as_str();
            p == "go.mod" || p.ends_with("/go.mod") || p == "go.work" || p.ends_with("/go.work")
        });
    if (enabled_langs_mask & LANG_MASK_GO) != 0 && has_go_inputs {
        h.update(b"go-sem-compat\0");
        h.update(&GO_SEMANTICS_COMPAT_VER.to_le_bytes());
    }
    let has_java_inputs = sources.iter().any(|e| e.rel_path.ends_with(".java"));
    if (enabled_langs_mask & LANG_MASK_JAVA) != 0 && has_java_inputs {
        h.update(b"java-sem-compat\0");
        h.update(&JAVA_SEMANTICS_COMPAT_VER.to_le_bytes());
    }
    let has_csharp_inputs = sources.iter().any(|e| e.rel_path.ends_with(".cs"))
        || manifests.iter().any(|e| {
            let fname = std::path::Path::new(&e.rel_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            fname.eq_ignore_ascii_case("Directory.Build.props")
                || fname.eq_ignore_ascii_case("Directory.Build.targets")
                || has_csproj_filename(fname)
        });
    if (enabled_langs_mask & LANG_MASK_CSHARP) != 0 && has_csharp_inputs {
        h.update(b"csharp-sem-compat\0");
        h.update(&CSHARP_SEMANTICS_COMPAT_VER.to_le_bytes());
    }
    let has_c_inputs = sources
        .iter()
        .any(|e| is_c_candidate_path(&e.rel_path));
    if (enabled_langs_mask & LANG_MASK_C) != 0 && has_c_inputs {
        h.update(b"c-sem-compat\0");
        h.update(&C_SEMANTICS_COMPAT_VER.to_le_bytes());
        if !c_rejected_header_paths.is_empty() {
            h.update(b"c-rej-hdrs\0");
            h.update(&(c_rejected_header_paths.len() as u64).to_le_bytes());
            for rej in c_rejected_header_paths {
                h.update(&(rej.len() as u32).to_le_bytes());
                h.update(rej.as_bytes());
            }
        }
    }
    let has_cpp_inputs = sources
        .iter()
        .any(|e| is_cpp_candidate_path(&e.rel_path));
    if (enabled_langs_mask & LANG_MASK_CPP) != 0 && has_cpp_inputs {
        h.update(b"cpp-sem-compat\0");
        h.update(&CPP_SEMANTICS_COMPAT_VER.to_le_bytes());
        if !cpp_rejected_header_paths.is_empty() {
            h.update(b"cpp-rej-hdrs\0");
            h.update(&(cpp_rejected_header_paths.len() as u64).to_le_bytes());
            for rej in cpp_rejected_header_paths {
                h.update(&(rej.len() as u32).to_le_bytes());
                h.update(rej.as_bytes());
            }
        }
    }
    let has_bash_inputs = sources
        .iter()
        .any(|e| is_bash_candidate_path(&e.rel_path));
    if (enabled_langs_mask & LANG_MASK_BASH) != 0 && has_bash_inputs {
        h.update(b"bash-sem-compat\0");
        h.update(&BASH_SEMANTICS_COMPAT_VER.to_le_bytes());
    }
    let has_kotlin_inputs = sources
        .iter()
        .any(|e| is_kotlin_candidate_path(&e.rel_path))
        || !kt_rejected_paths.is_empty()
        || !kt_colocated_java_paths.is_empty();
    if (enabled_langs_mask & LANG_MASK_KOTLIN) != 0 && has_kotlin_inputs {
        h.update(b"kotlin-sem-compat\0");
        h.update(&KOTLIN_SEMANTICS_COMPAT_VER.to_le_bytes());
        if !kt_rejected_paths.is_empty() {
            h.update(b"kotlin-rej-srcs\0");
            h.update(&(kt_rejected_paths.len() as u64).to_le_bytes());
            for rej in kt_rejected_paths {
                h.update(&(rej.len() as u32).to_le_bytes());
                h.update(rej.as_bytes());
            }
        }
        if !kt_colocated_java_paths.is_empty() {
            h.update(b"kotlin-java-ctx\0");
            h.update(&(kt_colocated_java_paths.len() as u64).to_le_bytes());
            for jp in kt_colocated_java_paths {
                h.update(&(jp.len() as u32).to_le_bytes());
                h.update(jp.as_bytes());
            }
        }
    }
    let has_swift_admitted = sources
        .iter()
        .any(|e| is_swift_candidate_path(&e.rel_path));
    if (enabled_langs_mask & LANG_MASK_SWIFT) != 0
        && (has_swift_admitted || !swift_rejected_paths.is_empty())
    {
        h.update(b"swift-sem-compat\0");
        h.update(&SWIFT_SEMANTICS_COMPAT_VER.to_le_bytes());
        if !swift_rejected_paths.is_empty() {
            h.update(b"swift-rej-srcs\0");
            h.update(&(swift_rejected_paths.len() as u64).to_le_bytes());
            for rej in swift_rejected_paths {
                h.update(&(rej.len() as u32).to_le_bytes());
                h.update(rej.as_bytes());
            }
        }
    }
    let out = h.finalize();
    let mut sig = [0u8; 16];
    sig.copy_from_slice(&out.as_bytes()[..16]);
    sig
}


pub fn scan_workspace_inventory_with_options(
    root: &Path,
    hooks: &ScanHooks<'_>,
    opts: ScanOptions,
) -> Result<WorktreeInventory, SnapshotScanError> {
    scan_workspace_inventory_inner(root, hooks, opts, None)
}

pub fn scan_workspace_inventory_with_limits(
    root: &Path,
    hooks: &ScanHooks<'_>,
    opts: ScanOptions,
    limits: &ScanLimits,
) -> Result<WorktreeInventory, SnapshotScanError> {
    scan_workspace_inventory_inner(root, hooks, opts, Some(limits))
}

fn scan_workspace_inventory_inner(
    root: &Path,
    hooks: &ScanHooks<'_>,
    opts: ScanOptions,
    limits: Option<&ScanLimits>,
) -> Result<WorktreeInventory, SnapshotScanError> {
    let mut sources = BTreeMap::new();
    let mut manifests = BTreeMap::new();
    let mut c_rejected_header_paths = BTreeSet::new();
    let mut cpp_rejected_header_paths = BTreeSet::new();
    let mut kotlin_inventory = KotlinPhysicalInventory::default();
    let mut swift_inventory = SwiftPhysicalInventory::default();
    let mut skipped_symlinks = Vec::new();
    let mut skipped_special_files = Vec::new();
    let mut builder = StreamingInventoryBuilder::new();
    let mut mode = WorkspaceScanMode::Inventory(&mut builder);

    let resolved_root = scan_platform_workspace(
        root,
        hooks,
        opts.enabled_langs_mask,
        limits,
        &mut sources,
        &mut manifests,
        &mut c_rejected_header_paths,
        &mut cpp_rejected_header_paths,
        &mut kotlin_inventory,
        &mut swift_inventory,
        &mut skipped_symlinks,
        &mut skipped_special_files,
        &mut mode,
    )?;
    let builder = match mode {
        WorkspaceScanMode::Inventory(builder) => builder,
        WorkspaceScanMode::Retain => unreachable!(),
    };

    let git_oid = read_git_head_oid_bytes(&resolved_root)?;
    let (git_oid_len, git_head_oid) = git_oid.to_header_fields();
    builder.source_entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    builder
        .manifest_entries
        .sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let dirty_sig = compute_dirty_sig_v2_inventory(
        opts.enabled_langs_mask,
        opts.resolution_profile_id,
        git_oid_len,
        &git_head_oid,
        &builder.manifest_entries,
        &builder.source_entries,
        &c_rejected_header_paths,
        &cpp_rejected_header_paths,
        &kotlin_inventory.rejected_kt_paths,
        &kotlin_inventory.colocated_java_paths,
        &swift_inventory.rejected_swift_paths,
    );
    let digest = WorktreeSnapshotDigest {
        git_oid_len,
        git_head_oid,
        dirty_sig,
        file_count: builder.source_entries.len(),
    };
    Ok(WorktreeInventory {
        digest,
        source_entries: std::mem::take(&mut builder.source_entries),
        manifest_entries: std::mem::take(&mut builder.manifest_entries),
        c_rejected_header_paths,
        cpp_rejected_header_paths,
        kotlin_inventory,
        swift_inventory,
        skipped_symlinks,
        skipped_special_files,
    })
}

pub fn scan_workspace_worktree_digest_only(
    root: &Path,
    hooks: &ScanHooks<'_>,
    opts: ScanOptions,
) -> Result<WorktreeSnapshotDigest, SnapshotScanError> {
    let inventory = scan_workspace_inventory_with_options(root, hooks, opts)?;
    Ok(inventory.digest)
}

pub fn scan_workspace_worktree_digest_only_with_limits(
    root: &Path,
    hooks: &ScanHooks<'_>,
    opts: ScanOptions,
    limits: &ScanLimits,
) -> Result<WorktreeSnapshotDigest, SnapshotScanError> {
    let inventory = scan_workspace_inventory_with_limits(root, hooks, opts, limits)?;
    Ok(inventory.digest)
}

#[inline]
fn has_csproj_filename(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() > 7 && b[b.len() - 7..].eq_ignore_ascii_case(b".csproj")
}

#[inline]
pub fn is_bash_candidate_path(rel_path: &str) -> bool {
    let fname = rel_path.rsplit(['/', '\\']).next().unwrap_or(rel_path);
    (fname.len() > 5 && fname.ends_with(".bash")) || (fname.len() > 3 && fname.ends_with(".sh"))
}

/// Deterministic Bash source admission predicate (D-SH-1 / SH-C11):
/// - `.bash` admitted unless line 1 carries a contradicting/unrecognized shebang.
/// - `.sh` admitted ONLY when line 1 at byte 0 carries a supported explicit Bash shebang.
/// - Rejects UTF-8 BOM at byte 0, NUL bytes, non-UTF-8 content, and extensionless/uppercase paths.
pub fn is_bash_source_admitted(rel_path: &str, bytes: &[u8]) -> bool {
    let fname = rel_path.rsplit(['/', '\\']).next().unwrap_or(rel_path);
    let is_dot_bash = fname.len() > 5 && fname.ends_with(".bash");
    let is_dot_sh = fname.len() > 3 && fname.ends_with(".sh");
    if !is_dot_bash && !is_dot_sh {
        return false;
    }
    if bytes.is_empty() {
        return is_dot_bash;
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) || bytes.contains(&0u8) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let first_line_raw = text.split('\n').next().unwrap_or("");
    let first_line = first_line_raw.strip_suffix('\r').unwrap_or(first_line_raw);
    if let Some(after_shebang) = first_line.strip_prefix("#!") {
        let mut tokens = after_shebang.split_ascii_whitespace();
        let Some(t0) = tokens.next() else {
            return false;
        };
        if matches!(t0, "/bin/bash" | "/usr/bin/bash" | "/usr/local/bin/bash") {
            return true;
        }
        if matches!(t0, "/usr/bin/env" | "/bin/env") {
            let Some(t1) = tokens.next() else {
                return false;
            };
            if t1 == "bash" {
                return true;
            }
            if t1 == "-S" {
                return tokens.next() == Some("bash");
            }
            return false;
        }
        return false;
    }
    is_dot_bash
}

#[inline]
pub fn is_kotlin_candidate_path(rel_path: &str) -> bool {
    let fname = rel_path.rsplit(['/', '\\']).next().unwrap_or(rel_path);
    fname.len() > 3 && fname.ends_with(".kt")
}

/// Deterministic Kotlin source admission predicate (KT-C01b):
/// - Lowercase `.kt` with non-empty stem (excludes `.kts`, `.KT`, extensionless).
/// - Rejects UTF-8 BOM at byte 0, embedded NUL bytes, and invalid UTF-8.
pub fn is_kotlin_source_admitted(rel_path: &str, bytes: &[u8]) -> bool {
    if !is_kotlin_candidate_path(rel_path) {
        return false;
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) || bytes.contains(&0u8) {
        return false;
    }
    std::str::from_utf8(bytes).is_ok()
}

/// Deterministic Swift candidate path predicate:
/// - Lowercase `.swift` with non-empty stem (excludes `.SWIFT`, `.swiftinterface`, extensionless).
/// - Excludes build manifests `Package.swift` and `Package@swift-*.swift` as non-candidates.
#[inline]
pub fn is_swift_candidate_path(rel_path: &str) -> bool {
    let fname = rel_path.rsplit(['/', '\\']).next().unwrap_or(rel_path);
    if fname == "Package.swift"
        || (fname.starts_with("Package@swift-") && fname.ends_with(".swift"))
    {
        return false;
    }
    fname.len() > 6 && fname.ends_with(".swift")
}

/// Deterministic Swift source admission predicate (SW-C01b / SW-C01c):
/// - Must pass `is_swift_candidate_path`.
/// - Rejects UTF-8 BOM at byte 0, embedded NUL bytes, and invalid UTF-8.
pub fn is_swift_source_admitted(rel_path: &str, bytes: &[u8]) -> bool {
    if !is_swift_candidate_path(rel_path) {
        return false;
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) || bytes.contains(&0u8) {
        return false;
    }
    std::str::from_utf8(bytes).is_ok()
}

fn is_manifest_file_name(name: &str, enabled_langs_mask: u32) -> bool {
    if (enabled_langs_mask & LANG_MASK_RUST) != 0 && name == "Cargo.toml" {
        return true;
    }
    if (enabled_langs_mask & (LANG_MASK_TYPESCRIPT | LANG_MASK_JAVASCRIPT)) != 0
        && matches!(name, "tsconfig.json" | "jsconfig.json" | "package.json")
    {
        return true;
    }
    if (enabled_langs_mask & LANG_MASK_GO) != 0 && matches!(name, "go.mod" | "go.work") {
        return true;
    }
    (enabled_langs_mask & LANG_MASK_CSHARP) != 0
        && (name.eq_ignore_ascii_case("Directory.Build.props")
            || name.eq_ignore_ascii_case("Directory.Build.targets")
            || has_csproj_filename(name))
}

fn is_enabled_source_rel_path(rel_path: &str, mask: u32) -> bool {
    if (mask & LANG_MASK_PYTHON) != 0 && (rel_path.ends_with(".py") || rel_path.ends_with(".pyi")) {
        return true;
    }
    if (mask & LANG_MASK_TYPESCRIPT) != 0
        && (rel_path.ends_with(".ts")
            || rel_path.ends_with(".tsx")
            || rel_path.ends_with(".mts")
            || rel_path.ends_with(".cts")
            || rel_path.ends_with(".d.ts")
            || rel_path.ends_with(".d.mts")
            || rel_path.ends_with(".d.cts"))
    {
        return true;
    }
    if (mask & LANG_MASK_JAVASCRIPT) != 0
        && (rel_path.ends_with(".js")
            || rel_path.ends_with(".jsx")
            || rel_path.ends_with(".mjs")
            || rel_path.ends_with(".cjs"))
    {
        return true;
    }
    if (mask & LANG_MASK_RUST) != 0 && rel_path.ends_with(".rs") {
        return true;
    }
    if (mask & LANG_MASK_GO) != 0 && rel_path.ends_with(".go") {
        return true;
    }
    if (mask & LANG_MASK_JAVA) != 0 && rel_path.ends_with(".java") {
        return true;
    }
    if (mask & LANG_MASK_CSHARP) != 0 && rel_path.ends_with(".cs") {
        return true;
    }
    if (mask & LANG_MASK_C) != 0 && is_c_candidate_path(rel_path) {
        return true;
    }
    if (mask & LANG_MASK_CPP) != 0 && is_cpp_candidate_path(rel_path) {
        return true;
    }
    if (mask & LANG_MASK_BASH) != 0 && is_bash_candidate_path(rel_path) {
        return true;
    }
    if (mask & LANG_MASK_KOTLIN) != 0 && is_kotlin_candidate_path(rel_path) {
        return true;
    }
    if (mask & LANG_MASK_SWIFT) != 0 && is_swift_candidate_path(rel_path) {
        return true;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn compute_dirty_sig_v2<KM: Ord + AsRef<str>, VM: AsRef<[u8]>, KS: Ord + AsRef<str>, VS: AsRef<[u8]>>(
    enabled_langs_mask: u32,
    resolution_profile_id: u32,
    git_oid_len: u8,
    git_head_oid: &[u8; 32],
    manifests: &BTreeMap<KM, VM>,
    sources: &BTreeMap<KS, VS>,
    c_rejected_header_paths: &BTreeSet<String>,
    cpp_rejected_header_paths: &BTreeSet<String>,
    kt_rejected_paths: &BTreeSet<String>,
    kt_colocated_java_paths: &BTreeSet<String>,
    swift_rejected_paths: &BTreeSet<String>,
) -> [u8; 16] {
    let mut h = blake3::Hasher::new();
    h.update(b"jev-dirty-sig-v2\0");
    h.update(&enabled_langs_mask.to_le_bytes());
    h.update(&resolution_profile_id.to_le_bytes());
    h.update(&[git_oid_len]);
    h.update(git_head_oid);
    h.update(&(manifests.len() as u64).to_le_bytes());
    for (rel, bytes) in manifests {
        let rel_s = rel.as_ref();
        let b = bytes.as_ref();
        h.update(&(rel_s.len() as u32).to_le_bytes());
        h.update(rel_s.as_bytes());
        h.update(&(b.len() as u64).to_le_bytes());
        h.update(blake3::hash(b).as_bytes());
    }
    h.update(&(sources.len() as u64).to_le_bytes());
    for (rel, bytes) in sources {
        let rel_s = rel.as_ref();
        let b = bytes.as_ref();
        h.update(&(rel_s.len() as u32).to_le_bytes());
        h.update(rel_s.as_bytes());
        h.update(&(b.len() as u64).to_le_bytes());
        h.update(blake3::hash(b).as_bytes());
    }
    let has_go_inputs = sources.keys().any(|p| p.as_ref().ends_with(".go"))
        || manifests.keys().any(|p| {
            let p = p.as_ref();
            p == "go.mod" || p.ends_with("/go.mod") || p == "go.work" || p.ends_with("/go.work")
        });
    if (enabled_langs_mask & LANG_MASK_GO) != 0 && has_go_inputs {
        h.update(b"go-sem-compat\0");
        h.update(&GO_SEMANTICS_COMPAT_VER.to_le_bytes());
    }
    let has_java_inputs = sources.keys().any(|p| p.as_ref().ends_with(".java"));
    if (enabled_langs_mask & LANG_MASK_JAVA) != 0 && has_java_inputs {
        h.update(b"java-sem-compat\0");
        h.update(&JAVA_SEMANTICS_COMPAT_VER.to_le_bytes());
    }
    let has_csharp_inputs = sources.keys().any(|p| p.as_ref().ends_with(".cs"))
        || manifests.keys().any(|p| {
            let fname = std::path::Path::new(p.as_ref())
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            fname.eq_ignore_ascii_case("Directory.Build.props")
                || fname.eq_ignore_ascii_case("Directory.Build.targets")
                || has_csproj_filename(fname)
        });
    if (enabled_langs_mask & LANG_MASK_CSHARP) != 0 && has_csharp_inputs {
        h.update(b"csharp-sem-compat\0");
        h.update(&CSHARP_SEMANTICS_COMPAT_VER.to_le_bytes());
    }
    let has_c_inputs = sources
        .iter()
        .any(|(p, b)| is_c_source_admitted(p.as_ref(), b.as_ref()));
    if (enabled_langs_mask & LANG_MASK_C) != 0 && has_c_inputs {
        h.update(b"c-sem-compat\0");
        h.update(&C_SEMANTICS_COMPAT_VER.to_le_bytes());
        if !c_rejected_header_paths.is_empty() {
            h.update(b"c-rej-hdrs\0");
            h.update(&(c_rejected_header_paths.len() as u64).to_le_bytes());
            for rej in c_rejected_header_paths {
                h.update(&(rej.len() as u32).to_le_bytes());
                h.update(rej.as_bytes());
            }
        }
    }
    let has_cpp_inputs = sources
        .iter()
        .any(|(p, b)| is_cpp_source_admitted(p.as_ref(), b.as_ref()));
    if (enabled_langs_mask & LANG_MASK_CPP) != 0 && has_cpp_inputs {
        h.update(b"cpp-sem-compat\0");
        h.update(&CPP_SEMANTICS_COMPAT_VER.to_le_bytes());
        if !cpp_rejected_header_paths.is_empty() {
            h.update(b"cpp-rej-hdrs\0");
            h.update(&(cpp_rejected_header_paths.len() as u64).to_le_bytes());
            for rej in cpp_rejected_header_paths {
                h.update(&(rej.len() as u32).to_le_bytes());
                h.update(rej.as_bytes());
            }
        }
    }
    let has_bash_inputs = sources
        .iter()
        .any(|(p, b)| is_bash_source_admitted(p.as_ref(), b.as_ref()));
    if (enabled_langs_mask & LANG_MASK_BASH) != 0 && has_bash_inputs {
        h.update(b"bash-sem-compat\0");
        h.update(&BASH_SEMANTICS_COMPAT_VER.to_le_bytes());
    }
    let has_kotlin_inputs = sources
        .iter()
        .any(|(p, b)| is_kotlin_source_admitted(p.as_ref(), b.as_ref()))
        || !kt_rejected_paths.is_empty()
        || !kt_colocated_java_paths.is_empty();
    if (enabled_langs_mask & LANG_MASK_KOTLIN) != 0 && has_kotlin_inputs {
        h.update(b"kotlin-sem-compat\0");
        h.update(&KOTLIN_SEMANTICS_COMPAT_VER.to_le_bytes());
        if !kt_rejected_paths.is_empty() {
            h.update(b"kotlin-rej-srcs\0");
            h.update(&(kt_rejected_paths.len() as u64).to_le_bytes());
            for rej in kt_rejected_paths {
                h.update(&(rej.len() as u32).to_le_bytes());
                h.update(rej.as_bytes());
            }
        }
        if !kt_colocated_java_paths.is_empty() {
            h.update(b"kotlin-java-ctx\0");
            h.update(&(kt_colocated_java_paths.len() as u64).to_le_bytes());
            for jp in kt_colocated_java_paths {
                h.update(&(jp.len() as u32).to_le_bytes());
                h.update(jp.as_bytes());
            }
        }
    }
    let has_swift_admitted = sources
        .iter()
        .any(|(p, b)| is_swift_source_admitted(p.as_ref(), b.as_ref()));
    if (enabled_langs_mask & LANG_MASK_SWIFT) != 0
        && (has_swift_admitted || !swift_rejected_paths.is_empty())
    {
        h.update(b"swift-sem-compat\0");
        h.update(&SWIFT_SEMANTICS_COMPAT_VER.to_le_bytes());
        if !swift_rejected_paths.is_empty() {
            h.update(b"swift-rej-srcs\0");
            h.update(&(swift_rejected_paths.len() as u64).to_le_bytes());
            for rej in swift_rejected_paths {
                h.update(&(rej.len() as u32).to_le_bytes());
                h.update(rej.as_bytes());
            }
        }
    }
    let out = h.finalize();
    let mut sig = [0u8; 16];
    sig.copy_from_slice(&out.as_bytes()[..16]);
    sig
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
fn open_root_nofollow_unix(
    root: &Path,
    hooks: &ScanHooks<'_>,
) -> Result<(std::os::unix::io::OwnedFd, PathBuf), SnapshotScanError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    let abs_root = if root.is_absolute() {
        root.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|source| SnapshotScanError::RootOpenFailed {
                path: root.to_path_buf(),
                source,
            })?
            .join(root)
    };

    let slash = CString::new("/").expect("static slash");
    let root_fd_raw = unsafe {
        libc::open(
            slash.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd_raw < 0 {
        return Err(SnapshotScanError::RootOpenFailed {
            path: root.to_path_buf(),
            source: std::io::Error::last_os_error(),
        });
    }
    let mut cur_fd = unsafe { OwnedFd::from_raw_fd(root_fd_raw) };
    let mut resolved = PathBuf::from("/");
    let mut depth = 0usize;

    for comp in abs_root.components() {
        match comp {
            std::path::Component::RootDir => {}
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir | std::path::Component::Prefix(_) => {
                return Err(SnapshotScanError::RootOpenFailed {
                    path: root.to_path_buf(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "worktree root contains unsupported path component",
                    ),
                });
            }
            std::path::Component::Normal(seg) => {
                let seg_bytes = seg.as_bytes();
                let seg_c = CString::new(seg_bytes).map_err(|_| SnapshotScanError::NonUtf8Path {
                    path: root.display().to_string(),
                })?;
                if let Some(cb) = hooks.on_before_root_component {
                    cb(&resolved.join(seg).to_string_lossy());
                }
                let next_raw = unsafe {
                    libc::openat(
                        cur_fd.as_raw_fd(),
                        seg_c.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if next_raw >= 0 {
                    cur_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
                    resolved.push(seg);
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
                        return Err(SnapshotScanError::RootOpenFailed {
                            path: root.to_path_buf(),
                            source: std::io::Error::last_os_error(),
                        });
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
                        return Err(SnapshotScanError::RootOpenFailed {
                            path: root.to_path_buf(),
                            source: std::io::Error::last_os_error(),
                        });
                    }
                    cur_fd = unsafe { OwnedFd::from_raw_fd(target_raw) };
                    resolved.push("private");
                    resolved.push(seg);
                    depth += 2;
                    continue;
                }
                return Err(SnapshotScanError::RootOpenFailed {
                    path: root.to_path_buf(),
                    source: err,
                });
            }
        }
    }

    Ok((cur_fd, resolved))
}

fn normalize_rel_path_str(p: &str) -> String {
    p.trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

#[cfg(unix)]
fn scan_platform(
    root: &Path,
    hooks: &ScanHooks<'_>,
    sources: &mut BTreeMap<String, Vec<u8>>,
    skipped_symlinks: &mut Vec<String>,
    skipped_special_files: &mut Vec<String>,
) -> Result<PathBuf, SnapshotScanError> {
    use std::ffi::{CStr, CString};
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    let (root_owned, resolved_root) = open_root_nofollow_unix(root, hooks)?;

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

    fn check_nested_git_boundary(
        child_fd: RawFd,
        rel_path: &str,
    ) -> Result<bool, SnapshotScanError> {
        let dot_git = CString::new(".git").expect("static .git");
        let mut git_st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                child_fd,
                dot_git.as_ptr(),
                &mut git_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            return Ok(true);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            Ok(false)
        } else {
            Err(SnapshotScanError::UnreadableEntry {
                path: format!("{rel_path}/.git"),
                source: err,
            })
        }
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
                if check_nested_git_boundary(child_owned.as_raw_fd(), &rel_path)? {
                    continue;
                }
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
                let norm_path = normalize_rel_path_str(&rel_path);
                if norm_path != rel_path || sources.contains_key(&norm_path) {
                    return Err(SnapshotScanError::PathNormalizationCollision {
                        raw: rel_path,
                        normalized: norm_path,
                    });
                }
                sources.insert(norm_path, bytes);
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
    )?;
    Ok(resolved_root)
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn scan_platform_workspace(
    root: &Path,
    hooks: &ScanHooks<'_>,
    enabled_langs_mask: u32,
    limits: Option<&ScanLimits>,
    sources: &mut BTreeMap<String, Vec<u8>>,
    manifests: &mut BTreeMap<String, Vec<u8>>,
    c_rejected_header_paths: &mut BTreeSet<String>,
    cpp_rejected_header_paths: &mut BTreeSet<String>,
    kotlin_inventory: &mut KotlinPhysicalInventory,
    swift_inventory: &mut SwiftPhysicalInventory,
    skipped_symlinks: &mut Vec<String>,
    skipped_special_files: &mut Vec<String>,
    mode: &mut WorkspaceScanMode<'_>,
) -> Result<PathBuf, SnapshotScanError> {
    use std::ffi::{CStr, CString};
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    let (root_owned, resolved_root) = open_root_nofollow_unix(root, hooks)?;

    fn read_sorted_entries_ws(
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

    fn check_nested_git_boundary_ws(
        child_fd: RawFd,
        rel_path: &str,
    ) -> Result<bool, SnapshotScanError> {
        let dot_git = CString::new(".git").expect("static .git");
        let mut git_st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                child_fd,
                dot_git.as_ptr(),
                &mut git_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            return Ok(true);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            Ok(false)
        } else {
            Err(SnapshotScanError::UnreadableEntry {
                path: format!("{rel_path}/.git"),
                source: err,
            })
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_ws_fd(
        dir_fd: RawFd,
        rel_prefix: &str,
        hooks: &ScanHooks<'_>,
        enabled_langs_mask: u32,
        limits: Option<&ScanLimits>,
        total_source_bytes: &mut usize,
        total_manifest_bytes: &mut usize,
        sources: &mut BTreeMap<String, Vec<u8>>,
        manifests: &mut BTreeMap<String, Vec<u8>>,
        c_rejected_header_paths: &mut BTreeSet<String>,
        cpp_rejected_header_paths: &mut BTreeSet<String>,
        kotlin_inventory: &mut KotlinPhysicalInventory,
        swift_inventory: &mut SwiftPhysicalInventory,
        skipped_symlinks: &mut Vec<String>,
        skipped_special_files: &mut Vec<String>,
        mode: &mut WorkspaceScanMode<'_>,
    ) -> Result<(), SnapshotScanError> {
        let entries = read_sorted_entries_ws(dir_fd, rel_prefix)?;
        let dir_has_regular_go_mod = entries.iter().any(|(en, c_en)| {
            if en != "go.mod" {
                return false;
            }
            let mut gm_st: libc::stat = unsafe { std::mem::zeroed() };
            let gm_rc = unsafe {
                libc::fstatat(
                    dir_fd,
                    c_en.as_ptr(),
                    &mut gm_st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            gm_rc == 0 && (gm_st.st_mode & libc::S_IFMT) == libc::S_IFREG
        });
        let dir_has_regular_csproj = entries.iter().any(|(en, c_en)| {
            if !has_csproj_filename(en) {
                return false;
            }
            let mut cs_st: libc::stat = unsafe { std::mem::zeroed() };
            let cs_rc = unsafe {
                libc::fstatat(
                    dir_fd,
                    c_en.as_ptr(),
                    &mut cs_st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            cs_rc == 0 && (cs_st.st_mode & libc::S_IFMT) == libc::S_IFREG
        });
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
                if check_nested_git_boundary_ws(child_owned.as_raw_fd(), &rel_path)? {
                    continue;
                }
                let mut child_mask = enabled_langs_mask;
                if (enabled_langs_mask & LANG_MASK_GO) != 0
                    && name == "vendor"
                    && dir_has_regular_go_mod
                {
                    let mod_txt_c = CString::new("modules.txt").expect("static modules.txt");
                    let mut mt_st: libc::stat = unsafe { std::mem::zeroed() };
                    let mt_rc = unsafe {
                        libc::fstatat(
                            child_owned.as_raw_fd(),
                            mod_txt_c.as_ptr(),
                            &mut mt_st,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    };
                    if mt_rc == 0 && (mt_st.st_mode & libc::S_IFMT) == libc::S_IFREG {
                        child_mask &= !LANG_MASK_GO;
                        if child_mask == 0 {
                            continue;
                        }
                    }
                }
                if (child_mask & (LANG_MASK_JAVA | LANG_MASK_KOTLIN)) != 0 && name == ".gradle" {
                    child_mask &= !(LANG_MASK_JAVA | LANG_MASK_KOTLIN);
                    if child_mask == 0 {
                        continue;
                    }
                }
                if (child_mask & LANG_MASK_CSHARP) != 0
                    && dir_has_regular_csproj
                    && matches!(name.as_str(), "bin" | "obj")
                {
                    child_mask &= !LANG_MASK_CSHARP;
                    if child_mask == 0 {
                        continue;
                    }
                }
                if (child_mask & (LANG_MASK_C | LANG_MASK_CPP)) != 0
                    && name.starts_with("cmake-build-")
                {
                    child_mask &= !(LANG_MASK_C | LANG_MASK_CPP);
                    if child_mask == 0 {
                        continue;
                    }
                }
                if (child_mask & LANG_MASK_SWIFT) != 0 && matches!(name.as_str(), ".build" | ".swiftpm")
                {
                    child_mask &= !LANG_MASK_SWIFT;
                    if child_mask == 0 {
                        continue;
                    }
                }
                walk_ws_fd(
                    child_owned.as_raw_fd(),
                    &rel_path,
                    hooks,
                    child_mask,
                    limits,
                    total_source_bytes,
                    total_manifest_bytes,
                    sources,
                    manifests,
                    c_rejected_header_paths,
                    cpp_rejected_header_paths,
                    kotlin_inventory,
                    swift_inventory,
                    skipped_symlinks,
                    skipped_special_files,
                    mode,
                )?;
            } else if file_type == libc::S_IFREG {
                if (enabled_langs_mask & LANG_MASK_KOTLIN) != 0 && rel_path.ends_with(".java") {
                    let norm_path = normalize_rel_path_str(&rel_path);
                    if norm_path != rel_path
                        || kotlin_inventory.colocated_java_paths.contains(&norm_path)
                    {
                        return Err(SnapshotScanError::PathNormalizationCollision {
                            raw: rel_path,
                            normalized: norm_path,
                        });
                    }
                    kotlin_inventory.colocated_java_paths.insert(norm_path);
                }
                let is_manifest = is_manifest_file_name(&name, enabled_langs_mask);
                let is_source = is_enabled_source_rel_path(&rel_path, enabled_langs_mask);
                if !is_manifest && !is_source {
                    continue;
                }
                if let Some(lim) = limits {
                    let st_size_usize = usize::try_from(st.st_size.max(0)).unwrap_or(usize::MAX);
                    if is_manifest {
                        let projected = total_manifest_bytes.saturating_add(st_size_usize);
                        if projected > lim.max_total_manifest_bytes {
                            return Err(SnapshotScanError::BudgetExceeded {
                                resource: "max_total_manifest_bytes",
                                actual: projected,
                                limit: lim.max_total_manifest_bytes,
                            });
                        }
                    } else {
                        let is_unconditionally_admitted = !(is_c_candidate_path(&rel_path)
                            || is_cpp_candidate_path(&rel_path)
                            || is_bash_candidate_path(&rel_path)
                            || is_kotlin_candidate_path(&rel_path)
                            || is_swift_candidate_path(&rel_path));
                        if is_unconditionally_admitted {
                            if sources.len() >= lim.max_source_files {
                                return Err(SnapshotScanError::BudgetExceeded {
                                    resource: "max_observed_worktree_files",
                                    actual: sources.len() + 1,
                                    limit: lim.max_source_files,
                                });
                            }
                            let projected = total_source_bytes.saturating_add(st_size_usize);
                            if projected > lim.max_total_source_bytes {
                                return Err(SnapshotScanError::BudgetExceeded {
                                    resource: "max_observed_source_bytes",
                                    actual: projected,
                                    limit: lim.max_total_source_bytes,
                                });
                            }
                        }
                    }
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
                let file = unsafe { File::from_raw_fd(leaf_fd) };
                let meta = file.metadata().map_err(|source| SnapshotScanError::UnreadableEntry {
                    path: rel_path.clone(),
                    source,
                })?;
                if !meta.is_file() {
                    return Err(SnapshotScanError::ConcurrentMutation { path: rel_path });
                }
                if let WorkspaceScanMode::Inventory(builder) = mode {
                    process_inventory_file(
                        builder,
                        file,
                        rel_path,
                        is_manifest,
                        limits,
                        total_source_bytes,
                        total_manifest_bytes,
                        c_rejected_header_paths,
                        cpp_rejected_header_paths,
                        kotlin_inventory,
                        swift_inventory,
                    )?;
                    continue;
                }
                let mut bytes = Vec::with_capacity((meta.len() as usize).min(MAX_MANIFEST_BYTES as usize));
                if is_manifest {
                    let read_cap = if let Some(lim) = limits {
                        let rem = lim.max_total_manifest_bytes.saturating_sub(*total_manifest_bytes);
                        (MAX_MANIFEST_BYTES + 1).min((rem as u64).saturating_add(1))
                    } else {
                        MAX_MANIFEST_BYTES + 1
                    };
                    file.take(read_cap)
                        .read_to_end(&mut bytes)
                        .map_err(|source| SnapshotScanError::UnreadableEntry {
                            path: rel_path.clone(),
                            source,
                        })?;
                    if (bytes.len() as u64) > MAX_MANIFEST_BYTES {
                        return Err(SnapshotScanError::UnreadableEntry {
                            path: rel_path,
                            source: std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "manifest exceeds MAX_MANIFEST_BYTES",
                            ),
                        });
                    }
                    if let Some(lim) = limits {
                        let next_m = total_manifest_bytes.saturating_add(bytes.len());
                        if next_m > lim.max_total_manifest_bytes {
                            return Err(SnapshotScanError::BudgetExceeded {
                                resource: "max_total_manifest_bytes",
                                actual: next_m,
                                limit: lim.max_total_manifest_bytes,
                            });
                        }
                        *total_manifest_bytes = next_m;
                    }
                } else {
                    if let Some(lim) = limits {
                        let rem = lim.max_total_source_bytes.saturating_sub(*total_source_bytes);
                        file.take((rem as u64).saturating_add(1))
                            .read_to_end(&mut bytes)
                            .map_err(|source| SnapshotScanError::UnreadableEntry {
                                path: rel_path.clone(),
                                source,
                            })?;
                        let next_s = total_source_bytes.saturating_add(bytes.len());
                        if next_s > lim.max_total_source_bytes {
                            return Err(SnapshotScanError::BudgetExceeded {
                                resource: "max_observed_source_bytes",
                                actual: next_s,
                                limit: lim.max_total_source_bytes,
                            });
                        }
                    } else {
                        let mut f_mut = file;
                        f_mut.read_to_end(&mut bytes).map_err(|source| {
                            SnapshotScanError::UnreadableEntry {
                                path: rel_path.clone(),
                                source,
                            }
                        })?;
                    }
                    if is_c_candidate_path(&rel_path) && !is_c_source_admitted(&rel_path, &bytes) {
                        if is_c_header_path(&rel_path) {
                            let norm_path = normalize_rel_path_str(&rel_path);
                            if norm_path != rel_path || c_rejected_header_paths.contains(&norm_path)
                            {
                                return Err(SnapshotScanError::PathNormalizationCollision {
                                    raw: rel_path,
                                    normalized: norm_path,
                                });
                            }
                            c_rejected_header_paths.insert(norm_path);
                        }
                        continue;
                    }
                    if is_cpp_candidate_path(&rel_path) && !is_cpp_source_admitted(&rel_path, &bytes)
                    {
                        if is_cpp_header_path(&rel_path) {
                            let norm_path = normalize_rel_path_str(&rel_path);
                            if norm_path != rel_path
                                || cpp_rejected_header_paths.contains(&norm_path)
                            {
                                return Err(SnapshotScanError::PathNormalizationCollision {
                                    raw: rel_path,
                                    normalized: norm_path,
                                });
                            }
                            cpp_rejected_header_paths.insert(norm_path);
                        }
                        continue;
                    }
                    if is_bash_candidate_path(&rel_path)
                        && !is_bash_source_admitted(&rel_path, &bytes)
                    {
                        continue;
                    }
                    if is_kotlin_candidate_path(&rel_path)
                        && !is_kotlin_source_admitted(&rel_path, &bytes)
                    {
                        let norm_path = normalize_rel_path_str(&rel_path);
                        if norm_path != rel_path
                            || kotlin_inventory.rejected_kt_paths.contains(&norm_path)
                        {
                            return Err(SnapshotScanError::PathNormalizationCollision {
                                raw: rel_path,
                                normalized: norm_path,
                            });
                        }
                        kotlin_inventory.rejected_kt_paths.insert(norm_path);
                        continue;
                    }
                    if is_swift_candidate_path(&rel_path)
                        && !is_swift_source_admitted(&rel_path, &bytes)
                    {
                        let norm_path = normalize_rel_path_str(&rel_path);
                        if norm_path != rel_path
                            || swift_inventory.rejected_swift_paths.contains(&norm_path)
                        {
                            return Err(SnapshotScanError::PathNormalizationCollision {
                                raw: rel_path,
                                normalized: norm_path,
                            });
                        }
                        swift_inventory.rejected_swift_paths.insert(norm_path);
                        continue;
                    }
                }
                let norm_path = normalize_rel_path_str(&rel_path);
                let target_map = if is_manifest {
                    &mut *manifests
                } else {
                    if let Some(lim) = limits {
                        if sources.len() >= lim.max_source_files {
                            return Err(SnapshotScanError::BudgetExceeded {
                                resource: "max_observed_worktree_files",
                                actual: sources.len() + 1,
                                limit: lim.max_source_files,
                            });
                        }
                        let next_s = total_source_bytes.saturating_add(bytes.len());
                        if next_s > lim.max_total_source_bytes {
                            return Err(SnapshotScanError::BudgetExceeded {
                                resource: "max_observed_source_bytes",
                                actual: next_s,
                                limit: lim.max_total_source_bytes,
                            });
                        }
                        *total_source_bytes = next_s;
                    }
                    &mut *sources
                };
                if norm_path != rel_path || target_map.contains_key(&norm_path) {
                    return Err(SnapshotScanError::PathNormalizationCollision {
                        raw: rel_path,
                        normalized: norm_path,
                    });
                }
                target_map.insert(norm_path, bytes);
            } else {
                skipped_special_files.push(rel_path);
            }
        }
        Ok(())
    }

    let mut total_source_bytes = 0usize;
    let mut total_manifest_bytes = 0usize;
    walk_ws_fd(
        root_owned.as_raw_fd(),
        "",
        hooks,
        enabled_langs_mask,
        limits,
        &mut total_source_bytes,
        &mut total_manifest_bytes,
        sources,
        manifests,
        c_rejected_header_paths,
        cpp_rejected_header_paths,
        kotlin_inventory,
        swift_inventory,
        skipped_symlinks,
        skipped_special_files,
        mode,
    )?;
    Ok(resolved_root)
}

#[cfg(not(unix))]
#[allow(clippy::too_many_arguments)]
fn scan_platform_workspace(
    _root: &Path,
    _hooks: &ScanHooks<'_>,
    _enabled_langs_mask: u32,
    _limits: Option<&ScanLimits>,
    _sources: &mut BTreeMap<String, Vec<u8>>,
    _manifests: &mut BTreeMap<String, Vec<u8>>,
    _c_rejected_header_paths: &mut BTreeSet<String>,
    _cpp_rejected_header_paths: &mut BTreeSet<String>,
    _kotlin_inventory: &mut KotlinPhysicalInventory,
    _swift_inventory: &mut SwiftPhysicalInventory,
    _skipped_symlinks: &mut Vec<String>,
    _skipped_special_files: &mut Vec<String>,
    _mode: &mut WorkspaceScanMode<'_>,
) -> Result<PathBuf, SnapshotScanError> {
    Err(SnapshotScanError::UnsupportedPlatformNoFollow(
        "fail-closed O_NOFOLLOW worktree scanning requires Unix".to_string(),
    ))
}

#[cfg(not(unix))]
fn scan_platform(
    _root: &Path,
    _hooks: &ScanHooks<'_>,
    _sources: &mut BTreeMap<String, Vec<u8>>,
    _skipped_symlinks: &mut Vec<String>,
    _skipped_special_files: &mut Vec<String>,
) -> Result<PathBuf, SnapshotScanError> {
    Err(SnapshotScanError::UnsupportedPlatformNoFollow(
        "fail-closed O_NOFOLLOW worktree scanning requires Unix".to_string(),
    ))
}

/// Additive read-only manifest filename predicate exposing existing scanner rules for Stage 0.
pub fn is_manifest_file_name_for_mask(name: &str, enabled_langs_mask: u32) -> bool {
    is_manifest_file_name(name, enabled_langs_mask)
}

/// Additive read-only source candidate predicate exposing existing scanner rules for Stage 0.
pub fn is_enabled_source_rel_path_for_mask(rel_path: &str, enabled_langs_mask: u32) -> bool {
    is_enabled_source_rel_path(rel_path, enabled_langs_mask)
}

/// Additive classification of a single path + raw bytes under exact scanner admission predicates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScannerEntryClassification {
    IgnoredDirComponent,
    Manifest,
    AdmittedSource,
    RejectedCHeader,
    RejectedCppHeader,
    RejectedKotlinSource,
    RejectedSwiftSource,
    RejectedBashSource,
    Unadmitted,
}

/// Returns `true` when `rel_path` passes `IGNORED_DIRS` and language-specific build-dir exclusions.
pub fn is_path_excluded_by_scanner_dirs(rel_path: &str) -> bool {
    let parts: Vec<&str> = rel_path.split('/').collect();
    for (idx, part) in parts.iter().enumerate() {
        let is_dir = idx + 1 < parts.len();
        if is_dir && IGNORED_DIRS.contains(part) {
            return true;
        }
    }
    false
}

/// Apply the exact scanner admission predicates to a normalized `rel_path` and its byte contents.
pub fn classify_workspace_entry_bytes(
    rel_path: &str,
    bytes: &[u8],
    enabled_langs_mask: u32,
) -> ScannerEntryClassification {
    if is_path_excluded_by_scanner_dirs(rel_path) {
        return ScannerEntryClassification::IgnoredDirComponent;
    }
    let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    if is_manifest_file_name(name, enabled_langs_mask) {
        if (bytes.len() as u64) <= MAX_MANIFEST_BYTES {
            return ScannerEntryClassification::Manifest;
        }
        return ScannerEntryClassification::Unadmitted;
    }
    if !is_enabled_source_rel_path(rel_path, enabled_langs_mask) {
        return ScannerEntryClassification::Unadmitted;
    }
    if is_c_candidate_path(rel_path) && !is_c_source_admitted(rel_path, bytes) {
        return if is_c_header_path(rel_path) {
            ScannerEntryClassification::RejectedCHeader
        } else {
            ScannerEntryClassification::Unadmitted
        };
    }
    if is_cpp_candidate_path(rel_path) && !is_cpp_source_admitted(rel_path, bytes) {
        return if is_cpp_header_path(rel_path) {
            ScannerEntryClassification::RejectedCppHeader
        } else {
            ScannerEntryClassification::Unadmitted
        };
    }
    if is_bash_candidate_path(rel_path) && !is_bash_source_admitted(rel_path, bytes) {
        return ScannerEntryClassification::RejectedBashSource;
    }
    if is_kotlin_candidate_path(rel_path) && !is_kotlin_source_admitted(rel_path, bytes) {
        return ScannerEntryClassification::RejectedKotlinSource;
    }
    if is_swift_candidate_path(rel_path) && !is_swift_source_admitted(rel_path, bytes) {
        return ScannerEntryClassification::RejectedSwiftSource;
    }
    ScannerEntryClassification::AdmittedSource
}

/// Borrowed inputs for computing an exact `compute_dirty_sig_v2` digest in Stage 0 HEAD verification.
pub struct WorktreeSigV2Inputs<'a> {
    pub enabled_langs_mask: u32,
    pub resolution_profile_id: u32,
    pub git_oid_len: u8,
    pub git_head_oid: &'a [u8; 32],
    pub manifests: &'a BTreeMap<String, Vec<u8>>,
    pub sources: &'a BTreeMap<String, Vec<u8>>,
    pub c_rejected_header_paths: &'a BTreeSet<String>,
    pub cpp_rejected_header_paths: &'a BTreeSet<String>,
    pub kt_rejected_paths: &'a BTreeSet<String>,
    pub kt_colocated_java_paths: &'a BTreeSet<String>,
    pub swift_rejected_paths: &'a BTreeSet<String>,
}

/// Zero-clone borrowed inputs for Stage 0 HEAD verification (`S03`).
pub struct WorktreeSigV2BorrowedInputs<'a> {
    pub enabled_langs_mask: u32,
    pub resolution_profile_id: u32,
    pub git_oid_len: u8,
    pub git_head_oid: &'a [u8; 32],
    pub manifests: &'a BTreeMap<String, Vec<u8>>,
    pub sources: &'a BTreeMap<&'a str, &'a [u8]>,
    pub c_rejected_header_paths: &'a BTreeSet<String>,
    pub cpp_rejected_header_paths: &'a BTreeSet<String>,
    pub kt_rejected_paths: &'a BTreeSet<String>,
    pub kt_colocated_java_paths: &'a BTreeSet<String>,
    pub swift_rejected_paths: &'a BTreeSet<String>,
}

/// Compute the exact 16-byte `dirty_sig_v2` digest using identical serialization to `scan_workspace_worktree_with_options`.
pub fn compute_dirty_sig_v2_from_inputs(inputs: &WorktreeSigV2Inputs<'_>) -> [u8; 16] {
    compute_dirty_sig_v2(
        inputs.enabled_langs_mask,
        inputs.resolution_profile_id,
        inputs.git_oid_len,
        inputs.git_head_oid,
        inputs.manifests,
        inputs.sources,
        inputs.c_rejected_header_paths,
        inputs.cpp_rejected_header_paths,
        inputs.kt_rejected_paths,
        inputs.kt_colocated_java_paths,
        inputs.swift_rejected_paths,
    )
}

/// Compute the exact 16-byte `dirty_sig_v2` digest over borrowed `&str -> &[u8]` maps without deep cloning `sources`.
pub fn compute_dirty_sig_v2_with_borrowed_inputs(inputs: &WorktreeSigV2BorrowedInputs<'_>) -> [u8; 16] {
    compute_dirty_sig_v2(
        inputs.enabled_langs_mask,
        inputs.resolution_profile_id,
        inputs.git_oid_len,
        inputs.git_head_oid,
        inputs.manifests,
        inputs.sources,
        inputs.c_rejected_header_paths,
        inputs.cpp_rejected_header_paths,
        inputs.kt_rejected_paths,
        inputs.kt_colocated_java_paths,
        inputs.swift_rejected_paths,
    )
}

/// Reopen an inventoried file relative to a single no-follow worktree handle.
#[cfg(unix)]
pub(crate) struct InventorySourceReader(std::os::fd::OwnedFd);

#[cfg(unix)]
impl InventorySourceReader {
    pub(crate) fn open(root: &Path) -> Result<Self, SnapshotScanError> {
        open_root_nofollow_unix(root, &ScanHooks::default()).map(|(fd, _)| Self(fd))
    }

    pub(crate) fn read(
        &self, entry: &WorktreeInventoryEntry, bytes: &mut [u8],
    ) -> Result<(), SnapshotScanError> {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::path::Component;

        let mutated = || SnapshotScanError::ConcurrentMutation { path: entry.rel_path.clone() };
        let mut fd: Option<OwnedFd> = None;
        let mut components = Path::new(&entry.rel_path).components().peekable();
        while let Some(component) = components.next() {
            let Component::Normal(name) = component else { return Err(mutated()) };
            use std::os::unix::ffi::OsStrExt;
            let name = CString::new(name.as_bytes()).map_err(|_| mutated())?;
            let kind = if components.peek().is_some() { libc::O_DIRECTORY } else { 0 };
            // O_NONBLOCK also prevents a replaced FIFO from blocking the reader.
            let child = unsafe {
                libc::openat(
                    fd.as_ref().unwrap_or(&self.0).as_raw_fd(), name.as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK | kind,
                )
            };
            if child < 0 {
                let error = std::io::Error::last_os_error();
                return Err(match error.raw_os_error() {
                    Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP) => mutated(),
                    _ => SnapshotScanError::UnreadableEntry { path: entry.rel_path.clone(), source: error },
                });
            }
            fd = Some(unsafe { OwnedFd::from_raw_fd(child) });
        }
        let mut file = File::from(fd.ok_or_else(mutated)?);
        let unreadable = |source| SnapshotScanError::UnreadableEntry { path: entry.rel_path.clone(), source };
        let metadata = file.metadata().map_err(unreadable)?;
        if !metadata.is_file() || metadata.len() != entry.size_bytes {
            return Err(mutated());
        }
        if let Err(error) = file.read_exact(bytes) {
            if error.kind() == std::io::ErrorKind::UnexpectedEof {
                return Err(mutated());
            }
            return Err(unreadable(error));
        }
        let mut extra = [0u8; 1];
        if file.read(&mut extra).map_err(unreadable)? != 0
            || blake3::hash(bytes).as_bytes() != &entry.content_blake3
        {
            return Err(mutated());
        }
        Ok(())
    }
}

#[cfg(not(unix))]
pub(crate) struct InventorySourceReader;

#[cfg(not(unix))]
impl InventorySourceReader {
    pub(crate) fn open(_: &Path) -> Result<Self, SnapshotScanError> {
        Err(SnapshotScanError::UnsupportedPlatformNoFollow(std::env::consts::OS.into()))
    }

    pub(crate) fn read(
        &self, _: &WorktreeInventoryEntry, _: &mut [u8],
    ) -> Result<(), SnapshotScanError> {
        Err(SnapshotScanError::UnsupportedPlatformNoFollow(std::env::consts::OS.into()))
    }
}
