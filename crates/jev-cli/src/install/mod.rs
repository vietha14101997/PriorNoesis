pub mod assets;
pub mod hosts;
pub mod legacy;
pub mod manifest;

use crate::install::assets::{
    always_on_rule_block, quote_cli_arg, render_template, rule_locate_template, skill_templates,
    workflow_templates, BinaryIdentity, MANAGED_DIR_MARKER_CONTENT, MANAGED_DIR_MARKER_FILE,
    SKILL_NAMES,
};
use crate::install::hosts::{
    global_hook_targets, global_rule_targets, global_rule_uninstall_extra_targets,
    plan_hook_remove, plan_hook_upsert, plan_rule_block_remove, plan_rule_block_upsert,
    project_hook_targets, PlannedHookMutation, RuleBlockPlan,
};
use crate::install::legacy::detect_legacy_conflicts;
use crate::install::manifest::{
    detect_opposite_scope_manifests, load_manifest, manifest_dir, manifest_path_for, save_manifest,
    BackupRecord, InstallScope, ManifestBinary, NativeInstallManifest, OwnedFileRecord,
    OwnedRuleBlockRecord, MANIFEST_VERSION,
};
use clap::Args;
use jev_core::paths::{
    path_is_within_workspace_checked, resolve_bin_dir, resolve_home_dir, sha256_hex,
    write_atomic_mode, ResolvedPaths,
};
use jev_core::{now_unix_secs, ExitCode};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};

#[derive(Args)]
pub struct InstallArgs {
    #[arg(long, help = "Install globally for all 4 agent platforms")]
    pub global: bool,
    #[arg(long, value_name = "DIR", help = "Install into a specific project directory")]
    pub project: Option<PathBuf>,
    #[arg(long = "bin-dir", value_name = "DIR", help = "Override binary placement directory")]
    pub bin_dir: Option<PathBuf>,
    #[arg(long = "no-copy-bin", help = "Reference an existing verified binary instead of copying")]
    pub no_copy_bin: bool,
    #[arg(long = "dry-run", help = "Plan operations without modifying disk")]
    pub dry_run: bool,
    #[arg(long, help = "Emit structured JSON output")]
    pub json: bool,
}

#[derive(Args)]
pub struct UninstallArgs {
    #[arg(long, help = "Uninstall global JEV Suite integrations")]
    pub global: bool,
    #[arg(long = "project", value_name = "DIR", help = "Uninstall from a specific project directory")]
    pub project: Option<PathBuf>,
    #[arg(long = "dry-run", help = "Plan operations without modifying disk")]
    pub dry_run: bool,
    #[arg(long, help = "Emit structured JSON output")]
    pub json: bool,
}

#[derive(Debug)]
struct InstallError {
    code: &'static str,
    message: String,
    details: Option<Value>,
}

impl InstallError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: None,
        }
    }

    fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }
}

#[derive(Debug, Clone)]
struct SkippedItem {
    path: String,
    kind: String,
    reason: String,
}

enum BinaryPlan {
    Copy {
        src: PathBuf,
        dst: PathBuf,
        src_sha256: String,
        replacing_old_sha: Option<String>,
    },
    UseExisting {
        path: PathBuf,
        sha256: String,
        copied_by_installer: bool,
    },
}

impl BinaryPlan {
    fn target_path(&self) -> &Path {
        match self {
            Self::Copy { dst, .. } => dst.as_path(),
            Self::UseExisting { path, .. } => path.as_path(),
        }
    }

    fn sha256(&self) -> &str {
        match self {
            Self::Copy { src_sha256, .. } => src_sha256.as_str(),
            Self::UseExisting { sha256, .. } => sha256.as_str(),
        }
    }

    fn copied_by_installer(&self) -> bool {
        match self {
            Self::Copy { .. } => true,
            Self::UseExisting {
                copied_by_installer,
                ..
            } => *copied_by_installer,
        }
    }
}

enum FileWriteAction {
    Write {
        path: PathBuf,
        kind: String,
        original_bytes: Option<Vec<u8>>,
        new_bytes: Vec<u8>,
        sha256: String,
        mode: u32,
        is_update: bool,
    },
    Unchanged {
        path: PathBuf,
        kind: String,
        sha256: String,
    },
}

struct InstallPlan {
    scope: InstallScope,
    identity: BinaryIdentity,
    manifest_path: PathBuf,
    data_dir: PathBuf,
    run_stamp: String,
    binary_plan: BinaryPlan,
    file_actions: Vec<FileWriteAction>,
    hook_mutations: Vec<PlannedHookMutation>,
    rule_mutations: Vec<RuleBlockPlan>,
    preserved_owned_files: Vec<OwnedFileRecord>,
    preserved_owned_rule_blocks: Vec<OwnedRuleBlockRecord>,
    prior_backups: Vec<BackupRecord>,
    skipped: Vec<SkippedItem>,
    advisories: Vec<String>,
}

struct UninstallPlan {
    scope: InstallScope,
    identity: BinaryIdentity,
    manifest_path: PathBuf,
    run_stamp: String,
    manifest_present: bool,
    remove_files: Vec<PathBuf>,
    prune_dirs: Vec<PathBuf>,
    hook_mutations: Vec<PlannedHookMutation>,
    rule_mutations: Vec<RuleBlockPlan>,
    skipped: Vec<SkippedItem>,
}

pub fn handle_install(args: InstallArgs) -> ExitCode {
    let as_json = args.json;
    let dry_run = args.dry_run;
    let plan = match build_install_plan(&args) {
        Ok(p) => p,
        Err(e) => {
            emit_install_err(as_json, e);
            return ExitCode::BadRequest;
        }
    };

    if dry_run {
        print_install_report(&plan, &[], true, as_json);
        return ExitCode::Ok;
    }

    match apply_install_plan(&plan) {
        Ok(created_backups) => {
            print_install_report(&plan, &created_backups, false, as_json);
            ExitCode::Ok
        }
        Err(e) => {
            emit_install_err(as_json, e);
            ExitCode::BadRequest
        }
    }
}

pub fn handle_uninstall(args: UninstallArgs) -> ExitCode {
    let as_json = args.json;
    let dry_run = args.dry_run;
    let plan = match build_uninstall_plan(&args) {
        Ok(p) => p,
        Err(e) => {
            emit_install_err(as_json, e);
            return ExitCode::BadRequest;
        }
    };

    if dry_run {
        print_uninstall_report(&plan, &[], true, as_json);
        return ExitCode::Ok;
    }

    match apply_uninstall_plan(&plan) {
        Ok(created_backups) => {
            print_uninstall_report(&plan, &created_backups, false, as_json);
            ExitCode::Ok
        }
        Err(e) => {
            emit_install_err(as_json, e);
            ExitCode::BadRequest
        }
    }
}

fn resolve_explicit_scope(global: bool, project: Option<&PathBuf>) -> Result<InstallScope, InstallError> {
    match (global, project) {
        (true, None) => Ok(InstallScope::Global),
        (false, Some(dir)) => {
            let expanded = jev_core::paths::expand_tilde(&dir.to_string_lossy());
            match fs::symlink_metadata(&expanded) {
                Ok(md) if md.is_dir() => {}
                Ok(_) => {
                    return Err(InstallError::new(
                        "BAD_REQUEST",
                        format!("Project path '{}' is not a directory.", expanded.display()),
                    ))
                }
                Err(e) => {
                    return Err(InstallError::new(
                        "BAD_REQUEST",
                        format!("Project directory '{}' does not exist: {e}", expanded.display()),
                    ))
                }
            }
            let canon = fs::canonicalize(&expanded).map_err(|e| {
                InstallError::new(
                    "BAD_REQUEST",
                    format!("Failed resolving project directory '{}': {e}", expanded.display()),
                )
            })?;
            Ok(InstallScope::Project(canon))
        }
        (true, Some(_)) => Err(InstallError::new(
            "BAD_REQUEST",
            "Specify exactly one scope: --global or --project <DIR> (not both).",
        )),
        (false, None) => Err(InstallError::new(
            "BAD_REQUEST",
            "Explicit scope is required: pass --global or --project <DIR>.",
        )),
    }
}

fn is_cargo_build_path(path: &Path) -> bool {
    let comps: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str().map(|t| t.to_string()),
            _ => None,
        })
        .collect();
    for (idx, comp) in comps.iter().enumerate() {
        if comp == "target" {
            let rem = &comps[idx + 1..];
            if rem.first().is_some_and(|s| s == "debug" || s == "release") {
                return true;
            }
            if rem.len() >= 2 && (rem[1] == "debug" || rem[1] == "release") {
                return true;
            }
        }
    }
    false
}

fn ensure_safe_directory_target(dir: &Path) -> Result<(), InstallError> {
    for anc in dir.ancestors() {
        if anc.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(anc) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    // Standard macOS /tmp and /var symlinks at root level are safe OS aliases.
                    let is_macos_root_alias = cfg!(target_os = "macos")
                        && anc.parent() == Some(Path::new("/"))
                        && matches!(anc.file_name().and_then(|n| n.to_str()), Some("tmp" | "var" | "etc"));
                    if !is_macos_root_alias {
                        return Err(InstallError::new(
                            "UNSAFE_TARGET_PATH",
                            format!("Refusing target path with symlink ancestor '{}'", anc.display()),
                        ));
                    }
                } else if !md.is_dir() {
                    return Err(InstallError::new(
                        "UNSAFE_TARGET_PATH",
                        format!("Non-directory ancestor at '{}'", anc.display()),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(InstallError::new(
                    "UNSAFE_TARGET_PATH",
                    format!("Failed inspecting '{}': {e}", anc.display()),
                ))
            }
        }
    }
    Ok(())
}

fn ensure_safe_file_target(file_path: &Path) -> Result<(), InstallError> {
    let Some(parent) = file_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err(InstallError::new(
            "UNSAFE_TARGET_PATH",
            format!("Target file '{}' has no parent directory", file_path.display()),
        ));
    };
    ensure_safe_directory_target(parent)?;
    match fs::symlink_metadata(file_path) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                return Err(InstallError::new(
                    "UNSAFE_TARGET_PATH",
                    format!("Refusing symlink file target '{}'", file_path.display()),
                ));
            }
            if !md.is_file() {
                return Err(InstallError::new(
                    "UNSAFE_TARGET_PATH",
                    format!("Expected regular file at '{}'", file_path.display()),
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(InstallError::new(
            "UNSAFE_TARGET_PATH",
            format!("Failed inspecting '{}': {e}", file_path.display()),
        )),
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(md) = fs::metadata(path) else {
        return false;
    };
    if !md.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (md.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn find_exe_on_path(exe_name: &str) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        let cand = dir.join(exe_name);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

fn same_target_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    matches!(
        (fs::canonicalize(a), fs::canonicalize(b)),
        (Ok(ca), Ok(cb)) if ca == cb
    )
}

fn manifest_matches_scope(manifest: &NativeInstallManifest, scope: &InstallScope) -> bool {
    match scope {
        InstallScope::Global => {
            manifest.scope_kind == "global" && manifest.project_root.is_none()
        }
        InstallScope::Project(proj) => {
            manifest.scope_kind == "project"
                && manifest
                    .project_root
                    .as_deref()
                    .is_some_and(|recorded| same_target_path(Path::new(recorded), proj))
        }
    }
}

/// Validates durable manifest ownership before overwriting an existing differing binary.
fn manifest_matches_binary_upgrade(
    manifest: &NativeInstallManifest,
    scope: &InstallScope,
    dst: &Path,
    dst_sha: &str,
    identity: BinaryIdentity,
) -> bool {
    manifest_matches_scope(manifest, scope)
        && manifest.binary.copied_by_installer
        && manifest.binary.identity == identity.as_str()
        && same_target_path(Path::new(&manifest.binary.path), dst)
        && manifest.binary.sha256 == dst_sha
}

/// Checks durable manifests in deterministic order for cross-flavor bindings on `target_path` or its hash.
fn find_cross_flavor_manifest_binding(
    data_dir: &Path,
    target_path: &Path,
    alt_candidate: Option<&Path>,
    target_sha: Option<&str>,
    src_sha: &str,
    expected_identity: BinaryIdentity,
) -> Option<String> {
    let dir = manifest_dir(data_dir);
    let entries = fs::read_dir(&dir).ok()?;
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    paths.sort();

    for manifest_file in paths {
        let Ok(Some(m)) = load_manifest(&manifest_file) else {
            continue;
        };
        if m.binary.identity == expected_identity.as_str() {
            continue;
        }
        let recorded_path = Path::new(&m.binary.path);
        let path_matches = same_target_path(recorded_path, target_path)
            || alt_candidate.is_some_and(|cand| same_target_path(recorded_path, cand));
        let differing_hash_matches =
            target_sha.is_some_and(|sha| sha != src_sha && sha == m.binary.sha256);
        if path_matches || differing_hash_matches {
            return Some(m.binary.identity);
        }
    }
    None
}

fn resolve_current_exe_and_sha() -> Result<(PathBuf, String), InstallError> {
    let src = std::env::current_exe().map_err(|e| {
        InstallError::new(
            "INVALID_BINARY_TARGET",
            format!("Cannot resolve current executable path: {e}"),
        )
    })?;
    let src_canon = fs::canonicalize(&src).unwrap_or_else(|_| src.clone());
    let src_bytes = fs::read(&src_canon).map_err(|e| {
        InstallError::new(
            "INVALID_BINARY_TARGET",
            format!("Cannot read source executable '{}': {e}", src_canon.display()),
        )
    })?;
    let src_sha = sha256_hex(&src_bytes);
    Ok((src_canon, src_sha))
}

fn plan_binary(
    args: &InstallArgs,
    scope: &InstallScope,
    identity: BinaryIdentity,
    data_dir: &Path,
    existing_manifest: Option<&NativeInstallManifest>,
) -> Result<BinaryPlan, InstallError> {
    let exe_name = identity.exe_filename();
    let explicit_bin_override =
        args.bin_dir.is_some() || std::env::var_os("JEV_BIN_DIR").is_some_and(|v| !v.is_empty());
    let bin_dir = resolve_bin_dir(args.bin_dir.as_deref());

    if let Some(proj_root) = scope.project_root() {
        if path_is_within_workspace_checked(&bin_dir, proj_root).unwrap_or(true) {
            return Err(InstallError::new(
                "IN_REPO_BINARY_BLOCKED",
                format!(
                    "Refusing to place or target installer binary inside project directory '{}' (resolved bin dir: '{}').",
                    proj_root.display(),
                    bin_dir.display()
                ),
            ));
        }
    }

    if is_cargo_build_path(&bin_dir.join(exe_name)) {
        return Err(InstallError::new(
            "UNSTABLE_BINARY_PATH",
            format!(
                "Refusing temporary Cargo build directory '{}' as target binary location.",
                bin_dir.display()
            ),
        ));
    }

    let (src_canon, src_sha) = resolve_current_exe_and_sha()?;

    if args.no_copy_bin {
        let candidate = {
            let primary = bin_dir.join(exe_name);
            if primary.exists() || fs::symlink_metadata(&primary).is_ok() {
                primary
            } else if !explicit_bin_override {
                if let Some(on_path) = find_exe_on_path(exe_name) {
                    on_path
                } else if let Ok(cur) = std::env::current_exe() {
                    cur
                } else {
                    primary
                }
            } else {
                primary
            }
        };

        let resolved = fs::canonicalize(&candidate).map_err(|e| {
            InstallError::new(
                "MISSING_BINARY_TARGET",
                format!(
                    "--no-copy-bin requires an existing valid '{}' binary at '{}': {e}",
                    exe_name,
                    candidate.display()
                ),
            )
        })?;

        if is_cargo_build_path(&resolved) || is_cargo_build_path(&candidate) {
            return Err(InstallError::new(
                "UNSTABLE_BINARY_PATH",
                format!(
                    "--no-copy-bin rejected temporary Cargo build executable '{}'; install to a stable path such as '{}' first.",
                    resolved.display(),
                    bin_dir.join(exe_name).display()
                ),
            ));
        }
        if let Some(proj_root) = scope.project_root() {
            if path_is_within_workspace_checked(&resolved, proj_root).unwrap_or(true) {
                return Err(InstallError::new(
                    "IN_REPO_BINARY_BLOCKED",
                    format!(
                        "Refusing project-internal binary path '{}' under '{}'.",
                        resolved.display(),
                        proj_root.display()
                    ),
                ));
            }
        }
        if !is_executable_file(&resolved) {
            return Err(InstallError::new(
                "INVALID_BINARY_TARGET",
                format!("Target binary '{}' is not an executable file.", resolved.display()),
            ));
        }
        let bytes = fs::read(&resolved).map_err(|e| {
            InstallError::new(
                "INVALID_BINARY_TARGET",
                format!("Failed reading target binary '{}': {e}", resolved.display()),
            )
        })?;
        let target_sha = sha256_hex(&bytes);
        if let Some(conflict_id) = find_cross_flavor_manifest_binding(
            data_dir,
            &resolved,
            Some(&candidate),
            Some(&target_sha),
            &src_sha,
            identity,
        ) {
            return Err(InstallError::new(
                "BINARY_IDENTITY_MISMATCH",
                format!(
                    "Target binary '{}' is bound by install manifest to '{}', expected '{}'.",
                    resolved.display(),
                    conflict_id,
                    identity.as_str()
                ),
            ));
        }
        if target_sha != src_sha {
            return Err(InstallError::new(
                "UNMANAGED_BINARY_CONFLICT",
                format!(
                    "Target binary '{}' SHA-256 ({}) does not match running '{}' executable ({}); --no-copy-bin requires exact source SHA-256 equality in this release.",
                    resolved.display(),
                    &target_sha[..12],
                    identity.as_str(),
                    &src_sha[..12],
                ),
            ));
        }
        return Ok(BinaryPlan::UseExisting {
            path: candidate,
            sha256: target_sha,
            copied_by_installer: false,
        });
    }

    ensure_safe_directory_target(&bin_dir)?;
    let dst = bin_dir.join(exe_name);
    ensure_safe_file_target(&dst)?;

    match fs::symlink_metadata(&dst) {
        Ok(_) => {
            let dst_bytes = fs::read(&dst).map_err(|e| {
                InstallError::new(
                    "UNMANAGED_BINARY_CONFLICT",
                    format!("Failed inspecting existing binary '{}': {e}", dst.display()),
                )
            })?;
            let dst_sha = sha256_hex(&dst_bytes);
            if let Some(conflict_id) = find_cross_flavor_manifest_binding(
                data_dir,
                &dst,
                None,
                Some(&dst_sha),
                &src_sha,
                identity,
            ) {
                return Err(InstallError::new(
                    "BINARY_IDENTITY_MISMATCH",
                    format!(
                        "Existing binary '{}' is bound by install manifest to '{}', refusing to replace with '{}'.",
                        dst.display(),
                        conflict_id,
                        identity.as_str()
                    ),
                ));
            }

            if dst_sha == src_sha {
                if !is_executable_file(&dst) {
                    return Err(InstallError::new(
                        "INVALID_BINARY_TARGET",
                        format!(
                            "Existing binary '{}' matches '{}' bytes but is not executable.",
                            dst.display(),
                            identity.as_str()
                        ),
                    ));
                }
                let preserved_copied = existing_manifest
                    .filter(|m| {
                        manifest_matches_scope(m, scope) && m.binary.identity == identity.as_str()
                    })
                    .is_some_and(|m| m.binary.copied_by_installer);
                return Ok(BinaryPlan::UseExisting {
                    path: dst,
                    sha256: dst_sha,
                    copied_by_installer: preserved_copied,
                });
            }

            let managed_upgrade = existing_manifest
                .is_some_and(|m| manifest_matches_binary_upgrade(m, scope, &dst, &dst_sha, identity));
            if !managed_upgrade {
                return Err(InstallError::new(
                    "UNMANAGED_BINARY_CONFLICT",
                    format!(
                        "Existing binary at '{}' (sha256 {}) does not match durable install manifest; refusing overwrite.",
                        dst.display(),
                        &dst_sha[..12]
                    ),
                ));
            }
            Ok(BinaryPlan::Copy {
                src: src_canon,
                dst,
                src_sha256: src_sha,
                replacing_old_sha: Some(dst_sha),
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BinaryPlan::Copy {
            src: src_canon,
            dst,
            src_sha256: src_sha,
            replacing_old_sha: None,
        }),
        Err(e) => Err(InstallError::new(
            "UNSAFE_TARGET_PATH",
            format!("Failed checking binary target '{}': {e}", dst.display()),
        )),
    }
}

fn format_skill_root(scope: &InstallScope) -> String {
    match scope {
        InstallScope::Global => "~/.agents/skills".to_string(),
        InstallScope::Project(proj) => proj.join(".agents").join("skills").to_string_lossy().into_owned(),
    }
}

fn build_install_plan(args: &InstallArgs) -> Result<InstallPlan, InstallError> {
    let scope = resolve_explicit_scope(args.global, args.project.as_ref())?;
    let identity = BinaryIdentity::current();
    let home = resolve_home_dir();
    let paths = ResolvedPaths::resolve(scope.project_root());
    let manifest_path = manifest_path_for(&paths.data_dir, &scope);

    let existing_manifest = load_manifest(&manifest_path)
        .map_err(|msg| InstallError::new("INVALID_MANIFEST", msg))?;

    if let Some(ref m) = existing_manifest {
        if !manifest_matches_scope(m, &scope) {
            return Err(InstallError::new(
                "INVALID_MANIFEST",
                format!(
                    "Install manifest '{}' scope binding does not match requested scope '{}'.",
                    manifest_path.display(),
                    scope.kind_str()
                ),
            ));
        }
        if m.binary.identity != identity.as_str() {
            return Err(InstallError::new(
                "BINARY_IDENTITY_MISMATCH",
                format!(
                    "Scope already has an active '{}' installation; uninstall it before installing '{}'.",
                    m.binary.identity,
                    identity.as_str()
                ),
            ));
        }
    }

    let legacy_report = detect_legacy_conflicts(&home, &scope);
    if !legacy_report.conflicts.is_empty() {
        let details = json!({
            "conflicts": legacy_report.conflicts.iter().map(|c| json!({
                "kind": c.kind,
                "path": c.path,
                "detail": c.detail,
            })).collect::<Vec<_>>(),
            "remediation": "Remove active legacy Python skills/hooks before installing native JEV Suite. Run `jev migrate --from-v1` separately to migrate old Anchor/Memory data."
        });
        return Err(InstallError::new(
            "CONFLICTING_LEGACY_INSTALL",
            format!(
                "Detected {} active legacy Python JEV artifact(s) (e.g. '{}'). Refusing to overwrite active Python installation.",
                legacy_report.conflicts.len(),
                legacy_report.conflicts[0].path.display()
            ),
        )
        .with_details(details));
    }

    let binary_plan = plan_binary(args, &scope, identity, &paths.data_dir, existing_manifest.as_ref())?;
    let quoted_bin = quote_cli_arg(binary_plan.target_path())
        .map_err(|msg| InstallError::new("INVALID_BINARY_TARGET", msg))?;
    let skill_root_str = format_skill_root(&scope);

    let owned_map: HashMap<String, String> = existing_manifest
        .as_ref()
        .map(|m| {
            m.owned_files
                .iter()
                .map(|f| (f.path.clone(), f.sha256.clone()))
                .collect()
        })
        .unwrap_or_default();
    let owned_rule_map: HashMap<String, String> = existing_manifest
        .as_ref()
        .map(|m| {
            m.owned_rule_blocks
                .iter()
                .map(|r| (r.path.clone(), r.block_sha256.clone()))
                .collect()
        })
        .unwrap_or_default();
    let manifest_hook_cmds: Vec<String> = existing_manifest
        .as_ref()
        .map(|m| m.owned_hooks.iter().map(|h| h.command.clone()).collect())
        .unwrap_or_default();

    let mut file_actions = Vec::new();
    let mut preserved_owned_files = Vec::new();
    let mut preserved_owned_rule_blocks = Vec::new();
    let mut skipped = Vec::new();

    let skill_bases: Vec<PathBuf> = match &scope {
        InstallScope::Global => {
            let mut v = vec![
                home.join(".agents").join("skills"),
                home.join(".gemini").join("config").join("skills"),
                home.join(".config").join("devin").join("skills"),
                home.join(".claude").join("skills"),
                home.join(".codex").join("skills"),
            ];
            let gem_skills = home.join(".gemini").join("skills");
            if gem_skills.is_dir() {
                v.push(gem_skills);
            }
            v
        }
        InstallScope::Project(proj) => vec![
            proj.join(".agents").join("skills"),
            proj.join(".devin").join("skills"),
            proj.join(".claude").join("skills"),
            proj.join(".codex").join("skills"),
        ],
    };

    for base in &skill_bases {
        ensure_safe_directory_target(base)?;
        for sk in SKILL_NAMES {
            let sk_dir = base.join(sk);
            let dir_managed_by_manifest = {
                let prefix = format!("{}{}", sk_dir.to_string_lossy(), std::path::MAIN_SEPARATOR);
                owned_map.keys().any(|k| k.starts_with(&prefix))
            };
            if let Ok(md) = fs::symlink_metadata(&sk_dir) {
                if md.file_type().is_symlink() || !md.is_dir() || !dir_managed_by_manifest {
                    skipped.push(SkippedItem {
                        path: sk_dir.to_string_lossy().into_owned(),
                        kind: "skill_dir".to_string(),
                        reason: "unmanaged_preserved".to_string(),
                    });
                    continue;
                }
            }

            for (rel_path, tmpl) in skill_templates(sk) {
                let target_file = sk_dir.join(rel_path);
                ensure_safe_file_target(&target_file)?;
                let rendered = render_template(tmpl, &quoted_bin, &skill_root_str);
                plan_managed_file(
                    &target_file,
                    "skill_file",
                    rendered.into_bytes(),
                    &owned_map,
                    &mut file_actions,
                    &mut preserved_owned_files,
                    &mut skipped,
                )?;
            }
            let marker_target = sk_dir.join(MANAGED_DIR_MARKER_FILE);
            ensure_safe_file_target(&marker_target)?;
            plan_managed_file(
                &marker_target,
                "marker",
                MANAGED_DIR_MARKER_CONTENT.as_bytes().to_vec(),
                &owned_map,
                &mut file_actions,
                &mut preserved_owned_files,
                &mut skipped,
            )?;
        }
    }

    let mut rule_mutations = Vec::new();
    match &scope {
        InstallScope::Global => {
            let block = always_on_rule_block(&quoted_bin, &skill_root_str);
            for rf in global_rule_targets(&home) {
                ensure_safe_file_target(&rf)?;
                let rf_key = rf.to_string_lossy().into_owned();
                let exp_sha = owned_rule_map.get(&rf_key).map(|s| s.as_str());
                let rplan = plan_rule_block_upsert(&rf, &block, exp_sha)
                    .map_err(|msg| InstallError::new("AMBIGUOUS_HOST_CONFIG", msg))?;
                if let RuleBlockPlan::Skip { ref path, ref reason } = rplan {
                    skipped.push(SkippedItem {
                        path: path.to_string_lossy().into_owned(),
                        kind: "rule_block".to_string(),
                        reason: reason.clone(),
                    });
                    if let Some(prev_sha) = exp_sha {
                        preserved_owned_rule_blocks.push(OwnedRuleBlockRecord {
                            path: rf_key,
                            block_sha256: prev_sha.to_string(),
                        });
                    }
                }
                rule_mutations.push(rplan);
            }
        }
        InstallScope::Project(proj) => {
            for (wf_name, tmpl) in workflow_templates() {
                let wf_path = proj.join(".agents").join("workflows").join(wf_name);
                ensure_safe_file_target(&wf_path)?;
                let rendered = render_template(tmpl, &quoted_bin, &skill_root_str);
                plan_managed_file(
                    &wf_path,
                    "workflow",
                    rendered.into_bytes(),
                    &owned_map,
                    &mut file_actions,
                    &mut preserved_owned_files,
                    &mut skipped,
                )?;
            }
            let rule_tmpl = render_template(rule_locate_template(), &quoted_bin, &skill_root_str);
            for agent in [".agents", ".devin", ".claude"] {
                let rp = proj.join(agent).join("rules").join("locate.md");
                ensure_safe_file_target(&rp)?;
                plan_managed_file(
                    &rp,
                    "rule",
                    rule_tmpl.as_bytes().to_vec(),
                    &owned_map,
                    &mut file_actions,
                    &mut preserved_owned_files,
                    &mut skipped,
                )?;
            }
        }
    }

    let hook_cmd = format!("{quoted_bin} hook");
    let hook_targets = match &scope {
        InstallScope::Global => global_hook_targets(&home),
        InstallScope::Project(proj) => project_hook_targets(proj),
    };
    let mut hook_mutations = Vec::new();
    for (hp, flavor, default_mode) in hook_targets {
        ensure_safe_file_target(&hp)?;
        let hm = plan_hook_upsert(
            &hp,
            flavor,
            default_mode,
            &hook_cmd,
            identity,
            &manifest_hook_cmds,
        )
        .map_err(|msg| {
            let code = if msg.starts_with("AMBIGUOUS_HOST_CONFIG") {
                "AMBIGUOUS_HOST_CONFIG"
            } else {
                "MALFORMED_HOST_CONFIG"
            };
            InstallError::new(code, msg)
        })?;
        hook_mutations.push(hm);
    }

    let mut advisories = legacy_report.v1_data_advisories;
    advisories.extend(detect_opposite_scope_manifests(&paths.data_dir, &scope));

    Ok(InstallPlan {
        scope,
        identity,
        manifest_path,
        data_dir: paths.data_dir,
        run_stamp: format!("{}", now_unix_secs() as u64),
        binary_plan,
        file_actions,
        hook_mutations,
        rule_mutations,
        preserved_owned_files,
        preserved_owned_rule_blocks,
        prior_backups: existing_manifest.map(|m| m.backups).unwrap_or_default(),
        skipped,
        advisories,
    })
}

fn plan_managed_file(
    path: &Path,
    kind: &str,
    new_bytes: Vec<u8>,
    owned_map: &HashMap<String, String>,
    actions: &mut Vec<FileWriteAction>,
    preserved_owned: &mut Vec<OwnedFileRecord>,
    skipped: &mut Vec<SkippedItem>,
) -> Result<(), InstallError> {
    let key = path.to_string_lossy().into_owned();
    let new_sha = sha256_hex(&new_bytes);
    match fs::symlink_metadata(path) {
        Ok(md) => {
            if md.file_type().is_symlink() || !md.is_file() {
                skipped.push(SkippedItem {
                    path: key,
                    kind: kind.to_string(),
                    reason: "unsafe_non_regular_preserved".to_string(),
                });
                return Ok(());
            }
            let cur_bytes = fs::read(path).map_err(|e| {
                InstallError::new(
                    "UNSAFE_TARGET_PATH",
                    format!("Failed reading '{}': {e}", path.display()),
                )
            })?;
            let cur_sha = sha256_hex(&cur_bytes);
            match owned_map.get(&key) {
                Some(exp_sha) if *exp_sha == cur_sha => {
                    if cur_bytes == new_bytes {
                        actions.push(FileWriteAction::Unchanged {
                            path: path.to_path_buf(),
                            kind: kind.to_string(),
                            sha256: cur_sha,
                        });
                    } else {
                        actions.push(FileWriteAction::Write {
                            path: path.to_path_buf(),
                            kind: kind.to_string(),
                            original_bytes: Some(cur_bytes),
                            new_bytes,
                            sha256: new_sha,
                            mode: 0o644,
                            is_update: true,
                        });
                    }
                }
                Some(exp_sha) => {
                    skipped.push(SkippedItem {
                        path: key.clone(),
                        kind: kind.to_string(),
                        reason: "modified_managed_preserved".to_string(),
                    });
                    preserved_owned.push(OwnedFileRecord {
                        path: key,
                        sha256: exp_sha.clone(),
                        kind: kind.to_string(),
                    });
                }
                None => {
                    skipped.push(SkippedItem {
                        path: key,
                        kind: kind.to_string(),
                        reason: "unmanaged_preserved".to_string(),
                    });
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            actions.push(FileWriteAction::Write {
                path: path.to_path_buf(),
                kind: kind.to_string(),
                original_bytes: None,
                new_bytes,
                sha256: new_sha,
                mode: 0o644,
                is_update: false,
            });
        }
        Err(e) => {
            return Err(InstallError::new(
                "UNSAFE_TARGET_PATH",
                format!("Failed inspecting '{}': {e}", path.display()),
            ))
        }
    }
    Ok(())
}

fn create_timestamped_backup(
    orig_path: &Path,
    orig_bytes: &[u8],
    run_stamp: &str,
    mode: u32,
) -> Result<BackupRecord, InstallError> {
    let base_name = orig_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let mut bak_path = orig_path.with_file_name(format!("{base_name}.jev-bak.{run_stamp}"));
    let mut seq = 1usize;
    while bak_path.exists() || fs::symlink_metadata(&bak_path).is_ok() {
        bak_path = orig_path.with_file_name(format!("{base_name}.jev-bak.{run_stamp}.{seq}"));
        seq += 1;
    }
    write_atomic_mode(&bak_path, orig_bytes, Some(mode)).map_err(|e| {
        InstallError::new(
            "BACKUP_FAILED",
            format!("Failed creating backup '{}': {e}", bak_path.display()),
        )
    })?;
    Ok(BackupRecord {
        run_stamp: run_stamp.to_string(),
        original_path: orig_path.to_string_lossy().into_owned(),
        backup_path: bak_path.to_string_lossy().into_owned(),
        sha256: sha256_hex(orig_bytes),
    })
}

fn apply_install_plan(plan: &InstallPlan) -> Result<Vec<BackupRecord>, InstallError> {
    let mut created_backups = Vec::new();

    if let BinaryPlan::Copy {
        src,
        dst,
        replacing_old_sha,
        ..
    } = &plan.binary_plan
    {
        if replacing_old_sha.is_some() {
            if let Ok(old_bytes) = fs::read(dst) {
                let bak_dir = plan
                    .data_dir
                    .join("backups")
                    .join(format!("bin-{}", plan.run_stamp));
                let bak_path = bak_dir.join(
                    dst.file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("jev"),
                );
                write_atomic_mode(&bak_path, &old_bytes, Some(0o600)).map_err(|e| {
                    InstallError::new(
                        "BACKUP_FAILED",
                        format!("Failed backing up previous binary '{}': {e}", bak_path.display()),
                    )
                })?;
                created_backups.push(BackupRecord {
                    run_stamp: plan.run_stamp.clone(),
                    original_path: dst.to_string_lossy().into_owned(),
                    backup_path: bak_path.to_string_lossy().into_owned(),
                    sha256: sha256_hex(&old_bytes),
                });
            }
        }
        let bin_bytes = fs::read(src).map_err(|e| {
            InstallError::new(
                "WRITE_FAILED",
                format!("Failed reading source binary '{}': {e}", src.display()),
            )
        })?;
        write_atomic_mode(dst, &bin_bytes, Some(0o755)).map_err(|e| {
            InstallError::new(
                "WRITE_FAILED",
                format!("Failed placing binary '{}': {e}", dst.display()),
            )
        })?;
    }

    let mut owned_files = plan.preserved_owned_files.clone();
    for act in &plan.file_actions {
        match act {
            FileWriteAction::Unchanged { path, kind, sha256 } => {
                owned_files.push(OwnedFileRecord {
                    path: path.to_string_lossy().into_owned(),
                    sha256: sha256.clone(),
                    kind: kind.clone(),
                });
            }
            FileWriteAction::Write {
                path,
                kind,
                original_bytes,
                new_bytes,
                sha256,
                mode,
                ..
            } => {
                if let Some(ref orig) = original_bytes {
                    created_backups.push(create_timestamped_backup(
                        path,
                        orig,
                        &plan.run_stamp,
                        *mode,
                    )?);
                }
                write_atomic_mode(path, new_bytes, Some(*mode)).map_err(|e| {
                    InstallError::new(
                        "WRITE_FAILED",
                        format!("Failed writing '{}': {e}", path.display()),
                    )
                })?;
                owned_files.push(OwnedFileRecord {
                    path: path.to_string_lossy().into_owned(),
                    sha256: sha256.clone(),
                    kind: kind.clone(),
                });
            }
        }
    }

    let mut owned_rule_blocks = plan.preserved_owned_rule_blocks.clone();
    for rm in &plan.rule_mutations {
        if let RuleBlockPlan::Write {
            path,
            original_bytes,
            new_bytes,
            mode,
            block_sha256,
            ..
        } = rm
        {
            if let Some(ref bytes) = new_bytes {
                if let Some(ref orig) = original_bytes {
                    created_backups.push(create_timestamped_backup(
                        path,
                        orig,
                        &plan.run_stamp,
                        *mode,
                    )?);
                }
                write_atomic_mode(path, bytes, Some(*mode)).map_err(|e| {
                    InstallError::new(
                        "WRITE_FAILED",
                        format!("Failed updating rule file '{}': {e}", path.display()),
                    )
                })?;
            }
            owned_rule_blocks.push(OwnedRuleBlockRecord {
                path: path.to_string_lossy().into_owned(),
                block_sha256: block_sha256.clone(),
            });
        }
    }

    let mut owned_hooks = Vec::new();
    for hm in &plan.hook_mutations {
        if let Some(ref bytes) = hm.new_bytes {
            if let Some(ref orig) = hm.original_bytes {
                created_backups.push(create_timestamped_backup(
                    &hm.config_path,
                    orig,
                    &plan.run_stamp,
                    hm.mode,
                )?);
            }
            write_atomic_mode(&hm.config_path, bytes, Some(hm.mode)).map_err(|e| {
                InstallError::new(
                    "WRITE_FAILED",
                    format!("Failed updating hook config '{}': {e}", hm.config_path.display()),
                )
            })?;
        }
        owned_hooks.push(hm.record.clone());
    }

    let mut all_backups = plan.prior_backups.clone();
    all_backups.extend(created_backups.clone());

    let manifest = NativeInstallManifest {
        manifest_version: MANIFEST_VERSION,
        suite_version: env!("CARGO_PKG_VERSION").to_string(),
        install_id: format!("inst_{}", plan.run_stamp),
        scope_kind: plan.scope.kind_str().to_string(),
        project_root: plan
            .scope
            .project_root()
            .map(|p| p.to_string_lossy().into_owned()),
        installed_at: now_unix_secs(),
        binary: ManifestBinary {
            identity: plan.identity.as_str().to_string(),
            path: plan.binary_plan.target_path().to_string_lossy().into_owned(),
            sha256: plan.binary_plan.sha256().to_string(),
            copied_by_installer: plan.binary_plan.copied_by_installer(),
        },
        owned_files,
        owned_hooks,
        owned_rule_blocks,
        backups: all_backups,
    };
    save_manifest(&plan.manifest_path, &manifest)
        .map_err(|msg| InstallError::new("WRITE_FAILED", msg))?;

    Ok(created_backups)
}

fn build_uninstall_plan(args: &UninstallArgs) -> Result<UninstallPlan, InstallError> {
    let scope = resolve_explicit_scope(args.global, args.project.as_ref())?;
    let identity = BinaryIdentity::current();
    let home = resolve_home_dir();
    let paths = ResolvedPaths::resolve(scope.project_root());
    let manifest_path = manifest_path_for(&paths.data_dir, &scope);

    let Some(manifest) = load_manifest(&manifest_path)
        .map_err(|msg| InstallError::new("INVALID_MANIFEST", msg))?
    else {
        return Ok(UninstallPlan {
            scope,
            identity,
            manifest_path,
            run_stamp: format!("{}", now_unix_secs() as u64),
            manifest_present: false,
            remove_files: Vec::new(),
            prune_dirs: Vec::new(),
            hook_mutations: Vec::new(),
            rule_mutations: Vec::new(),
            skipped: Vec::new(),
        });
    };

    if manifest.binary.identity != identity.as_str() {
        return Err(InstallError::new(
            "BINARY_IDENTITY_MISMATCH",
            format!(
                "Installed manifest belongs to '{}'; run `{} uninstall` to remove it.",
                manifest.binary.identity, manifest.binary.identity
            ),
        ));
    }

    let mut remove_files = Vec::new();
    let mut skipped = Vec::new();
    let mut candidate_dirs: BTreeSet<PathBuf> = BTreeSet::new();

    for rec in &manifest.owned_files {
        let p = PathBuf::from(&rec.path);
        if let Some(par) = p.parent() {
            ensure_safe_directory_target(par)?;
        }
        match fs::symlink_metadata(&p) {
            Ok(md) => {
                if md.file_type().is_symlink() || !md.is_file() {
                    skipped.push(SkippedItem {
                        path: rec.path.clone(),
                        kind: rec.kind.clone(),
                        reason: "unsafe_non_regular_preserved".to_string(),
                    });
                    continue;
                }
                let bytes = fs::read(&p).map_err(|e| {
                    InstallError::new(
                        "UNSAFE_TARGET_PATH",
                        format!("Failed reading owned file '{}': {e}", p.display()),
                    )
                })?;
                if sha256_hex(&bytes) != rec.sha256 {
                    skipped.push(SkippedItem {
                        path: rec.path.clone(),
                        kind: rec.kind.clone(),
                        reason: "modified_managed_preserved".to_string(),
                    });
                    continue;
                }
                remove_files.push(p.clone());
                if let Some(par) = p.parent() {
                    candidate_dirs.insert(par.to_path_buf());
                    if matches!(rec.kind.as_str(), "skill_file" | "marker") {
                        if let Some(grand) = par.parent() {
                            candidate_dirs.insert(grand.to_path_buf());
                        }
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(InstallError::new(
                    "UNSAFE_TARGET_PATH",
                    format!("Failed inspecting '{}': {e}", p.display()),
                ))
            }
        }
    }

    let mut prune_dirs: Vec<PathBuf> = candidate_dirs.into_iter().collect();
    prune_dirs.sort_by_key(|a| std::cmp::Reverse(a.components().count()));

    let mut rule_mutations = Vec::new();
    if scope == InstallScope::Global {
        let rule_map: HashMap<String, String> = manifest
            .owned_rule_blocks
            .iter()
            .map(|r| (r.path.clone(), r.block_sha256.clone()))
            .collect();
        let mut all_rule_paths = global_rule_targets(&home);
        for extra in global_rule_uninstall_extra_targets(&home) {
            if !all_rule_paths.contains(&extra) {
                all_rule_paths.push(extra);
            }
        }
        for rf in all_rule_paths {
            ensure_safe_file_target(&rf)?;
            let key = rf.to_string_lossy().into_owned();
            if let Some(rplan) = plan_rule_block_remove(&rf, rule_map.get(&key).map(|s| s.as_str()))
                .map_err(|msg| InstallError::new("AMBIGUOUS_HOST_CONFIG", msg))?
            {
                if let RuleBlockPlan::Skip { ref path, ref reason } = rplan {
                    skipped.push(SkippedItem {
                        path: path.to_string_lossy().into_owned(),
                        kind: "rule_block".to_string(),
                        reason: reason.clone(),
                    });
                }
                rule_mutations.push(rplan);
            }
        }
    }

    let manifest_cmds: Vec<String> = manifest
        .owned_hooks
        .iter()
        .map(|h| h.command.clone())
        .collect();
    let hook_targets = match &scope {
        InstallScope::Global => global_hook_targets(&home),
        InstallScope::Project(proj) => project_hook_targets(proj),
    };
    let mut hook_mutations = Vec::new();
    for (hp, flavor, _) in hook_targets {
        ensure_safe_file_target(&hp)?;
        if let Some(hm) = plan_hook_remove(&hp, flavor, identity, &manifest_cmds).map_err(|msg| {
            let code = if msg.starts_with("AMBIGUOUS_HOST_CONFIG") {
                "AMBIGUOUS_HOST_CONFIG"
            } else {
                "MALFORMED_HOST_CONFIG"
            };
            InstallError::new(code, msg)
        })? {
            hook_mutations.push(hm);
        }
    }

    Ok(UninstallPlan {
        scope,
        identity,
        manifest_path,
        run_stamp: format!("{}", now_unix_secs() as u64),
        manifest_present: true,
        remove_files,
        prune_dirs,
        hook_mutations,
        rule_mutations,
        skipped,
    })
}

fn apply_uninstall_plan(plan: &UninstallPlan) -> Result<Vec<BackupRecord>, InstallError> {
    if !plan.manifest_present {
        return Ok(Vec::new());
    }

    let mut created_backups = Vec::new();

    for f in &plan.remove_files {
        if f.exists() {
            fs::remove_file(f).map_err(|e| {
                InstallError::new(
                    "UNINSTALL_FAILED",
                    format!("Failed removing '{}': {e}", f.display()),
                )
            })?;
        }
    }
    for d in &plan.prune_dirs {
        // Non-recursive remove_dir preserves directories with modified/custom user files.
        if d.is_dir() {
            let _ = fs::remove_dir(d);
        }
    }

    for rm in &plan.rule_mutations {
        if let RuleBlockPlan::Write {
            path,
            original_bytes,
            new_bytes,
            delete_if_empty,
            mode,
            ..
        } = rm
        {
            if let Some(ref orig) = original_bytes {
                created_backups.push(create_timestamped_backup(
                    path,
                    orig,
                    &plan.run_stamp,
                    *mode,
                )?);
            }
            if *delete_if_empty {
                if path.is_file() {
                    fs::remove_file(path).map_err(|e| {
                        InstallError::new(
                            "UNINSTALL_FAILED",
                            format!("Failed removing empty rule file '{}': {e}", path.display()),
                        )
                    })?;
                }
            } else if let Some(ref bytes) = new_bytes {
                write_atomic_mode(path, bytes, Some(*mode)).map_err(|e| {
                    InstallError::new(
                        "UNINSTALL_FAILED",
                        format!("Failed cleaning rule file '{}': {e}", path.display()),
                    )
                })?;
            }
        }
    }

    for hm in &plan.hook_mutations {
        if let Some(ref orig) = hm.original_bytes {
            created_backups.push(create_timestamped_backup(
                &hm.config_path,
                orig,
                &plan.run_stamp,
                hm.mode,
            )?);
        }
        if hm.delete_if_empty {
            if hm.config_path.is_file() {
                fs::remove_file(&hm.config_path).map_err(|e| {
                    InstallError::new(
                        "UNINSTALL_FAILED",
                        format!(
                            "Failed removing empty hook file '{}': {e}",
                            hm.config_path.display()
                        ),
                    )
                })?;
            }
        } else if let Some(ref bytes) = hm.new_bytes {
            write_atomic_mode(&hm.config_path, bytes, Some(hm.mode)).map_err(|e| {
                InstallError::new(
                    "UNINSTALL_FAILED",
                    format!(
                        "Failed cleaning hook file '{}': {e}",
                        hm.config_path.display()
                    ),
                )
            })?;
        }
    }

    if plan.manifest_path.is_file() {
        fs::remove_file(&plan.manifest_path).map_err(|e| {
            InstallError::new(
                "UNINSTALL_FAILED",
                format!(
                    "Failed removing install manifest '{}': {e}",
                    plan.manifest_path.display()
                ),
            )
        })?;
    }

    Ok(created_backups)
}

fn print_install_report(
    plan: &InstallPlan,
    backups: &[BackupRecord],
    dry_run: bool,
    as_json: bool,
) {
    let mut installed_files = Vec::new();
    let mut updated_files = Vec::new();
    let mut unchanged_files = Vec::new();
    for act in &plan.file_actions {
        match act {
            FileWriteAction::Write {
                path, is_update, ..
            } => {
                let s = path.to_string_lossy().into_owned();
                if *is_update {
                    updated_files.push(s);
                } else {
                    installed_files.push(s);
                }
            }
            FileWriteAction::Unchanged { path, .. } => {
                unchanged_files.push(path.to_string_lossy().into_owned());
            }
        }
    }
    let hooks_updated: Vec<String> = plan
        .hook_mutations
        .iter()
        .filter(|h| h.new_bytes.is_some())
        .map(|h| h.config_path.to_string_lossy().into_owned())
        .collect();
    let hooks_unchanged: Vec<String> = plan
        .hook_mutations
        .iter()
        .filter(|h| h.new_bytes.is_none())
        .map(|h| h.config_path.to_string_lossy().into_owned())
        .collect();
    let rules_updated: Vec<String> = plan
        .rule_mutations
        .iter()
        .filter_map(|r| match r {
            RuleBlockPlan::Write { path, new_bytes, .. } if new_bytes.is_some() => {
                Some(path.to_string_lossy().into_owned())
            }
            _ => None,
        })
        .collect();

    if as_json {
        let out = json!({
            "ok": true,
            "dry_run": dry_run,
            "scope": plan.scope.kind_str(),
            "project_root": plan.scope.project_root(),
            "binary_identity": plan.identity.as_str(),
            "binary_path": plan.binary_plan.target_path(),
            "binary_copied": matches!(plan.binary_plan, BinaryPlan::Copy { .. }),
            "manifest_path": plan.manifest_path,
            "installed_files": installed_files,
            "updated_files": updated_files,
            "unchanged_files": unchanged_files,
            "hooks_updated": hooks_updated,
            "hooks_unchanged": hooks_unchanged,
            "rules_updated": rules_updated,
            "skipped": plan.skipped.iter().map(|s| json!({
                "path": s.path,
                "kind": s.kind,
                "reason": s.reason,
            })).collect::<Vec<_>>(),
            "backups": backups.iter().map(|b| json!({
                "original_path": b.original_path,
                "backup_path": b.backup_path,
                "sha256": b.sha256,
            })).collect::<Vec<_>>(),
            "advisories": plan.advisories,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        return;
    }

    let prefix = if dry_run { "[dry-run] " } else { "" };
    println!(
        "{prefix}INSTALL_OK | scope={} | identity={} | binary={}",
        plan.scope.kind_str(),
        plan.identity.as_str(),
        plan.binary_plan.target_path().display()
    );
    println!(
        "{prefix}files: created={} updated={} unchanged={} skipped={}",
        installed_files.len(),
        updated_files.len(),
        unchanged_files.len(),
        plan.skipped.len()
    );
    println!(
        "{prefix}hooks: updated={} unchanged={} | rules_updated={}",
        hooks_updated.len(),
        hooks_unchanged.len(),
        rules_updated.len()
    );
    for s in &plan.skipped {
        println!("{prefix}[skip:{}] {} ({})", s.reason, s.path, s.kind);
    }
    for b in backups {
        println!("{prefix}[backup] {} -> {}", b.original_path, b.backup_path);
    }
    for adv in &plan.advisories {
        println!("{prefix}[advisory] {adv}");
    }
}

fn print_uninstall_report(
    plan: &UninstallPlan,
    backups: &[BackupRecord],
    dry_run: bool,
    as_json: bool,
) {
    let removed: Vec<String> = plan
        .remove_files
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let hooks_cleaned: Vec<String> = plan
        .hook_mutations
        .iter()
        .map(|h| h.config_path.to_string_lossy().into_owned())
        .collect();
    let rules_cleaned: Vec<String> = plan
        .rule_mutations
        .iter()
        .filter_map(|r| match r {
            RuleBlockPlan::Write { path, .. } => Some(path.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();

    if as_json {
        let out = json!({
            "ok": true,
            "dry_run": dry_run,
            "scope": plan.scope.kind_str(),
            "project_root": plan.scope.project_root(),
            "binary_identity": plan.identity.as_str(),
            "manifest_present": plan.manifest_present,
            "removed_files": removed,
            "hooks_cleaned": hooks_cleaned,
            "rules_cleaned": rules_cleaned,
            "skipped": plan.skipped.iter().map(|s| json!({
                "path": s.path,
                "kind": s.kind,
                "reason": s.reason,
            })).collect::<Vec<_>>(),
            "backups": backups.iter().map(|b| json!({
                "original_path": b.original_path,
                "backup_path": b.backup_path,
                "sha256": b.sha256,
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        return;
    }

    let prefix = if dry_run { "[dry-run] " } else { "" };
    println!(
        "{prefix}UNINSTALL_OK | scope={} | identity={} | manifest_present={}",
        plan.scope.kind_str(),
        plan.identity.as_str(),
        plan.manifest_present
    );
    println!(
        "{prefix}removed_files={} hooks_cleaned={} rules_cleaned={} skipped={}",
        removed.len(),
        hooks_cleaned.len(),
        rules_cleaned.len(),
        plan.skipped.len()
    );
    for s in &plan.skipped {
        println!("{prefix}[skip:{}] {} ({})", s.reason, s.path, s.kind);
    }
}

fn emit_install_err(as_json: bool, err: InstallError) {
    if as_json {
        let mut obj = json!({
            "ok": false,
            "error_code": err.code,
            "message": err.message,
        });
        if let Some(d) = err.details {
            obj["details"] = d;
        }
        eprintln!("{obj}");
    } else {
        eprintln!("{}: {}", err.code, err.message);
        if let Some(d) = err.details {
            eprintln!("{}", serde_json::to_string_pretty(&d).unwrap_or_default());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::assets::quote_cli_arg;
    use super::hosts::{is_our_native_hook_cmd, HookFlavor};
    use super::*;

    #[test]
    fn quote_and_hook_matcher_handle_spaces_and_quotes_idempotently() {
        let p = Path::new("/tmp/proj with spaces/bin/jev");
        let q = quote_cli_arg(p).unwrap();
        assert!(!q.contains("\"\""));
        let cmd = format!("{q} hook");
        assert!(is_our_native_hook_cmd(&cmd, BinaryIdentity::Jev, &[]));
        assert!(!is_our_native_hook_cmd(&cmd, BinaryIdentity::JevOffline, &[]));
        assert!(!is_our_native_hook_cmd(
            "python3 /tmp/my_anchor.py",
            BinaryIdentity::Jev,
            &[]
        ));
        assert!(!is_our_native_hook_cmd(
            "python3 /tmp/jev/scripts/anchor.py hook",
            BinaryIdentity::Jev,
            &[]
        ));

        #[cfg(unix)]
        {
            let pq = Path::new("/tmp/dir with 'single' and \"double\"/jev");
            let qq = quote_cli_arg(pq).unwrap();
            assert!(!qq.contains("\"\""));
            let cmd2 = format!("{qq} hook");
            assert!(is_our_native_hook_cmd(&cmd2, BinaryIdentity::Jev, &[]));
        }
    }

    #[test]
    fn cargo_build_path_detector_flags_debug_and_release_targets() {
        assert!(is_cargo_build_path(Path::new("/repo/target/debug/jev")));
        assert!(is_cargo_build_path(Path::new("/repo/target/release/jev")));
        assert!(is_cargo_build_path(Path::new(
            "/repo/target/aarch64-apple-darwin/release/jev"
        )));
        assert!(!is_cargo_build_path(Path::new("/Users/u/.local/bin/jev")));
        assert!(!is_cargo_build_path(Path::new("/tmp/bin/jev")));
    }

    #[test]
    fn hook_flavor_events_match_contracts() {
        assert_eq!(
            HookFlavor::Antigravity.events(),
            &["SessionStart", "PreInvocation", "PostToolUse"]
        );
        assert_eq!(
            HookFlavor::Claude.events(),
            &["SessionStart", "UserPromptSubmit", "PostToolUse", "PreCompact"]
        );
        assert_eq!(
            HookFlavor::Codex.events(),
            &[
                "SessionStart",
                "UserPromptSubmit",
                "PostToolUse",
                "PreCompact",
                "PostCompact"
            ]
        );
        assert_eq!(
            HookFlavor::DevinGlobal.events(),
            &[
                "SessionStart",
                "UserPromptSubmit",
                "PostToolUse",
                "PostCompaction"
            ]
        );
    }

    #[test]
    fn path_validation_distinguishes_directory_and_file_targets_and_rejects_symlinks() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir_target = tmp.path().join("safe_dir");
        fs::create_dir_all(&dir_target).unwrap();
        assert!(ensure_safe_directory_target(&dir_target).is_ok());

        // Existing regular file target accepted when parent is safe directory
        let existing_file = dir_target.join("existing.md");
        fs::write(&existing_file, b"hello").unwrap();
        assert!(ensure_safe_file_target(&existing_file).is_ok());

        // Directory target rejects an existing regular file at the directory path
        assert_eq!(
            ensure_safe_directory_target(&existing_file).unwrap_err().code,
            "UNSAFE_TARGET_PATH"
        );

        // Missing file target accepted when parent directory ancestry is safe
        let missing_file = dir_target.join("nested_missing").join("new.md");
        assert!(ensure_safe_file_target(&missing_file).is_ok());

        // Non-directory parent rejected for file targets
        let bad_child = existing_file.join("child.md");
        assert_eq!(
            ensure_safe_file_target(&bad_child).unwrap_err().code,
            "UNSAFE_TARGET_PATH"
        );

        #[cfg(unix)]
        {
            let outside_dir = tmp.path().join("outside_dir");
            fs::create_dir_all(&outside_dir).unwrap();
            let outside_file = outside_dir.join("secret.txt");
            fs::write(&outside_file, b"keep").unwrap();

            // Parent symlink rejected
            let parent_link = tmp.path().join("link_dir");
            std::os::unix::fs::symlink(&outside_dir, &parent_link).unwrap();
            assert_eq!(
                ensure_safe_directory_target(&parent_link).unwrap_err().code,
                "UNSAFE_TARGET_PATH"
            );
            assert_eq!(
                ensure_safe_file_target(&parent_link.join("child.md"))
                    .unwrap_err()
                    .code,
                "UNSAFE_TARGET_PATH"
            );

            // Leaf symlink rejected
            let leaf_link = dir_target.join("leaf_link.md");
            std::os::unix::fs::symlink(&outside_file, &leaf_link).unwrap();
            assert_eq!(
                ensure_safe_file_target(&leaf_link).unwrap_err().code,
                "UNSAFE_TARGET_PATH"
            );
        }
    }

    #[test]
    fn binary_identity_trust_requires_scope_path_sha_copied_and_flavor() {
        let tmp = tempfile::TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        let bin_dir = tmp.path().join("bin");
        let proj_a = tmp.path().join("proj_a");
        let proj_b = tmp.path().join("proj_b");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&proj_a).unwrap();
        fs::create_dir_all(&proj_b).unwrap();

        let id = BinaryIdentity::current();
        let other = if id == BinaryIdentity::Jev {
            "jev-offline"
        } else {
            "jev"
        };
        let dst = bin_dir.join(id.exe_filename());
        fs::write(&dst, b"old-binary-bytes").unwrap();
        let old_sha = sha256_hex(b"old-binary-bytes");

        let make_manifest = |scope: &InstallScope,
                             identity: &str,
                             path: &Path,
                             sha: &str,
                             copied: bool| NativeInstallManifest {
            manifest_version: MANIFEST_VERSION,
            suite_version: "test".to_string(),
            install_id: "inst_1".to_string(),
            scope_kind: scope.kind_str().to_string(),
            project_root: scope
                .project_root()
                .map(|p| p.to_string_lossy().into_owned()),
            installed_at: 1.0,
            binary: ManifestBinary {
                identity: identity.to_string(),
                path: path.to_string_lossy().into_owned(),
                sha256: sha.to_string(),
                copied_by_installer: copied,
            },
            owned_files: Vec::new(),
            owned_hooks: Vec::new(),
            owned_rule_blocks: Vec::new(),
            backups: Vec::new(),
        };

        let global_m = make_manifest(&InstallScope::Global, id.as_str(), &dst, &old_sha, true);
        assert!(manifest_matches_binary_upgrade(
            &global_m,
            &InstallScope::Global,
            &dst,
            &old_sha,
            id
        ));

        // Canonical vs /var alias path matches same target
        let dst_canon = fs::canonicalize(&dst).unwrap();
        assert!(manifest_matches_binary_upgrade(
            &global_m,
            &InstallScope::Global,
            &dst_canon,
            &old_sha,
            id
        ));

        // Wrong scope rejected
        assert!(!manifest_matches_binary_upgrade(
            &global_m,
            &InstallScope::Project(proj_a.clone()),
            &dst,
            &old_sha,
            id
        ));

        // Wrong project root rejected
        let proj_a_m = make_manifest(
            &InstallScope::Project(proj_a.clone()),
            id.as_str(),
            &dst,
            &old_sha,
            true,
        );
        assert!(!manifest_matches_binary_upgrade(
            &proj_a_m,
            &InstallScope::Project(proj_b.clone()),
            &dst,
            &old_sha,
            id
        ));

        // Copied_by_installer=false (--no-copy-bin) must not grant overwrite permission
        let nocopy_m = make_manifest(&InstallScope::Global, id.as_str(), &dst, &old_sha, false);
        assert!(!manifest_matches_binary_upgrade(
            &nocopy_m,
            &InstallScope::Global,
            &dst,
            &old_sha,
            id
        ));

        // Hash mismatch rejected
        assert!(!manifest_matches_binary_upgrade(
            &global_m,
            &InstallScope::Global,
            &dst,
            "modified-sha",
            id
        ));

        // Path mismatch rejected
        let other_dst = bin_dir.join("other_bin");
        assert!(!manifest_matches_binary_upgrade(
            &global_m,
            &InstallScope::Global,
            &other_dst,
            &old_sha,
            id
        ));

        // Flavor mismatch rejected and flagged by cross-flavor scanner
        let cross_m = make_manifest(&InstallScope::Global, other, &dst, &old_sha, true);
        assert!(!manifest_matches_binary_upgrade(
            &cross_m,
            &InstallScope::Global,
            &dst,
            &old_sha,
            id
        ));
        let cross_path = manifest_path_for(&data_dir, &InstallScope::Global);
        save_manifest(&cross_path, &cross_m).unwrap();
        assert_eq!(
            find_cross_flavor_manifest_binding(
                &data_dir,
                &dst,
                None,
                Some(&old_sha),
                "current-src-sha",
                id
            ),
            Some(other.to_string())
        );
    }
}
