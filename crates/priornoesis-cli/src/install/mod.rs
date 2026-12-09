pub mod assets;
pub mod legacy_retirement;
pub mod hosts;
pub mod legacy;
pub mod manifest;

use crate::install::assets::{
    always_on_rule_block_variant, quote_cli_arg, render_project_locate_rule, render_template,
    skill_templates, workflow_templates, BinaryIdentity, MANAGED_DIR_MARKER_CONTENT,
    MANAGED_DIR_MARKER_FILE, SKILL_NAMES,
};
use crate::install::hosts::{
    global_hook_targets, global_rule_targets, global_rule_uninstall_extra_targets,
    plan_hook_remove, plan_hook_upsert, plan_rule_block_remove, plan_rule_block_upsert,
    project_hook_targets, HookFlavor, PlannedHookMutation, RuleBlockPlan,
};
use crate::install::legacy::detect_legacy_conflicts;
use crate::install::manifest::{
    detect_opposite_scope_manifests, load_manifest, manifest_dir, manifest_path_for, save_manifest,
    BackupRecord, InstallScope, ManifestBinary, NativeInstallManifest, OwnedFileRecord,
    OwnedHookRecord, OwnedRuleBlockRecord, MANIFEST_VERSION,
};
use clap::Args;
use priornoesis_core::paths::{
    path_is_within_workspace_checked, resolve_bin_dir, resolve_home_dir,
    resolve_path_fail_closed, sha256_hex, validate_existing_file_security, write_atomic_mode,
    write_private_atomic, ResolvedPaths,
};
use priornoesis_core::{now_unix_secs, ExitCode};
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
    #[arg(long = "retire-standalone-graphify", help = "Opt-in retirement (with backup) of positively identified standalone Graphify integrations")]
    pub retire_standalone_graphify: bool,
    #[arg(long = "restore-standalone-graphify", value_name = "BACKUP_DIR", help = "Restore previously retired standalone Graphify integrations from a verified backup directory")]
    pub restore_standalone_graphify: Option<PathBuf>,
    #[arg(long = "adopt-offline-installation", help = "Explicitly let the unified `priornoesis` runtime take over an existing offline-flavor (priornoesis-offline/jev-offline) installation in this scope; keeps runtime mode offline unless already set")]
    pub adopt_offline_installation: bool,
    #[arg(long, help = "Authorize overwriting existing files for legacy backups missing post_retire_sha256 during --restore-standalone-graphify")]
    pub force: bool,
    #[arg(long = "dry-run", help = "Plan operations without modifying disk")]
    pub dry_run: bool,
    #[arg(long, help = "Emit structured JSON output")]
    pub json: bool,
}

#[derive(Args)]
pub struct UninstallArgs {
    #[arg(long, help = "Uninstall global PriorNoesis integrations")]
    pub global: bool,
    #[arg(long = "remove-bin", help = "Also remove the installer-owned executable when ownership and exact identity are verified and nothing else is known to need it (global scope only)")]
    pub remove_bin: bool,
    #[arg(long = "project", value_name = "DIR", help = "Uninstall from a specific project directory")]
    pub project: Option<PathBuf>,
    #[arg(long = "dry-run", help = "Plan operations without modifying disk")]
    pub dry_run: bool,
    #[arg(long, help = "Emit structured JSON output")]
    pub json: bool,
}

#[derive(Debug)]
pub(super) struct InstallError {
    pub(super) code: &'static str,
    pub(super) message: String,
    pub(super) details: Option<Value>,
}

impl InstallError {
    pub(super) fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: None,
        }
    }

    pub(super) fn with_details(mut self, details: Value) -> Self {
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
    graphify_retirement: Option<legacy_retirement::RetireGraphifyPlan>,
}

struct RemoveFileTarget {
    path: PathBuf,
    expected_sha256: String,
}

struct UninstallPlan {
    scope: InstallScope,
    identity: BinaryIdentity,
    manifest_path: PathBuf,
    data_dir: PathBuf,
    run_stamp: String,
    manifest_present: bool,
    prior_manifest: Option<NativeInstallManifest>,
    remove_files: Vec<RemoveFileTarget>,
    prune_dirs: Vec<PathBuf>,
    hook_mutations: Vec<PlannedHookMutation>,
    rule_mutations: Vec<RuleBlockPlan>,
    preserved_files: Vec<OwnedFileRecord>,
    preserved_hooks: Vec<OwnedHookRecord>,
    preserved_rule_blocks: Vec<OwnedRuleBlockRecord>,
    skipped: Vec<SkippedItem>,
}

fn validate_install_flag_combinations(args: &InstallArgs) -> Result<(), InstallError> {
    if let Some(ref bak_dir) = args.restore_standalone_graphify {
        if args.retire_standalone_graphify {
            return Err(InstallError::new(
                "INVALID_FLAG_COMBINATION",
                "--restore-standalone-graphify cannot be combined with --retire-standalone-graphify.",
            ));
        }
        if args.global || args.project.is_some() || args.bin_dir.is_some() || args.no_copy_bin {
            return Err(InstallError::new(
                "INVALID_FLAG_COMBINATION",
                "--restore-standalone-graphify reads scope from restore_manifest.json and cannot be combined with --global, --project, --bin-dir, or --no-copy-bin.",
            ));
        }
        if bak_dir.as_os_str().is_empty() {
            return Err(InstallError::new(
                "BAD_REQUEST",
                "--restore-standalone-graphify requires a non-empty backup directory path.",
            ));
        }
        return Ok(());
    }

    if args.force {
        return Err(InstallError::new(
            "INVALID_FLAG_COMBINATION",
            "--force is only valid with --restore-standalone-graphify.",
        ));
    }
    Ok(())
}

pub fn handle_install(args: InstallArgs) -> ExitCode {
    let as_json = args.json;
    let dry_run = args.dry_run;
    if args.adopt_offline_installation && BinaryIdentity::current() != BinaryIdentity::PriorNoesis {
        emit_install_err(as_json, InstallError::new("INVALID_FLAG_COMBINATION", "--adopt-offline-installation is only valid for the unified `priornoesis` runtime.".to_string()));
        return ExitCode::BadRequest;
    }
    assets::set_offline_adoption(args.adopt_offline_installation);
    if let Err(e) = validate_install_flag_combinations(&args) {
        emit_install_err(as_json, e);
        return ExitCode::BadRequest;
    }
    if let Some(ref bak_dir) = args.restore_standalone_graphify {
        return legacy_retirement::handle_restore_graphify(bak_dir, args.force, dry_run, as_json);
    }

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

    // R4: when adopting an offline-flavor installation, the offline restriction is recorded after
    // successful preflight (plan built, not dry-run) and before any apply; if it cannot be recorded,
    // nothing is applied.
    let adopted_prev = if args.adopt_offline_installation {
        use priornoesis_core::policy::{load_runtime_mode, write_runtime_mode, RuntimeModeStatus};
        let cfg = ResolvedPaths::resolve(None).config_dir;
        let prev = load_runtime_mode(&cfg);
        if prev != RuntimeModeStatus::Offline {
            if let Err(e) = write_runtime_mode(&cfg, false) {
                emit_install_err(as_json, InstallError::new("RUNTIME_MODE_WRITE_FAILED", format!("Could not record the offline runtime mode required for adopting an offline-flavor installation ({e}); nothing was installed.")));
                return ExitCode::BadRequest;
            }
        }
        Some(prev)
    } else {
        None
    };
    match apply_install_plan(&plan) {
        Ok(created_backups) => {
            let (note, mode_ok) = match &adopted_prev {
                Some(prev) => (json!({"action": "set_offline", "reason": "adopted_offline_installation", "previous": prev.as_str(), "configured_mode": "offline", "recorded": "before_apply"}), true),
                None => finalize_runtime_mode(),
            };
            if let Ok(mut g) = RUNTIME_MODE_NOTE.lock() {
                *g = Some(note);
            }
            print_install_report(&plan, &created_backups, false, as_json);
            if mode_ok {
                ExitCode::Ok
            } else {
                ExitCode::BadRequest
            }
        }
        Err(e) => {
            if adopted_prev.is_some() {
                eprintln!("{}", json!({"runtime_mode": {"action": "set_offline", "reason": "adopted_offline_installation", "recorded": "before_apply", "note": "apply failed; the offline restriction is kept"}}));
            }
            emit_install_err(as_json, e);
            ExitCode::BadRequest
        }
    }
}

static BIN_REMOVAL_NOTE: std::sync::Mutex<Option<serde_json::Value>> = std::sync::Mutex::new(None);

fn set_bin_note(v: serde_json::Value) {
    if let Ok(mut g) = BIN_REMOVAL_NOTE.lock() {
        *g = Some(v);
    }
}

/// `--remove-bin` eligibility, evaluated before any uninstall mutation. Removal requires the
/// global manifest to record an installer-copied binary of this flavor whose bytes still match,
/// no other install manifest bound to the same executable, and no preserved (user-modified)
/// managed asset that references it. Arbitrary external scripts cannot be known.
fn evaluate_bin_removal(plan: &UninstallPlan) -> Result<(PathBuf, String), Vec<String>> {
    let mut reasons = Vec::new();
    let Some(m) = plan.prior_manifest.as_ref() else {
        return Err(vec!["no_verified_install_manifest".to_string()]);
    };
    let path = PathBuf::from(&m.binary.path);
    if !m.binary.copied_by_installer {
        reasons.push("binary_not_copied_by_installer".to_string());
    }
    if !plan.identity.matches_recorded(&m.binary.identity) {
        reasons.push(format!("identity_mismatch:{}", m.binary.identity));
    }
    match fs::symlink_metadata(&path) {
        Ok(md) if md.file_type().is_file() => match fs::read(&path) {
            Ok(b) if sha256_hex(&b) == m.binary.sha256 => {}
            Ok(_) => reasons.push("binary_modified_or_replaced".to_string()),
            Err(e) => reasons.push(format!("binary_unreadable:{e}")),
        },
        Ok(_) => reasons.push("binary_not_a_regular_file".to_string()),
        Err(_) => reasons.push("binary_missing".to_string()),
    }
    let path_s = m.binary.path.clone();
    let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("priornoesis").to_string();
    let mdir = manifest_dir(&plan.data_dir);
    match fs::read_dir(&mdir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => reasons.push(format!("install_manifest_dir_unreadable:{e}")),
        Ok(entries) => {
            for ent in entries {
                let p = match ent {
                    Ok(x) => x.path(),
                    Err(e) => {
                        reasons.push(format!("install_manifest_dir_entry_unreadable:{e}"));
                        continue;
                    }
                };
                if p == plan.manifest_path || p.extension().and_then(|x| x.to_str()) != Some("json") {
                    continue;
                }
                match load_manifest(&p) {
                    Ok(Some(other)) if same_target_path(Path::new(&other.binary.path), &path) => reasons.push(format!("required_by_other_scope:{}", p.display())),
                    Ok(Some(_)) => {}
                    Ok(None) => reasons.push(format!("install_manifest_vanished:{}", p.display())),
                    Err(_) => reasons.push(format!("unreadable_install_manifest:{}", p.display())),
                }
            }
        }
    }
    // Preserved (user-modified) managed skills, workflows, rule blocks and hooks: a reference by
    // absolute path or by the bare command name keeps the executable; unreadable assets also do.
    for f in plan.preserved_files.iter().map(|f| f.path.clone()).chain(plan.preserved_rule_blocks.iter().map(|r| r.path.clone())) {
        match fs::read_to_string(&f) {
            Ok(t) if references_executable(&t, &path_s, &base) => reasons.push(format!("referenced_by_preserved_asset:{f}")),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => reasons.push(format!("preserved_asset_unreadable:{f}:{e}")),
        }
    }
    for h in &plan.preserved_hooks {
        if references_executable(&h.command, &path_s, &base) {
            reasons.push(format!("referenced_by_preserved_hook:{}", h.config_path));
        }
    }
    if reasons.is_empty() {
        Ok((path, m.binary.sha256.clone()))
    } else {
        Err(reasons)
    }
}

/// Whether `text` references the executable by absolute path or as a bare command word
/// (e.g. `priornoesis locate`, `` `priornoesis` ``). Conservative: any whole-word use counts.
fn references_executable(text: &str, path: &str, base: &str) -> bool {
    if text.contains(path) {
        return true;
    }
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut from = 0;
    while let Some(i) = text[from..].find(base) {
        let s = from + i;
        let e = s + base.len();
        let before = text[..s].chars().next_back();
        let after = text[e..].chars().next();
        if !before.is_some_and(is_word) && !after.is_some_and(is_word) {
            return true;
        }
        from = e;
    }
    false
}

fn remove_owned_binary(path: &Path, sha: &str) -> Result<(), String> {
    let md = fs::symlink_metadata(path).map_err(|e| format!("binary_missing:{e}"))?;
    if !md.file_type().is_file() {
        return Err("binary_not_a_regular_file".to_string());
    }
    let b = fs::read(path).map_err(|e| format!("binary_unreadable:{e}"))?;
    if sha256_hex(&b) != sha {
        return Err("binary_modified_or_replaced".to_string());
    }
    fs::remove_file(path).map_err(|e| format!("remove_failed:{e}"))
}

static RUNTIME_MODE_NOTE: std::sync::Mutex<Option<serde_json::Value>> = std::sync::Mutex::new(None);

/// Runtime-mode bookkeeping after a successful apply (never during dry-run or before apply):
/// a fresh configuration (no policy, credential or mode) records the `offline` default; otherwise
/// the configured mode is preserved untouched. (Offline-flavor adoption records `offline` before
/// apply in `handle_install`.)
fn finalize_runtime_mode() -> (serde_json::Value, bool) {
    use priornoesis_core::policy::{load_runtime_mode, write_runtime_mode, RuntimeModeStatus};
    let paths = ResolvedPaths::resolve(None);
    let prev = load_runtime_mode(&paths.config_dir);
    let fresh = matches!(prev, RuntimeModeStatus::Unset) && !paths.policy_file.exists() && !paths.api_key_file.exists();
    let reason = if fresh {
        Some("fresh_installation_default")
    } else {
        None
    };
    match reason {
        None => (json!({"action": "preserved", "configured_mode": prev.as_str()}), true),
        Some(r) => match write_runtime_mode(&paths.config_dir, false) {
            Ok(_) => (json!({"action": "set_offline", "reason": r, "previous": prev.as_str(), "configured_mode": "offline"}), true),
            Err(e) => (json!({"action": "failed", "reason": r, "previous": prev.as_str(), "error": e.to_string(), "note": "installation was applied, but the offline runtime mode could not be recorded"}), false),
        },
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
    if args.remove_bin && args.project.is_some() {
        emit_install_err(as_json, InstallError::new("INVALID_FLAG_COMBINATION", "--remove-bin is only supported with --global.".to_string()));
        return ExitCode::BadRequest;
    }
    let bin_eval = args.remove_bin.then(|| evaluate_bin_removal(&plan));
    if let (Some(ev), true) = (&bin_eval, dry_run) {
        set_bin_note(match ev {
            Ok((p, _)) => json!({"status": "would_remove", "path": p}),
            Err(r) => json!({"status": "withheld", "reasons": r}),
        });
    }

    if dry_run {
        print_uninstall_report(&plan, &[], plan.manifest_present, true, as_json);
        return ExitCode::Ok;
    }

    match apply_uninstall_plan(&plan) {
        Ok(outcome) => {
            if let Some(ev) = bin_eval {
                set_bin_note(match ev {
                    Ok((p, sha)) => match remove_owned_binary(&p, &sha) {
                        Ok(()) => json!({"status": "removed", "path": p, "recovery": "reinstall with the release archive or the bootstrap; data and settings were not touched"}),
                        Err(e) => json!({"status": "withheld", "path": p, "reasons": [e]}),
                    },
                    Err(r) => json!({"status": "withheld", "reasons": r}),
                });
            }
            print_uninstall_report(
                &plan,
                &outcome.created_backups,
                outcome.manifest_preserved,
                false,
                as_json,
            );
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
            let expanded = priornoesis_core::paths::expand_tilde(&dir.to_string_lossy());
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

fn ensure_safe_directory_target_with_code(
    dir: &Path,
    err_code: &'static str,
) -> Result<(), InstallError> {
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
                            err_code,
                            format!("Refusing target path with symlink ancestor '{}'", anc.display()),
                        ));
                    }
                } else if !md.is_dir() {
                    return Err(InstallError::new(
                        err_code,
                        format!("Non-directory ancestor at '{}'", anc.display()),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(InstallError::new(
                    err_code,
                    format!("Failed inspecting '{}': {e}", anc.display()),
                ))
            }
        }
    }
    Ok(())
}

pub(super) fn ensure_safe_directory_target(dir: &Path) -> Result<(), InstallError> {
    ensure_safe_directory_target_with_code(dir, "UNSAFE_TARGET_PATH")
}

fn validate_existing_private_dir(
    dir: &Path,
    md: &fs::Metadata,
    err_code: &'static str,
) -> Result<(), InstallError> {
    legacy_retirement::validate_dir_entry_security_with_code(dir, md, err_code, err_code)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = md.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(InstallError::new(
                err_code,
                format!(
                    "Refusing pre-existing directory '{}' with unsafe group/other permissions ({:03o}; expected owner-private 0700).",
                    dir.display(),
                    mode
                ),
            ));
        }
    }
    Ok(())
}

fn ensure_missing_parent_dirs(clean_dir: &Path, err_code: &'static str) -> Result<(), InstallError> {
    let Some(parent) = clean_dir.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };
    match fs::symlink_metadata(parent) {
        Ok(_) => Ok(()),
        Err(pe) if pe.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(parent).map_err(|ce| {
                InstallError::new(
                    err_code,
                    format!("Failed creating parent directory '{}': {ce}", parent.display()),
                )
            })
        }
        Err(pe) => Err(InstallError::new(
            err_code,
            format!("Failed inspecting parent directory '{}': {pe}", parent.display()),
        )),
    }
}

fn verify_newly_created_private_dir(clean_dir: &Path, err_code: &'static str) -> Result<(), InstallError> {
    let md = fs::symlink_metadata(clean_dir).map_err(|me| {
        InstallError::new(
            err_code,
            format!(
                "Failed inspecting newly created private directory '{}': {me}",
                clean_dir.display()
            ),
        )
    })?;
    if md.file_type().is_symlink() || !md.is_dir() {
        return Err(InstallError::new(
            err_code,
            format!(
                "Newly created private directory '{}' is not a regular directory.",
                clean_dir.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use priornoesis_core::paths::current_euid;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if md.uid() != current_euid() {
            return Err(InstallError::new(
                err_code,
                format!(
                    "Newly created private directory '{}' has unexpected owner uid {} (expected {}).",
                    clean_dir.display(),
                    md.uid(),
                    current_euid()
                ),
            ));
        }
        let mode = md.permissions().mode() & 0o7777;
        if mode != 0o700 {
            return Err(InstallError::new(
                err_code,
                format!(
                    "Newly created private directory '{}' has unsafe mode {:04o} (expected 0700 from creation).",
                    clean_dir.display(),
                    mode
                ),
            ));
        }
    }
    Ok(())
}

fn create_private_dir_exact(clean_dir: &Path, err_code: &'static str) -> Result<(), InstallError> {
    ensure_missing_parent_dirs(clean_dir, err_code)?;

    #[cfg(unix)]
    let create_res = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(clean_dir)
    };
    #[cfg(not(unix))]
    let create_res = fs::DirBuilder::new().create(clean_dir);

    match create_res {
        Ok(()) => verify_newly_created_private_dir(clean_dir, err_code),
        Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {
            let md = fs::symlink_metadata(clean_dir).map_err(|me| {
                InstallError::new(
                    err_code,
                    format!("Failed inspecting '{}': {me}", clean_dir.display()),
                )
            })?;
            validate_existing_private_dir(clean_dir, &md, err_code)
        }
        Err(ce) => Err(InstallError::new(
            err_code,
            format!(
                "Failed creating private directory '{}': {ce}",
                clean_dir.display()
            ),
        )),
    }
}

fn normalize_private_dir_target(
    dir: &Path,
    err_code: &'static str,
) -> Result<PathBuf, InstallError> {
    let clean_dir: PathBuf = dir.components().collect();
    if clean_dir.as_os_str().is_empty() {
        return Err(InstallError::new(
            err_code,
            format!("Invalid empty private directory path '{}'", dir.display()),
        ));
    }
    ensure_safe_directory_target_with_code(&clean_dir, err_code)?;
    Ok(clean_dir)
}

fn ensure_private_app_dir_impl(
    dir: &Path,
    err_code: &'static str,
    create_if_missing: bool,
) -> Result<(), InstallError> {
    let clean_dir = normalize_private_dir_target(dir, err_code)?;
    match fs::symlink_metadata(&clean_dir) {
        Ok(md) => validate_existing_private_dir(&clean_dir, &md, err_code),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if create_if_missing {
                create_private_dir_exact(&clean_dir, err_code)
            } else {
                Ok(())
            }
        }
        Err(e) => Err(InstallError::new(
            err_code,
            format!("Failed inspecting '{}': {e}", clean_dir.display()),
        )),
    }
}

/// Validate `dir` fail-closed if it already exists without creating or modifying anything on disk.
pub(super) fn validate_private_app_dir_if_present(
    dir: &Path,
    err_code: &'static str,
) -> Result<(), InstallError> {
    ensure_private_app_dir_impl(dir, err_code, false)
}

/// Ensure an application-owned private directory exists with safe ancestry and owner-private
/// `0700` permissions on Unix from creation, without mutating shared parents or adopting unsafe
/// pre-existing roots.
pub(super) fn ensure_private_app_dir(dir: &Path, err_code: &'static str) -> Result<(), InstallError> {
    ensure_private_app_dir_impl(dir, err_code, true)
}

pub(super) fn ensure_safe_file_target(file_path: &Path) -> Result<(), InstallError> {
    let Some(parent) = file_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err(InstallError::new(
            "UNSAFE_TARGET_PATH",
            format!("Target file '{}' has no parent directory", file_path.display()),
        ));
    };
    ensure_safe_directory_target(parent)?;
    match fs::symlink_metadata(file_path) {
        Ok(md) => validate_existing_file_security(file_path, &md).map_err(|e| {
            InstallError::new(
                "UNSAFE_TARGET_PATH",
                format!("Unsafe file target '{}': {e}", file_path.display()),
            )
        }),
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

/// Checks whether two file paths refer to the exact same directory+filename destination
/// (allowing OS root symlink aliases such as macOS `/var` -> `/private/var`), without
/// conflating distinct leaf symlinks or unrelated copies of identical bytes.
fn same_exact_destination_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if a.file_name() != b.file_name() {
        return false;
    }
    match (a.parent(), b.parent()) {
        (Some(pa), Some(pb)) => matches!(
            (fs::canonicalize(pa), fs::canonicalize(pb)),
            (Ok(ca), Ok(cb)) if ca == cb
        ),
        _ => false,
    }
}

pub(super) fn same_logical_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    matches!(
        (resolve_path_fail_closed(a), resolve_path_fail_closed(b)),
        (Ok(ra), Ok(rb)) if ra == rb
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

fn validate_raw_manifest_path(raw: &str, field: &str) -> Result<PathBuf, InstallError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(InstallError::new(
            "INVALID_MANIFEST",
            format!("Install manifest field '{field}' is empty or contains invalid NUL bytes."),
        ));
    }
    let p = PathBuf::from(raw);
    if !p.is_absolute() {
        return Err(InstallError::new(
            "INVALID_MANIFEST",
            format!("Install manifest path '{raw}' in '{field}' must be absolute."),
        ));
    }
    if p.components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(InstallError::new(
            "INVALID_MANIFEST",
            format!(
                "Install manifest path '{raw}' in '{field}' contains forbidden '.' or '..' traversal."
            ),
        ));
    }
    Ok(p)
}

pub(super) fn validate_sha256_hex(sha: &str, field: &str) -> Result<(), InstallError> {
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(InstallError::new(
            "INVALID_MANIFEST",
            format!("Install manifest field '{field}' has invalid SHA-256 digest '{sha}'."),
        ));
    }
    Ok(())
}

fn allowed_skill_bases(
    home: &Path,
    scope: &InstallScope,
    include_all_global_roots: bool,
) -> Vec<PathBuf> {
    match scope {
        InstallScope::Global => {
            let mut v = vec![
                home.join(".agents").join("skills"),
                home.join(".gemini").join("config").join("skills"),
                home.join(".config").join("devin").join("skills"),
                home.join(".claude").join("skills"),
                home.join(".codex").join("skills"),
            ];
            let gem_skills = home.join(".gemini").join("skills");
            if include_all_global_roots || gem_skills.is_dir() {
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
    }
}

fn allowed_owned_files(home: &Path, scope: &InstallScope) -> Vec<(PathBuf, &'static str)> {
    let mut out = Vec::new();
    for base in allowed_skill_bases(home, scope, true) {
        for sk in SKILL_NAMES {
            let sk_dir = base.join(sk);
            for (rel, _) in skill_templates(sk) {
                out.push((sk_dir.join(rel), "skill_file"));
            }
            out.push((sk_dir.join(MANAGED_DIR_MARKER_FILE), "marker"));
        }
    }
    if let InstallScope::Project(proj) = scope {
        for (wf_name, _) in workflow_templates() {
            out.push((
                proj.join(".agents").join("workflows").join(wf_name),
                "workflow",
            ));
        }
        for agent in [".agents", ".devin", ".claude"] {
            out.push((
                proj.join(agent).join("rules").join("locate.md"),
                "rule",
            ));
        }
    }
    out
}

fn allowed_prune_dirs(home: &Path, scope: &InstallScope) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for base in allowed_skill_bases(home, scope, true) {
        for sk in SKILL_NAMES {
            let sk_dir = base.join(sk);
            out.push(sk_dir.join("agents"));
            out.push(sk_dir.join("references"));
            out.push(sk_dir);
        }
    }
    if let InstallScope::Project(proj) = scope {
        out.push(proj.join(".agents").join("workflows"));
        for agent in [".agents", ".devin", ".claude"] {
            out.push(proj.join(agent).join("rules"));
        }
    }
    out
}

pub(super) fn check_not_protected_path(
    p: &Path,
    paths: &ResolvedPaths,
    home: &Path,
    scope: &InstallScope,
) -> Result<(), InstallError> {
    let mut protected = vec![
        paths.config_dir.as_path(),
        paths.data_dir.as_path(),
        paths.cache_dir.as_path(),
    ];
    let home_graphify = home.join("graphify-out");
    let proj_graphify = scope.project_root().map(|pr| pr.join("graphify-out"));
    protected.push(&home_graphify);
    if let Some(ref pg) = proj_graphify {
        protected.push(pg);
    }
    for prot in protected {
        if path_is_within_workspace_checked(p, prot).unwrap_or(true) {
            return Err(InstallError::new(
                "INVALID_MANIFEST",
                format!(
                    "Install manifest path '{}' conflicts with protected directory '{}'.",
                    p.display(),
                    prot.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Validates manifest scope, binary identity, and every owned file, hook, and rule record
/// against the concrete allowlisted targets for `scope` before any disk mutations.
pub(super) fn validate_manifest_for_scope(
    manifest: &NativeInstallManifest,
    manifest_path: &Path,
    scope: &InstallScope,
    identity: BinaryIdentity,
    home: &Path,
    paths: &ResolvedPaths,
) -> Result<(), InstallError> {
    if !manifest_matches_scope(manifest, scope) {
        return Err(InstallError::new(
            "INVALID_MANIFEST",
            format!(
                "Install manifest '{}' scope binding does not match requested scope '{}'.",
                manifest_path.display(),
                scope.kind_str()
            ),
        ));
    }
    if !identity.matches_recorded(&manifest.binary.identity) {
        return Err(InstallError::new(
            "BINARY_IDENTITY_MISMATCH",
            format!(
                "Scope already has an active '{}' installation; run `{}` or uninstall it before '{}'.",
                manifest.binary.identity,
                manifest.binary.identity,
                identity.as_str()
            ),
        ));
    }
    let _ = validate_raw_manifest_path(&manifest.binary.path, "binary.path")?;
    validate_sha256_hex(&manifest.binary.sha256, "binary.sha256")?;

    let allowed_files = allowed_owned_files(home, scope);
    let mut allowed_resolved = Vec::with_capacity(allowed_files.len());
    for (ap, akind) in &allowed_files {
        if let Ok(rp) = resolve_path_fail_closed(ap) {
            allowed_resolved.push((rp, *akind));
        }
    }

    for rec in &manifest.owned_files {
        let p = validate_raw_manifest_path(&rec.path, "owned_files.path")?;
        validate_sha256_hex(&rec.sha256, "owned_files.sha256")?;
        check_not_protected_path(&p, paths, home, scope)?;
        let resolved = resolve_path_fail_closed(&p).map_err(|e| {
            InstallError::new(
                "INVALID_MANIFEST",
                format!("Manifest path '{}' failed resolution: {e}", p.display()),
            )
        })?;
        let matches_allowed = allowed_resolved
            .iter()
            .any(|(ap, akind)| *ap == resolved && *akind == rec.kind);
        if !matches_allowed {
            return Err(InstallError::new(
                "INVALID_MANIFEST",
                format!(
                    "Manifest contains out-of-scope or unauthorized file record '{}' (kind '{}').",
                    rec.path, rec.kind
                ),
            ));
        }
    }

    let allowed_hooks = match scope {
        InstallScope::Global => global_hook_targets(home),
        InstallScope::Project(proj) => project_hook_targets(proj),
    };
    for hr in &manifest.owned_hooks {
        let hp = validate_raw_manifest_path(&hr.config_path, "owned_hooks.config_path")?;
        if hr.command.trim().is_empty() || hr.events.is_empty() {
            return Err(InstallError::new(
                "INVALID_MANIFEST",
                format!(
                    "Manifest hook record for '{}' has empty command or events.",
                    hr.config_path
                ),
            ));
        }
        let matching_flavor = allowed_hooks.iter().find_map(|(ahp, flavor, _)| {
            if same_logical_path(&hp, ahp) && hr.flavor == flavor.as_str() {
                Some(*flavor)
            } else {
                None
            }
        });
        let Some(flavor) = matching_flavor else {
            return Err(InstallError::new(
                "INVALID_MANIFEST",
                format!(
                    "Manifest contains out-of-scope hook record '{}' (flavor '{}').",
                    hr.config_path, hr.flavor
                ),
            ));
        };
        for ev in &hr.events {
            if !flavor.events().contains(&ev.as_str()) {
                return Err(InstallError::new(
                    "INVALID_MANIFEST",
                    format!(
                        "Manifest hook record '{}' contains invalid event '{}' for flavor '{}'.",
                        hr.config_path, ev, hr.flavor
                    ),
                ));
            }
        }
    }

    match scope {
        InstallScope::Project(_) => {
            if !manifest.owned_rule_blocks.is_empty() {
                return Err(InstallError::new(
                    "INVALID_MANIFEST",
                    "Project install manifest must not contain global 'owned_rule_blocks' records.",
                ));
            }
        }
        InstallScope::Global => {
            let mut allowed_rules = global_rule_targets(home);
            for extra in global_rule_uninstall_extra_targets(home) {
                if !allowed_rules.contains(&extra) {
                    allowed_rules.push(extra);
                }
            }
            for rr in &manifest.owned_rule_blocks {
                let rp = validate_raw_manifest_path(&rr.path, "owned_rule_blocks.path")?;
                validate_sha256_hex(&rr.block_sha256, "owned_rule_blocks.block_sha256")?;
                check_not_protected_path(&rp, paths, home, scope)?;
                if !allowed_rules.iter().any(|ar| same_logical_path(&rp, ar)) {
                    return Err(InstallError::new(
                        "INVALID_MANIFEST",
                        format!(
                            "Manifest contains out-of-scope rule block path '{}'.",
                            rr.path
                        ),
                    ));
                }
            }
        }
    }

    Ok(())
}

fn find_owned_hook<'a>(
    manifest: Option<&'a NativeInstallManifest>,
    path: &Path,
    flavor: HookFlavor,
) -> Option<&'a OwnedHookRecord> {
    manifest?.owned_hooks.iter().find(|rec| {
        rec.flavor == flavor.as_str() && same_logical_path(Path::new(&rec.config_path), path)
    })
}

/// Validates durable manifest ownership of the exact executable destination, scope, content hash,
/// and binary flavor before permitting replacement or preserving `copied_by_installer` continuity.
fn manifest_establishes_binary_ownership(
    manifest: &NativeInstallManifest,
    scope: &InstallScope,
    dst: &Path,
    dst_sha: &str,
    identity: BinaryIdentity,
) -> bool {
    manifest_matches_scope(manifest, scope)
        && manifest.binary.copied_by_installer
        && identity.matches_recorded(&manifest.binary.identity)
        && same_exact_destination_path(Path::new(&manifest.binary.path), dst)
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
        if expected_identity.matches_recorded(&m.binary.identity) {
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
        args.bin_dir.is_some() || priornoesis_core::envcompat::var_os("JEV_BIN_DIR").is_some_and(|v| !v.is_empty());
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
        let preserved_copied = existing_manifest.is_some_and(|m| {
            manifest_establishes_binary_ownership(m, scope, &resolved, &target_sha, identity)
                && same_exact_destination_path(Path::new(&m.binary.path), &candidate)
        });
        return Ok(BinaryPlan::UseExisting {
            path: candidate,
            sha256: target_sha,
            copied_by_installer: preserved_copied,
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
                let preserved_copied = existing_manifest.is_some_and(|m| {
                    manifest_establishes_binary_ownership(m, scope, &dst, &dst_sha, identity)
                });
                return Ok(BinaryPlan::UseExisting {
                    path: dst,
                    sha256: dst_sha,
                    copied_by_installer: preserved_copied,
                });
            }

            let managed_upgrade = existing_manifest.is_some_and(|m| {
                manifest_establishes_binary_ownership(m, scope, &dst, &dst_sha, identity)
            });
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

pub(super) fn format_skill_root(scope: &InstallScope) -> String {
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
    validate_private_app_dir_if_present(&paths.data_dir, "UNSAFE_TARGET_PATH")?;
    let manifest_path = manifest_path_for(&paths.data_dir, &scope);

    let existing_manifest = load_manifest(&manifest_path)
        .map_err(|msg| InstallError::new("INVALID_MANIFEST", msg))?;

    if let Some(ref m) = existing_manifest {
        validate_manifest_for_scope(m, &manifest_path, &scope, identity, &home, &paths)?;
    }

    let legacy_report = detect_legacy_conflicts(&home, &scope);
    if !legacy_report.conflicts.is_empty() {
        let details = json!({
            "conflicts": legacy_report.conflicts.iter().map(|c| json!({
                "kind": c.kind,
                "path": c.path,
                "detail": c.detail,
            })).collect::<Vec<_>>(),
            "remediation": "Remove active legacy Python skills/hooks before installing native PriorNoesis. Run `priornoesis migrate --from-v1` separately to migrate old Anchor/Memory data."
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

    let mut file_actions = Vec::new();
    let mut preserved_owned_files = Vec::new();
    let mut preserved_owned_rule_blocks = Vec::new();
    let mut skipped = Vec::new();

    let skill_bases = allowed_skill_bases(&home, &scope, false);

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
            let block = always_on_rule_block_variant(
                &quoted_bin,
                &skill_root_str,
                args.retire_standalone_graphify,
            );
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
            let rule_tmpl = render_project_locate_rule(
                &quoted_bin,
                &skill_root_str,
                args.retire_standalone_graphify,
            );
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

    let hook_targets = match &scope {
        InstallScope::Global => global_hook_targets(&home),
        InstallScope::Project(proj) => project_hook_targets(proj),
    };
    let mut hook_mutations = Vec::new();
    for (hp, flavor, default_mode) in hook_targets {
        ensure_safe_file_target(&hp)?;
        let hook_cmd = format!("{quoted_bin} hook --platform {}", flavor.platform_arg());
        let owned_hook = find_owned_hook(existing_manifest.as_ref(), &hp, flavor);
        let hm = plan_hook_upsert(&hp, flavor, default_mode, &hook_cmd, owned_hook).map_err(
            |msg| {
                let code = if msg.starts_with("AMBIGUOUS_HOST_CONFIG") {
                    "AMBIGUOUS_HOST_CONFIG"
                } else {
                    "MALFORMED_HOST_CONFIG"
                };
                InstallError::new(code, msg)
            },
        )?;
        for sk in &hm.skipped_items {
            skipped.push(SkippedItem {
                path: format!("{}#{}", hm.config_path.display(), sk.event_or_group),
                kind: "hook_event".to_string(),
                reason: sk.reason.clone(),
            });
        }
        hook_mutations.push(hm);
    }

    let extra_install_targets: Vec<PathBuf> = std::iter::once(binary_plan.target_path().to_path_buf())
        .chain(std::iter::once(manifest_path.clone()))
        .chain(file_actions.iter().map(|act| match act {
            FileWriteAction::Write { path, .. } | FileWriteAction::Unchanged { path, .. } => {
                path.clone()
            }
        }))
        .collect();
    let run_stamp = format!("{}", now_unix_secs() as u64);
    let graphify_retirement = if args.retire_standalone_graphify {
        Some(legacy_retirement::plan_graphify_retirement(
            &scope,
            &home,
            &paths,
            &run_stamp,
            &rule_mutations,
            &hook_mutations,
            &extra_install_targets,
        )?)
    } else {
        None
    };

    let mut advisories = legacy_report.v1_data_advisories;
    advisories.extend(detect_opposite_scope_manifests(&paths.data_dir, &scope));

    Ok(InstallPlan {
        scope,
        identity,
        manifest_path,
        data_dir: paths.data_dir,
        run_stamp,
        binary_plan,
        file_actions,
        hook_mutations,
        rule_mutations,
        preserved_owned_files,
        preserved_owned_rule_blocks,
        prior_backups: existing_manifest.map(|m| m.backups).unwrap_or_default(),
        skipped,
        advisories,
        graphify_retirement,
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

pub(super) enum PendingBackupKind {
    Adjacent { orig_path: PathBuf },
    PrivateSubdir { subdir: String, file_name: String, orig_path: PathBuf },
}

pub(super) struct PendingBackup {
    pub(super) kind: PendingBackupKind,
    pub(super) orig_bytes: Vec<u8>,
}

struct UninstallOutcome {
    created_backups: Vec<BackupRecord>,
    manifest_preserved: bool,
}

pub(super) fn revalidate_existing_with_sha(
    path: &Path,
    expected_sha: &str,
    context: &str,
) -> Result<Vec<u8>, InstallError> {
    ensure_safe_file_target(path)?;
    let live_bytes = fs::read(path).map_err(|e| {
        InstallError::new(
            "BACKUP_FAILED",
            format!("Failed reading {context} '{}' before backup: {e}", path.display()),
        )
    })?;
    let live_sha = sha256_hex(&live_bytes);
    if live_sha != expected_sha {
        return Err(InstallError::new(
            "BACKUP_FAILED",
            format!(
                "Target {context} '{}' changed on disk before mutation (expected {}, found {}).",
                path.display(),
                &expected_sha[..12.min(expected_sha.len())],
                &live_sha[..12.min(live_sha.len())],
            ),
        ));
    }
    Ok(live_bytes)
}

fn revalidate_target_absent(path: &Path) -> Result<(), InstallError> {
    ensure_safe_file_target(path)?;
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(InstallError::new(
            "UNSAFE_TARGET_PATH",
            format!(
                "Target '{}' appeared unexpectedly before mutation; refusing overwrite.",
                path.display()
            ),
        )),
        Err(e) => Err(InstallError::new(
            "UNSAFE_TARGET_PATH",
            format!("Failed checking target '{}': {e}", path.display()),
        )),
    }
}

fn create_timestamped_backup(
    orig_path: &Path,
    orig_bytes: &[u8],
    run_stamp: &str,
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
    write_atomic_mode(&bak_path, orig_bytes, Some(0o600)).map_err(|e| {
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

pub(super) fn unique_private_backup_subdir(data_dir: &Path, prefix: &str, run_stamp: &str) -> String {
    let base = format!("{prefix}-{run_stamp}");
    let backups_root = data_dir.join("backups");
    let mut cand = base.clone();
    let mut seq = 1usize;
    while backups_root.join(&cand).exists() {
        cand = format!("{base}-{seq}");
        seq += 1;
    }
    cand
}

pub(super) fn write_pending_backups(
    data_dir: &Path,
    run_stamp: &str,
    pending: Vec<PendingBackup>,
) -> Result<Vec<BackupRecord>, InstallError> {
    let mut created = Vec::with_capacity(pending.len());
    for item in pending {
        let res = match item.kind {
            PendingBackupKind::Adjacent { orig_path } => {
                create_timestamped_backup(&orig_path, &item.orig_bytes, run_stamp)
            }
            PendingBackupKind::PrivateSubdir {
                subdir,
                file_name,
                orig_path,
            } => {
                let backups_root = data_dir.join("backups");
                ensure_private_app_dir(&backups_root, "BACKUP_FAILED")?;
                let bak_subdir = backups_root.join(&subdir);
                ensure_private_app_dir(&bak_subdir, "BACKUP_FAILED")?;
                let bak_path = bak_subdir.join(&file_name);
                write_private_atomic(&bak_path, &item.orig_bytes)
                    .map_err(|e| {
                        InstallError::new(
                            "BACKUP_FAILED",
                            format!("Failed creating private backup '{}': {e}", bak_path.display()),
                        )
                    })
                    .map(|()| BackupRecord {
                        run_stamp: run_stamp.to_string(),
                        original_path: orig_path.to_string_lossy().into_owned(),
                        backup_path: bak_path.to_string_lossy().into_owned(),
                        sha256: sha256_hex(&item.orig_bytes),
                    })
            }
        };
        match res {
            Ok(rec) => created.push(rec),
            Err(err) => {
                // Clean up only backups written in this aborted pre-mutation phase.
                for b in &created {
                    let bp = Path::new(&b.backup_path);
                    let _ = fs::remove_file(bp);
                    if let Some(p) = bp.parent() {
                        if p.starts_with(data_dir.join("backups")) {
                            let _ = fs::remove_dir(p);
                        }
                    }
                }
                return Err(err);
            }
        }
    }
    Ok(created)
}

pub(super) fn partial_apply_error(
    code: &'static str,
    message: String,
    completed: &[String],
    backups: &[BackupRecord],
    remaining: &[String],
    manifest_preserved: Option<bool>,
) -> InstallError {
    let mut details = json!({
        "partial_execution": !completed.is_empty(),
        "completed_mutations": completed,
        "created_backups": backups.iter().map(|b| json!({
            "original_path": b.original_path,
            "backup_path": b.backup_path,
            "sha256": b.sha256,
        })).collect::<Vec<_>>(),
        "remaining_targets": remaining,
    });
    if let Some(mp) = manifest_preserved {
        details["manifest_preserved"] = json!(mp);
    }
    InstallError::new(code, message).with_details(details)
}

fn apply_install_plan(plan: &InstallPlan) -> Result<Vec<BackupRecord>, InstallError> {
    // Phase A: Revalidate all planned targets & read exact backup payloads BEFORE any mutation.
    let mut pending_backups = Vec::new();
    let mut verified_bin_bytes: Option<Vec<u8>> = None;

    if let BinaryPlan::Copy {
        src,
        dst,
        src_sha256,
        replacing_old_sha,
    } = &plan.binary_plan
    {
        if let Some(parent) = dst.parent() {
            ensure_safe_directory_target(parent)?;
        }
        let bin_bytes = fs::read(src).map_err(|e| {
            InstallError::new(
                "WRITE_FAILED",
                format!("Failed reading source binary '{}': {e}", src.display()),
            )
        })?;
        if sha256_hex(&bin_bytes) != *src_sha256 {
            return Err(InstallError::new(
                "WRITE_FAILED",
                format!("Source executable '{}' changed on disk before install apply.", src.display()),
            ));
        }
        verified_bin_bytes = Some(bin_bytes);

        match replacing_old_sha {
            Some(old_sha) => {
                let old_bytes = revalidate_existing_with_sha(dst, old_sha, "existing binary")?;
                let subdir = unique_private_backup_subdir(&plan.data_dir, "bin", &plan.run_stamp);
                let fname = dst
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("priornoesis")
                    .to_string();
                pending_backups.push(PendingBackup {
                    kind: PendingBackupKind::PrivateSubdir {
                        subdir,
                        file_name: fname,
                        orig_path: dst.clone(),
                    },
                    orig_bytes: old_bytes,
                });
            }
            None => revalidate_target_absent(dst)?,
        }
    }

    for act in &plan.file_actions {
        if let FileWriteAction::Write {
            path,
            original_bytes,
            ..
        } = act
        {
            match original_bytes {
                Some(orig) => {
                    let expected_sha = sha256_hex(orig);
                    let live = revalidate_existing_with_sha(path, &expected_sha, "managed file")?;
                    pending_backups.push(PendingBackup {
                        kind: PendingBackupKind::Adjacent {
                            orig_path: path.clone(),
                        },
                        orig_bytes: live,
                    });
                }
                None => revalidate_target_absent(path)?,
            }
        }
    }

    for rm in &plan.rule_mutations {
        if let RuleBlockPlan::Write {
            path,
            original_bytes,
            new_bytes: Some(_),
            ..
        } = rm
        {
            match original_bytes {
                Some(orig) => {
                    let expected_sha = sha256_hex(orig);
                    let live = revalidate_existing_with_sha(path, &expected_sha, "rule file")?;
                    pending_backups.push(PendingBackup {
                        kind: PendingBackupKind::Adjacent {
                            orig_path: path.clone(),
                        },
                        orig_bytes: live,
                    });
                }
                None => revalidate_target_absent(path)?,
            }
        }
    }

    for hm in &plan.hook_mutations {
        if hm.new_bytes.is_some() {
            match &hm.original_bytes {
                Some(orig) => {
                    let expected_sha = sha256_hex(orig);
                    let live =
                        revalidate_existing_with_sha(&hm.config_path, &expected_sha, "hook config")?;
                    pending_backups.push(PendingBackup {
                        kind: PendingBackupKind::Adjacent {
                            orig_path: hm.config_path.clone(),
                        },
                        orig_bytes: live,
                    });
                }
                None => revalidate_target_absent(&hm.config_path)?,
            }
        }
    }

    if let Some(ref retire) = plan.graphify_retirement {
        legacy_retirement::revalidate_retire_targets(retire)?;
    }

    // Phase B: Ensure private data root & create ALL required backups BEFORE first mutation.
    ensure_private_app_dir(&plan.data_dir, "UNSAFE_TARGET_PATH")?;
    let created_backups = write_pending_backups(&plan.data_dir, &plan.run_stamp, pending_backups)?;
    if let Some(ref retire) = plan.graphify_retirement {
        if let Err(err) = legacy_retirement::stage_retire_backups(retire) {
            for b in &created_backups {
                let bp = Path::new(&b.backup_path);
                let _ = fs::remove_file(bp);
                if let Some(p) = bp.parent() {
                    if p.starts_with(plan.data_dir.join("backups")) {
                        let _ = fs::remove_dir(p);
                    }
                }
            }
            return Err(err);
        }
    }

    // Build remaining target description list for honest partial-execution reporting.
    let mut planned_writes: Vec<String> = Vec::new();
    if let BinaryPlan::Copy { dst, .. } = &plan.binary_plan {
        planned_writes.push(dst.to_string_lossy().into_owned());
    }
    for act in &plan.file_actions {
        if let FileWriteAction::Write { path, .. } = act {
            planned_writes.push(path.to_string_lossy().into_owned());
        }
    }
    for rm in &plan.rule_mutations {
        if let RuleBlockPlan::Write {
            path,
            new_bytes: Some(_),
            ..
        } = rm
        {
            planned_writes.push(path.to_string_lossy().into_owned());
        }
    }
    for hm in &plan.hook_mutations {
        if hm.new_bytes.is_some() {
            planned_writes.push(hm.config_path.to_string_lossy().into_owned());
        }
    }
    if let Some(ref retire) = plan.graphify_retirement {
        planned_writes.extend(retire.planned_write_paths());
    }
    planned_writes.push(plan.manifest_path.to_string_lossy().into_owned());

    let mut completed = Vec::new();
    let remaining_after = |done: &Vec<String>| -> Vec<String> {
        planned_writes
            .iter()
            .filter(|t| !done.contains(t))
            .cloned()
            .collect()
    };

    let attach_retire_recovery = |mut err: InstallError| -> InstallError {
        if let Some(ref retire) = plan.graphify_retirement {
            if retire.has_mutations() {
                if let Some(Value::Object(ref mut map)) = err.details {
                    map.insert(
                        "graphify_backup_dir".to_string(),
                        json!(retire.backup_dir.to_string_lossy().into_owned()),
                    );
                    map.insert(
                        "restore_manifest_path".to_string(),
                        json!(retire
                            .backup_dir
                            .join("restore_manifest.json")
                            .to_string_lossy()
                            .into_owned()),
                    );
                }
            }
        }
        err
    };

    // Phase C: Apply all mutations sequentially.
    if let BinaryPlan::Copy { dst, .. } = &plan.binary_plan {
        let bin_bytes = verified_bin_bytes.as_deref().unwrap_or(&[]);
        if let Err(e) = write_atomic_mode(dst, bin_bytes, Some(0o755)) {
            return Err(attach_retire_recovery(partial_apply_error(
                "WRITE_FAILED",
                format!("Failed placing binary '{}': {e}", dst.display()),
                &completed,
                &created_backups,
                &remaining_after(&completed),
                None,
            )));
        }
        completed.push(dst.to_string_lossy().into_owned());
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
                new_bytes,
                sha256,
                mode,
                ..
            } => {
                if let Err(e) = write_atomic_mode(path, new_bytes, Some(*mode)) {
                    return Err(attach_retire_recovery(partial_apply_error(
                        "WRITE_FAILED",
                        format!("Failed writing '{}': {e}", path.display()),
                        &completed,
                        &created_backups,
                        &remaining_after(&completed),
                        None,
                    )));
                }
                completed.push(path.to_string_lossy().into_owned());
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
            new_bytes,
            mode,
            block_sha256,
            ..
        } = rm
        {
            if let Some(ref bytes) = new_bytes {
                if let Err(e) = write_atomic_mode(path, bytes, Some(*mode)) {
                    return Err(attach_retire_recovery(partial_apply_error(
                        "WRITE_FAILED",
                        format!("Failed updating rule file '{}': {e}", path.display()),
                        &completed,
                        &created_backups,
                        &remaining_after(&completed),
                        None,
                    )));
                }
                completed.push(path.to_string_lossy().into_owned());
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
            if let Err(e) = write_atomic_mode(&hm.config_path, bytes, Some(hm.mode)) {
                return Err(attach_retire_recovery(partial_apply_error(
                    "WRITE_FAILED",
                    format!(
                        "Failed updating hook config '{}': {e}",
                        hm.config_path.display()
                    ),
                    &completed,
                    &created_backups,
                    &remaining_after(&completed),
                    None,
                )));
            }
            completed.push(hm.config_path.to_string_lossy().into_owned());
        }
        if let Some(ref rec) = hm.record {
            owned_hooks.push(rec.clone());
        }
    }

    if let Some(ref retire) = plan.graphify_retirement {
        if let Err(msg) = legacy_retirement::apply_retire_mutations(retire, &mut completed) {
            return Err(attach_retire_recovery(partial_apply_error(
                "WRITE_FAILED",
                msg,
                &completed,
                &created_backups,
                &remaining_after(&completed),
                None,
            )));
        }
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
    if let Err(msg) = save_manifest(&plan.manifest_path, &manifest) {
        return Err(attach_retire_recovery(partial_apply_error(
            "WRITE_FAILED",
            msg,
            &completed,
            &created_backups,
            &remaining_after(&completed),
            None,
        )));
    }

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
            data_dir: paths.data_dir,
            run_stamp: format!("{}", now_unix_secs() as u64),
            manifest_present: false,
            prior_manifest: None,
            remove_files: Vec::new(),
            prune_dirs: Vec::new(),
            hook_mutations: Vec::new(),
            rule_mutations: Vec::new(),
            preserved_files: Vec::new(),
            preserved_hooks: Vec::new(),
            preserved_rule_blocks: Vec::new(),
            skipped: Vec::new(),
        });
    };

    validate_manifest_for_scope(&manifest, &manifest_path, &scope, identity, &home, &paths)?;

    let allowed_prune = allowed_prune_dirs(&home, &scope);
    let mut remove_files = Vec::new();
    let mut preserved_files = Vec::new();
    let mut skipped = Vec::new();
    let mut candidate_dirs: BTreeSet<PathBuf> = BTreeSet::new();

    for rec in &manifest.owned_files {
        let p = PathBuf::from(&rec.path);
        if let Some(par) = p.parent() {
            ensure_safe_directory_target(par)?;
        }
        match fs::symlink_metadata(&p) {
            Ok(md) => {
                if validate_existing_file_security(&p, &md).is_err() {
                    skipped.push(SkippedItem {
                        path: rec.path.clone(),
                        kind: rec.kind.clone(),
                        reason: "unsafe_non_regular_preserved".to_string(),
                    });
                    preserved_files.push(rec.clone());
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
                    preserved_files.push(rec.clone());
                    continue;
                }
                remove_files.push(RemoveFileTarget {
                    path: p.clone(),
                    expected_sha256: rec.sha256.clone(),
                });
                if let Some(par) = p.parent() {
                    if allowed_prune.iter().any(|ap| same_logical_path(par, ap)) {
                        candidate_dirs.insert(par.to_path_buf());
                    }
                    if matches!(rec.kind.as_str(), "skill_file" | "marker") {
                        if let Some(grand) = par.parent() {
                            if allowed_prune.iter().any(|ap| same_logical_path(grand, ap)) {
                                candidate_dirs.insert(grand.to_path_buf());
                            }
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
    let mut preserved_rule_blocks = Vec::new();
    if scope == InstallScope::Global {
        let mut all_rule_paths = global_rule_targets(&home);
        for extra in global_rule_uninstall_extra_targets(&home) {
            if !all_rule_paths.contains(&extra) {
                all_rule_paths.push(extra);
            }
        }
        for rf in all_rule_paths {
            ensure_safe_file_target(&rf)?;
            let matched_rule_sha = manifest
                .owned_rule_blocks
                .iter()
                .find(|r| same_logical_path(Path::new(&r.path), &rf))
                .map(|r| r.block_sha256.as_str());
            if let Some(rplan) = plan_rule_block_remove(&rf, matched_rule_sha)
                .map_err(|msg| InstallError::new("AMBIGUOUS_HOST_CONFIG", msg))?
            {
                if let RuleBlockPlan::Skip { ref path, ref reason } = rplan {
                    skipped.push(SkippedItem {
                        path: path.to_string_lossy().into_owned(),
                        kind: "rule_block".to_string(),
                        reason: reason.clone(),
                    });
                    if let Some(prev_sha) = matched_rule_sha {
                        preserved_rule_blocks.push(OwnedRuleBlockRecord {
                            path: path.to_string_lossy().into_owned(),
                            block_sha256: prev_sha.to_string(),
                        });
                    }
                }
                rule_mutations.push(rplan);
            }
        }
    }

    let hook_targets = match &scope {
        InstallScope::Global => global_hook_targets(&home),
        InstallScope::Project(proj) => project_hook_targets(proj),
    };
    let mut hook_mutations = Vec::new();
    let mut preserved_hooks = Vec::new();
    for (hp, flavor, _) in hook_targets {
        ensure_safe_file_target(&hp)?;
        let owned_hook = find_owned_hook(Some(&manifest), &hp, flavor);
        if let Some(hm) = plan_hook_remove(&hp, flavor, owned_hook).map_err(|msg| {
            let code = if msg.starts_with("AMBIGUOUS_HOST_CONFIG") {
                "AMBIGUOUS_HOST_CONFIG"
            } else {
                "MALFORMED_HOST_CONFIG"
            };
            InstallError::new(code, msg)
        })? {
            for sk in &hm.skipped_items {
                skipped.push(SkippedItem {
                    path: format!("{}#{}", hm.config_path.display(), sk.event_or_group),
                    kind: "hook_event".to_string(),
                    reason: sk.reason.clone(),
                });
            }
            if let Some(ref rem) = hm.record {
                preserved_hooks.push(rem.clone());
            }
            hook_mutations.push(hm);
        }
    }

    Ok(UninstallPlan {
        scope,
        identity,
        manifest_path,
        data_dir: paths.data_dir,
        run_stamp: format!("{}", now_unix_secs() as u64),
        manifest_present: true,
        prior_manifest: Some(manifest),
        remove_files,
        prune_dirs,
        hook_mutations,
        rule_mutations,
        preserved_files,
        preserved_hooks,
        preserved_rule_blocks,
        skipped,
    })
}

fn build_partial_uninstall_error(
    prior_manifest: Option<&NativeInstallManifest>,
    manifest_path: &Path,
    msg: String,
    done: &[String],
    created_backups: &[BackupRecord],
    planned_ops: &[String],
    save_fn: impl FnOnce(&Path, &NativeInstallManifest) -> Result<(), String>,
) -> InstallError {
    let (manifest_persisted, manifest_save_error) = match prior_manifest {
        Some(prior) => {
            let mut all_backups = prior.backups.clone();
            all_backups.extend(created_backups.iter().cloned());
            let mut updated = prior.clone();
            // Retain complete prior ownership inventory (`owned_files`, `owned_hooks`,
            // `owned_rule_blocks`) so pending or uncertain targets stay tracked.
            updated.backups = all_backups;
            match save_fn(manifest_path, &updated) {
                Ok(()) => (true, None),
                Err(se) => (false, Some(se)),
            }
        }
        None => (false, None),
    };
    let full_msg = match &manifest_save_error {
        Some(se) => format!(
            "{msg}; failed persisting backup references in manifest '{}': {se}",
            manifest_path.display()
        ),
        None => msg,
    };
    let remaining: Vec<String> = planned_ops
        .iter()
        .filter(|t| !done.contains(t))
        .cloned()
        .collect();
    let mut err = partial_apply_error(
        "UNINSTALL_FAILED",
        full_msg,
        done,
        created_backups,
        &remaining,
        Some(manifest_persisted),
    );
    if let Some(se) = manifest_save_error {
        if let Some(ref mut d) = err.details {
            d["manifest_save_error"] = json!(se);
        }
    }
    err
}

fn apply_uninstall_plan(plan: &UninstallPlan) -> Result<UninstallOutcome, InstallError> {
    if !plan.manifest_present {
        return Ok(UninstallOutcome {
            created_backups: Vec::new(),
            manifest_preserved: false,
        });
    }

    // Phase A: Revalidate ALL affected targets & read originals BEFORE first removal or mutation.
    let mut pending_backups = Vec::new();
    if !plan.remove_files.is_empty() {
        let subdir = unique_private_backup_subdir(&plan.data_dir, "uninstall", &plan.run_stamp);
        for (idx, rf) in plan.remove_files.iter().enumerate() {
            let live = revalidate_existing_with_sha(&rf.path, &rf.expected_sha256, "owned file")?;
            let base = rf
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file");
            pending_backups.push(PendingBackup {
                kind: PendingBackupKind::PrivateSubdir {
                    subdir: subdir.clone(),
                    file_name: format!("{idx:03}_{base}"),
                    orig_path: rf.path.clone(),
                },
                orig_bytes: live,
            });
        }
    }

    for rm in &plan.rule_mutations {
        if let RuleBlockPlan::Write {
            path,
            original_bytes,
            new_bytes,
            delete_if_empty,
            ..
        } = rm
        {
            if *delete_if_empty || new_bytes.is_some() {
                let Some(orig) = original_bytes else {
                    return Err(InstallError::new(
                        "BACKUP_FAILED",
                        format!("Missing original rule bytes for '{}'.", path.display()),
                    ));
                };
                let expected_sha = sha256_hex(orig);
                let live = revalidate_existing_with_sha(path, &expected_sha, "rule file")?;
                pending_backups.push(PendingBackup {
                    kind: PendingBackupKind::Adjacent {
                        orig_path: path.clone(),
                    },
                    orig_bytes: live,
                });
            }
        }
    }

    for hm in &plan.hook_mutations {
        if hm.delete_if_empty || hm.new_bytes.is_some() {
            let Some(ref orig) = hm.original_bytes else {
                return Err(InstallError::new(
                    "BACKUP_FAILED",
                    format!(
                        "Missing original hook config bytes for '{}'.",
                        hm.config_path.display()
                    ),
                ));
            };
            let expected_sha = sha256_hex(orig);
            let live =
                revalidate_existing_with_sha(&hm.config_path, &expected_sha, "hook config")?;
            pending_backups.push(PendingBackup {
                kind: PendingBackupKind::Adjacent {
                    orig_path: hm.config_path.clone(),
                },
                orig_bytes: live,
            });
        }
    }

    // Phase B: Complete ALL backups before first deletion or mutation.
    let created_backups = write_pending_backups(&plan.data_dir, &plan.run_stamp, pending_backups)?;

    // Build remaining list for honest partial-execution reporting.
    let mut planned_ops: Vec<String> = plan
        .remove_files
        .iter()
        .map(|rf| rf.path.to_string_lossy().into_owned())
        .collect();
    for rm in &plan.rule_mutations {
        if let RuleBlockPlan::Write {
            path,
            new_bytes,
            delete_if_empty,
            ..
        } = rm
        {
            if *delete_if_empty || new_bytes.is_some() {
                planned_ops.push(path.to_string_lossy().into_owned());
            }
        }
    }
    for hm in &plan.hook_mutations {
        if hm.delete_if_empty || hm.new_bytes.is_some() {
            planned_ops.push(hm.config_path.to_string_lossy().into_owned());
        }
    }

    let mut completed = Vec::new();
    let on_partial_err = |msg: String, done: &[String]| -> InstallError {
        build_partial_uninstall_error(
            plan.prior_manifest.as_ref(),
            &plan.manifest_path,
            msg,
            done,
            &created_backups,
            &planned_ops,
            save_manifest,
        )
    };

    // Phase C: Perform removals, restricted directory prunes, and host cleanups.
    for rf in &plan.remove_files {
        if rf.path.exists() {
            if let Err(e) = fs::remove_file(&rf.path) {
                return Err(on_partial_err(
                    format!("Failed removing '{}': {e}", rf.path.display()),
                    &completed,
                ));
            }
            completed.push(rf.path.to_string_lossy().into_owned());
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
            new_bytes,
            delete_if_empty,
            mode,
            ..
        } = rm
        {
            if *delete_if_empty {
                if path.is_file() {
                    if let Err(e) = fs::remove_file(path) {
                        return Err(on_partial_err(
                            format!("Failed removing empty rule file '{}': {e}", path.display()),
                            &completed,
                        ));
                    }
                    completed.push(path.to_string_lossy().into_owned());
                }
            } else if let Some(ref bytes) = new_bytes {
                if let Err(e) = write_atomic_mode(path, bytes, Some(*mode)) {
                    return Err(on_partial_err(
                        format!("Failed cleaning rule file '{}': {e}", path.display()),
                        &completed,
                    ));
                }
                completed.push(path.to_string_lossy().into_owned());
            }
        }
    }

    for hm in &plan.hook_mutations {
        if hm.delete_if_empty {
            if hm.config_path.is_file() {
                if let Err(e) = fs::remove_file(&hm.config_path) {
                    return Err(on_partial_err(
                        format!(
                            "Failed removing empty hook file '{}': {e}",
                            hm.config_path.display()
                        ),
                        &completed,
                    ));
                }
                completed.push(hm.config_path.to_string_lossy().into_owned());
            }
        } else if let Some(ref bytes) = hm.new_bytes {
            if let Err(e) = write_atomic_mode(&hm.config_path, bytes, Some(hm.mode)) {
                return Err(on_partial_err(
                    format!(
                        "Failed cleaning hook file '{}': {e}",
                        hm.config_path.display()
                    ),
                    &completed,
                ));
            }
            completed.push(hm.config_path.to_string_lossy().into_owned());
        }
    }

    let has_unresolved = !plan.preserved_files.is_empty()
        || !plan.preserved_hooks.is_empty()
        || !plan.preserved_rule_blocks.is_empty();
    let manifest_preserved = if has_unresolved {
        if let Some(ref prior) = plan.prior_manifest {
            let mut all_backups = prior.backups.clone();
            all_backups.extend(created_backups.clone());
            let mut updated = prior.clone();
            updated.owned_files = plan.preserved_files.clone();
            updated.owned_hooks = plan.preserved_hooks.clone();
            updated.owned_rule_blocks = plan.preserved_rule_blocks.clone();
            updated.backups = all_backups;
            if let Err(msg) = save_manifest(&plan.manifest_path, &updated) {
                let mut err = partial_apply_error(
                    "UNINSTALL_FAILED",
                    format!(
                        "Failed persisting updated manifest '{}': {msg}",
                        plan.manifest_path.display()
                    ),
                    &completed,
                    &created_backups,
                    &[],
                    Some(false),
                );
                if let Some(ref mut d) = err.details {
                    d["manifest_save_error"] = json!(msg);
                }
                return Err(err);
            }
        }
        true
    } else {
        if plan.manifest_path.is_file() {
            if let Err(e) = fs::remove_file(&plan.manifest_path) {
                return Err(on_partial_err(
                    format!(
                        "Failed removing install manifest '{}': {e}",
                        plan.manifest_path.display()
                    ),
                    &completed,
                ));
            }
        }
        false
    };

    Ok(UninstallOutcome {
        created_backups,
        manifest_preserved,
    })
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
        let mut out = json!({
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
        if let Some(ref retire) = plan.graphify_retirement {
            out["graphify_retirement"] = json!({
                "retired_count": retire.retired_count(),
                "backup_dir": if retire.has_mutations() {
                    Some(&retire.backup_dir)
                } else {
                    None
                },
                "actions": retire.actions,
                "skipped": retire.skipped.iter().map(|s| json!({
                    "path": s.path,
                    "reason": s.reason,
                })).collect::<Vec<_>>(),
            });
        }
        if let Some(n) = RUNTIME_MODE_NOTE.lock().ok().and_then(|g| g.clone()) {
            out["runtime_mode"] = n;
        }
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
    if let Some(n) = RUNTIME_MODE_NOTE.lock().ok().and_then(|g| g.clone()) {
        println!("runtime_mode: {}", n);
    }
    for s in &plan.skipped {
        println!("{prefix}[skip:{}] {} ({})", s.reason, s.path, s.kind);
    }
    for b in backups {
        println!("{prefix}[backup] {} -> {}", b.original_path, b.backup_path);
    }
    if let Some(ref retire) = plan.graphify_retirement {
        if retire.has_mutations() {
            println!(
                "{prefix}[retire-graphify:{}] {} -> {} ({})",
                plan.scope.kind_str(),
                retire.retired_count(),
                retire.backup_dir.display(),
                retire.actions.join("; ")
            );
        } else {
            println!(
                "{prefix}[retire-graphify:{}] Verified zero standalone Graphify exposure.",
                plan.scope.kind_str()
            );
        }
        for sk in &retire.skipped {
            println!("{prefix}[retire-graphify:skip:{}] {}", sk.reason, sk.path);
        }
    }
    for adv in &plan.advisories {
        println!("{prefix}[advisory] {adv}");
    }
}

fn print_uninstall_report(
    plan: &UninstallPlan,
    backups: &[BackupRecord],
    manifest_preserved: bool,
    dry_run: bool,
    as_json: bool,
) {
    let removed: Vec<String> = plan
        .remove_files
        .iter()
        .map(|rf| rf.path.to_string_lossy().into_owned())
        .collect();
    let hooks_cleaned: Vec<String> = plan
        .hook_mutations
        .iter()
        .filter(|h| h.delete_if_empty || h.new_bytes.is_some())
        .map(|h| h.config_path.to_string_lossy().into_owned())
        .collect();
    let rules_cleaned: Vec<String> = plan
        .rule_mutations
        .iter()
        .filter_map(|r| match r {
            RuleBlockPlan::Write {
                path,
                new_bytes,
                delete_if_empty,
                ..
            } if *delete_if_empty || new_bytes.is_some() => Some(path.to_string_lossy().into_owned()),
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
            "manifest_preserved": manifest_preserved,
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
        let mut out = out;
        if let Some(n) = BIN_REMOVAL_NOTE.lock().ok().and_then(|g| g.clone()) {
            out["binary_removal"] = n;
        }
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        return;
    }

    let prefix = if dry_run { "[dry-run] " } else { "" };
    println!(
        "{prefix}UNINSTALL_OK | scope={} | identity={} | manifest_present={} | manifest_preserved={}",
        plan.scope.kind_str(),
        plan.identity.as_str(),
        plan.manifest_present,
        manifest_preserved
    );
    println!(
        "{prefix}removed_files={} hooks_cleaned={} rules_cleaned={} skipped={}",
        removed.len(),
        hooks_cleaned.len(),
        rules_cleaned.len(),
        plan.skipped.len()
    );
    if let Some(n) = BIN_REMOVAL_NOTE.lock().ok().and_then(|g| g.clone()) {
        println!("binary_removal: {}", n);
    }
    for s in &plan.skipped {
        println!("{prefix}[skip:{}] {} ({})", s.reason, s.path, s.kind);
    }
}

pub(super) fn emit_install_err(as_json: bool, err: InstallError) {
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
    use super::hosts::{is_manifest_owned_hook_entry, HookFlavor};
    use super::*;

    #[test]
    fn quote_and_hook_matcher_bind_exact_manifest_entry_without_basename_inference() {
        let p = Path::new("/tmp/proj with spaces/bin/jev");
        let q = quote_cli_arg(p).unwrap();
        assert!(!q.contains("\"\""));
        let cmd = format!("{q} hook");
        let entry = json!({"type": "command", "command": cmd, "timeout": 5});

        // Without manifest ownership, even exact command or `jev`/`priornoesis-offline` basename is NOT owned
        assert!(!is_manifest_owned_hook_entry(&entry, None, "PostToolUse"));

        let rec = OwnedHookRecord {
            config_path: "/tmp/proj/.claude/settings.local.json".to_string(),
            flavor: "claude".to_string(),
            command: cmd.clone(),
            events: vec!["SessionStart".to_string(), "PostToolUse".to_string()],
        };
        assert!(is_manifest_owned_hook_entry(&entry, Some(&rec), "PostToolUse"));
        assert!(!is_manifest_owned_hook_entry(&entry, Some(&rec), "PreCompact"));

        let same_basename = json!({"type": "command", "command": "/custom/bin/jev hook", "timeout": 5});
        assert!(!is_manifest_owned_hook_entry(
            &same_basename,
            Some(&rec),
            "PostToolUse"
        ));

        let modified_timeout = json!({"type": "command", "command": cmd, "timeout": 30});
        assert!(!is_manifest_owned_hook_entry(
            &modified_timeout,
            Some(&rec),
            "PostToolUse"
        ));

        #[cfg(unix)]
        {
            let pq = Path::new("/tmp/dir with 'single' and \"double\"/jev");
            let qq = quote_cli_arg(pq).unwrap();
            assert!(!qq.contains("\"\""));
            let cmd2 = format!("{qq} hook");
            let rec2 = OwnedHookRecord {
                config_path: "/tmp/proj/.claude/settings.local.json".to_string(),
                flavor: "claude".to_string(),
                command: cmd2.clone(),
                events: vec!["SessionStart".to_string()],
            };
            let e2 = json!({"type": "command", "command": cmd2, "timeout": 5});
            assert!(is_manifest_owned_hook_entry(&e2, Some(&rec2), "SessionStart"));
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
        assert_eq!(HookFlavor::Antigravity.platform_arg(), "antigravity");
        assert_eq!(HookFlavor::Claude.platform_arg(), "claude");
        assert_eq!(HookFlavor::Codex.platform_arg(), "codex");
        assert_eq!(HookFlavor::DevinGlobal.platform_arg(), "devin");
        assert_eq!(HookFlavor::DevinProjectV1.platform_arg(), "devin");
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
        let other = if id == BinaryIdentity::PriorNoesis {
            "priornoesis-offline"
        } else {
            "priornoesis"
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
        assert!(manifest_establishes_binary_ownership(
            &global_m,
            &InstallScope::Global,
            &dst,
            &old_sha,
            id
        ));

        // Canonical vs /var alias path matches same target
        let dst_canon = fs::canonicalize(&dst).unwrap();
        assert!(manifest_establishes_binary_ownership(
            &global_m,
            &InstallScope::Global,
            &dst_canon,
            &old_sha,
            id
        ));

        // Symlinked duplicate destination or separate identical binary must not receive transferred ownership
        let other_bin_dir = tmp.path().join("other_bin_dir");
        fs::create_dir_all(&other_bin_dir).unwrap();
        let copy_dst = other_bin_dir.join(id.exe_filename());
        fs::write(&copy_dst, b"old-binary-bytes").unwrap();
        assert!(!manifest_establishes_binary_ownership(
            &global_m,
            &InstallScope::Global,
            &copy_dst,
            &old_sha,
            id
        ));
        #[cfg(unix)]
        {
            let link_dst = other_bin_dir.join(format!("{}_link", id.exe_filename()));
            std::os::unix::fs::symlink(&dst, &link_dst).unwrap();
            assert!(!same_exact_destination_path(&dst, &link_dst));
        }

        // Wrong scope rejected
        assert!(!manifest_establishes_binary_ownership(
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
        assert!(!manifest_establishes_binary_ownership(
            &proj_a_m,
            &InstallScope::Project(proj_b.clone()),
            &dst,
            &old_sha,
            id
        ));

        // Copied_by_installer=false (--no-copy-bin) must not grant overwrite permission
        let nocopy_m = make_manifest(&InstallScope::Global, id.as_str(), &dst, &old_sha, false);
        assert!(!manifest_establishes_binary_ownership(
            &nocopy_m,
            &InstallScope::Global,
            &dst,
            &old_sha,
            id
        ));

        // Hash mismatch rejected
        assert!(!manifest_establishes_binary_ownership(
            &global_m,
            &InstallScope::Global,
            &dst,
            "modified-sha",
            id
        ));

        // Path mismatch rejected
        let other_dst = bin_dir.join("other_bin");
        assert!(!manifest_establishes_binary_ownership(
            &global_m,
            &InstallScope::Global,
            &other_dst,
            &old_sha,
            id
        ));

        // Flavor mismatch rejected and flagged by cross-flavor scanner
        let cross_m = make_manifest(&InstallScope::Global, other, &dst, &old_sha, true);
        assert!(!manifest_establishes_binary_ownership(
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

        // Scope/path authority rejects traversal, relative, out-of-scope, and protected paths
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let mut rpaths = ResolvedPaths::resolve(Some(&proj_a));
        rpaths.config_dir = tmp.path().join("cfg");
        rpaths.data_dir = data_dir.clone();
        rpaths.cache_dir = tmp.path().join("cache");
        let valid_scope = InstallScope::Project(fs::canonicalize(&proj_a).unwrap());
        let mut bad_m = make_manifest(&valid_scope, id.as_str(), &dst, &old_sha, true);
        bad_m.owned_files.push(OwnedFileRecord {
            path: home.join("unrelated/outside.txt").to_string_lossy().into_owned(),
            sha256: old_sha.clone(),
            kind: "skill_file".to_string(),
        });
        assert_eq!(
            validate_manifest_for_scope(&bad_m, &cross_path, &valid_scope, id, &home, &rpaths)
                .unwrap_err()
                .code,
            "INVALID_MANIFEST"
        );
    }

    #[test]
    fn partial_uninstall_manifest_save_failure_reports_honestly_and_retains_prior_inventory() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let proj = tmp.path().join("proj");
        fs::create_dir_all(&proj).unwrap();
        let scope = InstallScope::Project(proj.clone());
        let mf_path = manifest_path_for(&data_dir, &scope);

        let prior = NativeInstallManifest {
            manifest_version: MANIFEST_VERSION,
            suite_version: "2.0.0-alpha.0".to_string(),
            install_id: "inst_partial".to_string(),
            scope_kind: scope.kind_str().to_string(),
            project_root: Some(proj.to_string_lossy().into_owned()),
            installed_at: 100.0,
            binary: ManifestBinary {
                identity: BinaryIdentity::current().as_str().to_string(),
                path: tmp.path().join("bin/jev").to_string_lossy().into_owned(),
                sha256: "binsha".to_string(),
                copied_by_installer: true,
            },
            owned_files: vec![
                OwnedFileRecord {
                    path: proj.join(".codex/skills/locate/SKILL.md").to_string_lossy().into_owned(),
                    sha256: "fsha1".to_string(),
                    kind: "skill_file".to_string(),
                },
                OwnedFileRecord {
                    path: proj.join(".codex/skills/memory/SKILL.md").to_string_lossy().into_owned(),
                    sha256: "fsha2".to_string(),
                    kind: "skill_file".to_string(),
                },
            ],
            owned_hooks: vec![
                OwnedHookRecord {
                    config_path: proj.join(".claude/settings.local.json").to_string_lossy().into_owned(),
                    flavor: "claude".to_string(),
                    command: "priornoesis hook".to_string(),
                    events: vec!["SessionStart".to_string()],
                },
                OwnedHookRecord {
                    config_path: proj.join(".codex/hooks.json").to_string_lossy().into_owned(),
                    flavor: "codex".to_string(),
                    command: "priornoesis hook".to_string(),
                    events: vec!["Stop".to_string()],
                },
            ],
            owned_rule_blocks: vec![OwnedRuleBlockRecord {
                path: proj.join(".claude/rules/locate.md").to_string_lossy().into_owned(),
                block_sha256: "rsha1".to_string(),
            }],
            backups: vec![BackupRecord {
                run_stamp: "prior_install".to_string(),
                original_path: proj.join(".claude/settings.local.json").to_string_lossy().into_owned(),
                backup_path: data_dir.join("backups/b0").to_string_lossy().into_owned(),
                sha256: "bsha0".to_string(),
            }],
        };

        save_manifest(&mf_path, &prior).unwrap();
        let pre_disk_bytes = fs::read(&mf_path).unwrap();

        let done = vec![proj
            .join(".codex/skills/locate/SKILL.md")
            .to_string_lossy()
            .into_owned()];
        let planned_ops = vec![
            done[0].clone(),
            proj.join(".codex/skills/memory/SKILL.md").to_string_lossy().into_owned(),
            proj.join(".claude/settings.local.json").to_string_lossy().into_owned(),
            proj.join(".codex/hooks.json").to_string_lossy().into_owned(),
        ];
        let created_backups = vec![BackupRecord {
            run_stamp: "uninstall_1".to_string(),
            original_path: proj.join(".codex/skills/memory/SKILL.md").to_string_lossy().into_owned(),
            backup_path: data_dir.join("backups/b1").to_string_lossy().into_owned(),
            sha256: "bsha1".to_string(),
        }];

        let mut save_attempts = 0usize;
        let mut attempted_payload: Option<NativeInstallManifest> = None;
        let err = build_partial_uninstall_error(
            Some(&prior),
            &mf_path,
            "Failed removing memory skill".to_string(),
            &done,
            &created_backups,
            &planned_ops,
            |target_path, updated| {
                save_attempts += 1;
                assert_eq!(target_path, mf_path.as_path());
                attempted_payload = Some(updated.clone());
                Err("simulated manifest write failure: read-only store".to_string())
            },
        );

        assert_eq!(save_attempts, 1);
        assert_eq!(err.code, "UNINSTALL_FAILED");
        assert!(err.message.contains("Failed removing memory skill"));
        assert!(err.message.contains("failed persisting backup references"));
        assert!(err.message.contains("simulated manifest write failure: read-only store"));

        let details = err.details.as_ref().unwrap();
        assert_eq!(details["partial_execution"], true);
        assert_eq!(details["manifest_preserved"], false);
        assert_eq!(
            details["manifest_save_error"],
            "simulated manifest write failure: read-only store"
        );
        assert_eq!(details["created_backups"].as_array().unwrap().len(), 1);
        assert_eq!(details["remaining_targets"].as_array().unwrap().len(), 3);

        // Updated payload passed to save retained complete prior ownership plus newly created backup.
        let attempted = attempted_payload.unwrap();
        assert_eq!(attempted.owned_files.len(), 2);
        assert_eq!(attempted.owned_files[0].path, prior.owned_files[0].path);
        assert_eq!(attempted.owned_files[1].path, prior.owned_files[1].path);
        assert_eq!(attempted.owned_hooks.len(), 2);
        assert_eq!(attempted.owned_hooks[0].config_path, prior.owned_hooks[0].config_path);
        assert_eq!(attempted.owned_hooks[1].config_path, prior.owned_hooks[1].config_path);
        assert_eq!(attempted.owned_rule_blocks.len(), 1);
        assert_eq!(attempted.owned_rule_blocks[0].path, prior.owned_rule_blocks[0].path);
        assert_eq!(attempted.backups.len(), 2);
        assert_eq!(attempted.backups[1].backup_path, created_backups[0].backup_path);

        // Distinguish failed persistence of the updated manifest from loss/destruction of prior disk state.
        assert!(mf_path.is_file());
        assert_eq!(fs::read(&mf_path).unwrap(), pre_disk_bytes);
        let disk_prior = load_manifest(&mf_path).unwrap().unwrap();
        assert_eq!(disk_prior.owned_files.len(), 2);
        assert_eq!(disk_prior.owned_hooks.len(), 2);
        assert_eq!(disk_prior.owned_rule_blocks.len(), 1);
        assert_eq!(disk_prior.backups.len(), 1);

        // Control: when save_manifest succeeds, manifest_preserved=true and updated backups persist cleanly.
        let ok_err = build_partial_uninstall_error(
            Some(&prior),
            &mf_path,
            "Failed removing memory skill".to_string(),
            &done,
            &created_backups,
            &planned_ops,
            save_manifest,
        );
        assert_eq!(ok_err.code, "UNINSTALL_FAILED");
        let ok_details = ok_err.details.as_ref().unwrap();
        assert_eq!(ok_details["manifest_preserved"], true);
        assert!(ok_details.get("manifest_save_error").is_none());
        let updated_disk = load_manifest(&mf_path).unwrap().unwrap();
        assert_eq!(updated_disk.owned_files.len(), 2);
        assert_eq!(updated_disk.owned_hooks.len(), 2);
        assert_eq!(updated_disk.owned_rule_blocks.len(), 1);
        assert_eq!(updated_disk.backups.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_private_app_dir_creates_0700_and_rejects_unsafe_existing_roots() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp.path().join("shared_parent");
        fs::create_dir_all(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();

        let data_root = parent.join("app_data");
        ensure_private_app_dir(&data_root, "UNSAFE_TARGET_PATH").unwrap();
        assert_eq!(fs::metadata(&data_root).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&parent).unwrap().permissions().mode() & 0o777, 0o755);

        // PrivateSubdir backups create 0700 backups/ and <subdir>/ and 0600 backup files.
        let recs = write_pending_backups(
            &data_root,
            "100",
            vec![PendingBackup {
                kind: PendingBackupKind::PrivateSubdir {
                    subdir: "bin-100".to_string(),
                    file_name: "jev".to_string(),
                    orig_path: tmp.path().join("bin/jev"),
                },
                orig_bytes: b"bin-payload".to_vec(),
            }],
        )
        .unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(
            fs::metadata(data_root.join("backups")).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(data_root.join("backups/bin-100"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&recs[0].backup_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Unsafe existing roots (0755, 0750, 0777, special bits, non-dir, symlink) rejected without chmod/adoption.
        for bad_mode in [0o755u32, 0o750u32, 0o777u32] {
            let bad_dir = parent.join(format!("unsafe_mode_{bad_mode:03o}"));
            fs::create_dir_all(&bad_dir).unwrap();
            fs::set_permissions(&bad_dir, fs::Permissions::from_mode(bad_mode)).unwrap();
            assert_eq!(
                ensure_private_app_dir(&bad_dir, "UNSAFE_TARGET_PATH")
                    .unwrap_err()
                    .code,
                "UNSAFE_TARGET_PATH"
            );
            assert_eq!(
                fs::metadata(&bad_dir).unwrap().permissions().mode() & 0o777,
                bad_mode
            );
        }

        let sticky_dir = parent.join("sticky_dir");
        fs::create_dir_all(&sticky_dir).unwrap();
        fs::set_permissions(&sticky_dir, fs::Permissions::from_mode(0o1700)).unwrap();
        assert_eq!(
            ensure_private_app_dir(&sticky_dir, "UNSAFE_TARGET_PATH")
                .unwrap_err()
                .code,
            "UNSAFE_TARGET_PATH"
        );

        let reg_file = parent.join("reg_file");
        fs::write(&reg_file, b"x").unwrap();
        assert_eq!(
            ensure_private_app_dir(&reg_file, "UNSAFE_TARGET_PATH")
                .unwrap_err()
                .code,
            "UNSAFE_TARGET_PATH"
        );
        let bak_err = ensure_private_app_dir(&reg_file, "BACKUP_FAILED").unwrap_err();
        assert_eq!(bak_err.code, "BACKUP_FAILED");
        assert!(bak_err.message.contains("Non-directory ancestor"));

        let link_root = parent.join("link_root");
        std::os::unix::fs::symlink(&data_root, &link_root).unwrap();
        let with_trailing = PathBuf::from(format!("{}/", link_root.display()));
        assert_eq!(
            ensure_private_app_dir(&with_trailing, "UNSAFE_TARGET_PATH")
                .unwrap_err()
                .code,
            "UNSAFE_TARGET_PATH"
        );
    }
}
