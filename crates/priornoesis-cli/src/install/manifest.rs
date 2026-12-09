use priornoesis_core::paths::{sha256_hex, write_private_atomic};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

pub const MANIFEST_VERSION: u64 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallScope {
    Global,
    Project(PathBuf),
}

impl InstallScope {
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Project(_) => "project",
        }
    }

    pub fn project_root(&self) -> Option<&Path> {
        match self {
            Self::Global => None,
            Self::Project(p) => Some(p.as_path()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ManifestBinary {
    pub identity: String,
    pub path: String,
    pub sha256: String,
    pub copied_by_installer: bool,
}

#[derive(Debug, Clone)]
pub struct OwnedFileRecord {
    pub path: String,
    pub sha256: String,
    pub kind: String,
}

#[derive(Debug, Clone)]
pub struct OwnedHookRecord {
    pub config_path: String,
    pub flavor: String,
    pub command: String,
    pub events: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct OwnedRuleBlockRecord {
    pub path: String,
    pub block_sha256: String,
}

#[derive(Debug, Clone)]
pub struct BackupRecord {
    pub run_stamp: String,
    pub original_path: String,
    pub backup_path: String,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct NativeInstallManifest {
    pub manifest_version: u64,
    pub suite_version: String,
    pub install_id: String,
    pub scope_kind: String,
    pub project_root: Option<String>,
    pub installed_at: f64,
    pub binary: ManifestBinary,
    pub owned_files: Vec<OwnedFileRecord>,
    pub owned_hooks: Vec<OwnedHookRecord>,
    pub owned_rule_blocks: Vec<OwnedRuleBlockRecord>,
    pub backups: Vec<BackupRecord>,
}

impl NativeInstallManifest {
    pub fn to_json_value(&self) -> Value {
        json!({
            "manifest_version": self.manifest_version,
            "suite_version": self.suite_version,
            "install_id": self.install_id,
            "scope_kind": self.scope_kind,
            "project_root": self.project_root,
            "installed_at": self.installed_at,
            "binary": {
                "identity": self.binary.identity,
                "path": self.binary.path,
                "sha256": self.binary.sha256,
                "copied_by_installer": self.binary.copied_by_installer,
            },
            "owned_files": self.owned_files.iter().map(|f| json!({
                "path": f.path,
                "sha256": f.sha256,
                "kind": f.kind,
            })).collect::<Vec<_>>(),
            "owned_hooks": self.owned_hooks.iter().map(|h| json!({
                "config_path": h.config_path,
                "flavor": h.flavor,
                "command": h.command,
                "events": h.events,
            })).collect::<Vec<_>>(),
            "owned_rule_blocks": self.owned_rule_blocks.iter().map(|r| json!({
                "path": r.path,
                "block_sha256": r.block_sha256,
            })).collect::<Vec<_>>(),
            "backups": self.backups.iter().map(|b| json!({
                "run_stamp": b.run_stamp,
                "original_path": b.original_path,
                "backup_path": b.backup_path,
                "sha256": b.sha256,
            })).collect::<Vec<_>>(),
        })
    }

    pub fn from_json_value(v: &Value) -> Result<Self, String> {
        let obj = v
            .as_object()
            .ok_or_else(|| "Install manifest must be a JSON object.".to_string())?;
        let ver = obj
            .get("manifest_version")
            .and_then(Value::as_u64)
            .ok_or_else(|| "Install manifest missing 'manifest_version'.".to_string())?;
        if ver != MANIFEST_VERSION {
            return Err(format!("Unsupported install manifest_version: {ver}"));
        }
        let suite_version = req_str(obj.get("suite_version"), "suite_version")?;
        let install_id = req_str(obj.get("install_id"), "install_id")?;
        let scope_kind = req_str(obj.get("scope_kind"), "scope_kind")?;
        let project_root = obj
            .get("project_root")
            .and_then(|x| if x.is_null() { None } else { x.as_str().map(|s| s.to_string()) });
        let installed_at = obj
            .get("installed_at")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);

        let bin_obj = obj
            .get("binary")
            .and_then(Value::as_object)
            .ok_or_else(|| "Install manifest missing 'binary' object.".to_string())?;
        let binary = ManifestBinary {
            identity: req_str(bin_obj.get("identity"), "binary.identity")?,
            path: req_str(bin_obj.get("path"), "binary.path")?,
            sha256: req_str(bin_obj.get("sha256"), "binary.sha256")?,
            copied_by_installer: bin_obj
                .get("copied_by_installer")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        };

        let mut owned_files = Vec::new();
        if let Some(arr) = obj.get("owned_files").and_then(Value::as_array) {
            for item in arr {
                let m = item
                    .as_object()
                    .ok_or_else(|| "Invalid owned_files entry.".to_string())?;
                owned_files.push(OwnedFileRecord {
                    path: req_str(m.get("path"), "owned_files.path")?,
                    sha256: req_str(m.get("sha256"), "owned_files.sha256")?,
                    kind: req_str(m.get("kind"), "owned_files.kind")?,
                });
            }
        }

        let mut owned_hooks = Vec::new();
        if let Some(arr) = obj.get("owned_hooks").and_then(Value::as_array) {
            for item in arr {
                let m = item
                    .as_object()
                    .ok_or_else(|| "Invalid owned_hooks entry.".to_string())?;
                let events = m
                    .get("events")
                    .and_then(Value::as_array)
                    .map(|ea| {
                        ea.iter()
                            .filter_map(|e| e.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                owned_hooks.push(OwnedHookRecord {
                    config_path: req_str(m.get("config_path"), "owned_hooks.config_path")?,
                    flavor: req_str(m.get("flavor"), "owned_hooks.flavor")?,
                    command: req_str(m.get("command"), "owned_hooks.command")?,
                    events,
                });
            }
        }

        let mut owned_rule_blocks = Vec::new();
        if let Some(arr) = obj.get("owned_rule_blocks").and_then(Value::as_array) {
            for item in arr {
                let m = item
                    .as_object()
                    .ok_or_else(|| "Invalid owned_rule_blocks entry.".to_string())?;
                owned_rule_blocks.push(OwnedRuleBlockRecord {
                    path: req_str(m.get("path"), "owned_rule_blocks.path")?,
                    block_sha256: req_str(m.get("block_sha256"), "owned_rule_blocks.block_sha256")?,
                });
            }
        }

        let mut backups = Vec::new();
        if let Some(arr) = obj.get("backups").and_then(Value::as_array) {
            for item in arr {
                let m = item
                    .as_object()
                    .ok_or_else(|| "Invalid backups entry.".to_string())?;
                backups.push(BackupRecord {
                    run_stamp: req_str(m.get("run_stamp"), "backups.run_stamp")?,
                    original_path: req_str(m.get("original_path"), "backups.original_path")?,
                    backup_path: req_str(m.get("backup_path"), "backups.backup_path")?,
                    sha256: req_str(m.get("sha256"), "backups.sha256")?,
                });
            }
        }

        Ok(Self {
            manifest_version: ver,
            suite_version,
            install_id,
            scope_kind,
            project_root,
            installed_at,
            binary,
            owned_files,
            owned_hooks,
            owned_rule_blocks,
            backups,
        })
    }
}

fn req_str(v: Option<&Value>, field: &str) -> Result<String, String> {
    v.and_then(Value::as_str)
        .map(|s| s.to_string())
        .ok_or_else(|| format!("Install manifest missing string field '{field}'."))
}

pub fn manifest_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("install_manifests")
}

pub fn manifest_path_for(data_dir: &Path, scope: &InstallScope) -> PathBuf {
    let dir = manifest_dir(data_dir);
    match scope {
        InstallScope::Global => dir.join("global.json"),
        InstallScope::Project(proj) => {
            let hash = &sha256_hex(proj.to_string_lossy().as_bytes())[..16];
            dir.join(format!("project_{hash}.json"))
        }
    }
}

pub fn load_manifest(path: &Path) -> Result<Option<NativeInstallManifest>, String> {
    match fs::symlink_metadata(path) {
        Ok(md) => {
            if md.file_type().is_symlink() || !md.is_file() {
                return Err(format!(
                    "Unsafe non-regular or symlink install manifest at '{}'",
                    path.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "Failed inspecting install manifest '{}': {e}",
                path.display()
            ))
        }
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed reading install manifest '{}': {e}", path.display()))?;
    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("Malformed JSON in install manifest '{}': {e}", path.display()))?;
    NativeInstallManifest::from_json_value(&val).map(Some)
}

pub fn save_manifest(path: &Path, manifest: &NativeInstallManifest) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        super::ensure_private_app_dir(parent, "WRITE_FAILED").map_err(|e| e.message)?;
    }
    let mut bytes = serde_json::to_vec_pretty(&manifest.to_json_value())
        .map_err(|e| format!("Failed serializing install manifest: {e}"))?;
    bytes.push(b'\n');
    write_private_atomic(path, &bytes)
        .map_err(|e| format!("Failed writing install manifest '{}': {e}", path.display()))
}

pub fn detect_opposite_scope_manifests(data_dir: &Path, scope: &InstallScope) -> Vec<String> {
    let dir = manifest_dir(data_dir);
    if !dir.is_dir() {
        return Vec::new();
    }
    let mut notes = Vec::new();
    match scope {
        InstallScope::Global => {
            if let Ok(entries) = fs::read_dir(&dir) {
                for ent in entries.flatten() {
                    let p = ent.path();
                    if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                        if name.starts_with("project_") && name.ends_with(".json") {
                            if let Ok(Some(m)) = load_manifest(&p) {
                                if !m.owned_hooks.is_empty() {
                                    notes.push(format!(
                                        "Existing project installation detected at '{}' ({}); host hook merging behavior is host-defined and not deduplicated by the installer beyond priornoesis hook's 2.5s identical-stdin window.",
                                        m.project_root.unwrap_or_else(|| p.display().to_string()),
                                        m.binary.identity
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
        InstallScope::Project(_) => {
            let global_p = dir.join("global.json");
            if let Ok(Some(m)) = load_manifest(&global_p) {
                if !m.owned_hooks.is_empty() {
                    notes.push(format!(
                        "Existing global installation detected ({}); host hook merging between global and project configs is host-defined and not assumed to deduplicate automatically.",
                        m.binary.identity
                    ));
                }
            }
        }
    }
    notes
}
