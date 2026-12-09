use crate::git::resolve_git_common_dir;
use crate::paths::{write_private_atomic, ResolvedPaths};
use crate::{now_unix_secs, ExitCode};
use directories::BaseDirs;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("{0}")]
    Blocked(String),
}

impl PolicyError {
    pub fn exit_code(&self) -> ExitCode {
        ExitCode::PolicyBlocked
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachinePolicy {
    pub version: u64,
    pub default_unconfigured_repo: String,
    pub network_ceiling: String,
    pub allow_repo_exceptions: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoPolicy {
    pub version: u64,
    pub network: String,
    pub allow: Option<Vec<String>>,
    pub deny: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvaluation {
    pub allowed: bool,
    pub machine_policy: MachinePolicy,
    pub targets: Vec<String>,
    pub data_classes: Vec<String>,
    pub policy_scope_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoPolicyInspection {
    pub path: String,
    pub status: String,
    pub config: Option<RepoPolicy>,
    pub error: Option<String>,
}

pub enum PolicyLoadStatus<T> {
    Missing,
    Valid(T),
    Invalid(String),
}

pub fn load_machine_policy_strict(path: &Path) -> PolicyLoadStatus<MachinePolicy> {
    if fs::symlink_metadata(path).is_err() {
        return PolicyLoadStatus::Missing;
    }
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => return PolicyLoadStatus::Invalid(format!("Unreadable machine policy at {}: {e}", path.display())),
    };
    let parsed: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => return PolicyLoadStatus::Invalid(format!("Malformed JSON in machine policy at {}: {e}", path.display())),
    };
    let Some(obj) = parsed.as_object() else {
        return PolicyLoadStatus::Invalid(format!("Machine policy at {} must be a JSON object.", path.display()));
    };
    if obj.get("version").and_then(|v| v.as_u64()) != Some(1) {
        return PolicyLoadStatus::Invalid(format!("Machine policy at {} must specify version=1.", path.display()));
    }
    let allowed: HashSet<&str> = [
        "version",
        "default_unconfigured_repo",
        "network_ceiling",
        "allow_repo_exceptions",
        "updated_at",
    ]
    .into_iter()
    .collect();
    let unknown: Vec<&str> = obj.keys().map(|k| k.as_str()).filter(|k| !allowed.contains(k)).collect();
    if !unknown.is_empty() {
        return PolicyLoadStatus::Invalid(format!("Unknown machine policy key(s): {:?}", unknown));
    }
    let dflt = match obj.get("default_unconfigured_repo").and_then(|v| v.as_str()) {
        Some("online") => "online".to_string(),
        Some("offline") => "offline".to_string(),
        _ => {
            return PolicyLoadStatus::Invalid(
                "Machine policy 'default_unconfigured_repo' must be 'online' or 'offline'.".to_string(),
            )
        }
    };
    let ceil = match obj.get("network_ceiling") {
        None => "online".to_string(),
        Some(v) => match v.as_str() {
            Some("online") => "online".to_string(),
            Some("offline") => "offline".to_string(),
            _ => {
                return PolicyLoadStatus::Invalid(
                    "Machine policy 'network_ceiling' must be 'online' or 'offline'.".to_string(),
                )
            }
        },
    };
    let allow_exc = match obj.get("allow_repo_exceptions") {
        None => true,
        Some(v) => match v.as_bool() {
            Some(b) => b,
            None => {
                return PolicyLoadStatus::Invalid(
                    "Machine policy 'allow_repo_exceptions' must be boolean.".to_string(),
                )
            }
        },
    };
    PolicyLoadStatus::Valid(MachinePolicy {
        version: 1,
        default_unconfigured_repo: dflt,
        network_ceiling: ceil,
        allow_repo_exceptions: allow_exc,
    })
}

pub fn load_repo_policy_strict(path: &Path) -> PolicyLoadStatus<RepoPolicy> {
    if fs::symlink_metadata(path).is_err() {
        return PolicyLoadStatus::Missing;
    }
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => return PolicyLoadStatus::Invalid(format!("Unreadable repo policy at {}: {e}", path.display())),
    };
    let parsed: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => return PolicyLoadStatus::Invalid(format!("Malformed JSON in repo policy at {}: {e}", path.display())),
    };
    let Some(obj) = parsed.as_object() else {
        return PolicyLoadStatus::Invalid(format!("Repo policy at {} must be a JSON object.", path.display()));
    };
    if obj.get("version").and_then(|v| v.as_u64()) != Some(1) {
        return PolicyLoadStatus::Invalid(format!("Repo policy at {} must specify version=1.", path.display()));
    }
    let allowed: HashSet<&str> = ["version", "network", "allow", "deny"].into_iter().collect();
    let unknown: Vec<&str> = obj.keys().map(|k| k.as_str()).filter(|k| !allowed.contains(k)).collect();
    if !unknown.is_empty() {
        return PolicyLoadStatus::Invalid(format!("Unknown repo policy key(s): {:?}", unknown));
    }
    let net = match obj.get("network").and_then(|v| v.as_str()) {
        Some(n @ ("online" | "offline" | "restricted")) => n.to_string(),
        _ => {
            return PolicyLoadStatus::Invalid(format!(
                "Repo policy {} 'network' must be 'online', 'offline', or 'restricted'.",
                path.display()
            ))
        }
    };
    let allow = match parse_string_list(obj, "allow", path) {
        Ok(v) => v,
        Err(msg) => return PolicyLoadStatus::Invalid(msg),
    };
    let deny = match parse_string_list(obj, "deny", path) {
        Ok(v) => v,
        Err(msg) => return PolicyLoadStatus::Invalid(msg),
    };
    PolicyLoadStatus::Valid(RepoPolicy {
        version: 1,
        network: net,
        allow,
        deny,
    })
}

fn parse_string_list(obj: &Map<String, Value>, key: &str, path: &Path) -> Result<Option<Vec<String>>, String> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    let Some(arr) = val.as_array() else {
        return Err(format!("Repo policy {} '{}' must be a list of non-empty strings.", path.display(), key));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(format!("Repo policy {} '{}' must be a list of non-empty strings.", path.display(), key));
        };
        if s.trim().is_empty() {
            return Err(format!("Repo policy {} '{}' must be a list of non-empty strings.", path.display(), key));
        }
        out.push(s.to_string());
    }
    Ok(Some(out))
}

pub fn discover_repo_policy_files(repo_path: &Path) -> Vec<PathBuf> {
    let Ok(mut cur) = fs::canonicalize(repo_path) else {
        return Vec::new();
    };
    if cur.is_file() {
        if let Some(p) = cur.parent() {
            cur = p.to_path_buf();
        }
    }
    let home = BaseDirs::new()
        .and_then(|b| fs::canonicalize(b.home_dir()).ok())
        .unwrap_or_else(|| PathBuf::from("/"));

    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let mut git_root: Option<PathBuf> = None;

    let mut cursor: Option<&Path> = Some(&cur);
    while let Some(folder) = cursor {
        let cand = folder.join(".jevpolicy.json");
        if fs::symlink_metadata(&cand).is_ok() {
            let key = cand.to_string_lossy().into_owned();
            if seen.insert(key) {
                found.push(cand);
            }
        }
        if folder.join(".git").exists() {
            git_root = Some(folder.to_path_buf());
            break;
        }
        if folder == home || folder.parent().is_none() {
            break;
        }
        cursor = folder.parent();
    }

    if let Some(gr) = git_root {
        if let Some(cdir) = resolve_git_common_dir(&gr) {
            let common_cand = cdir.join("jevpolicy.json");
            if fs::symlink_metadata(&common_cand).is_ok() {
                let key = common_cand.to_string_lossy().into_owned();
                if seen.insert(key) {
                    found.push(common_cand);
                }
            }
        }
    }

    found
}

/// Enforce Round-2 outbound policy matrix (most restrictive wins; fail-closed on missing/invalid).
pub fn evaluate_outbound_policy(
    repo_paths: Option<&[PathBuf]>,
    data_classes: Option<&[String]>,
    require_repo_identity: bool,
    offline_flag: bool,
) -> Result<PolicyEvaluation, PolicyError> {
    let paths = ResolvedPaths::resolve(None);
    evaluate_outbound_policy_with_policy_file(
        &paths.policy_file,
        repo_paths,
        data_classes,
        require_repo_identity,
        offline_flag,
    )
}

/// Machine-level outbound authority shared by every provider request, evaluated before any
/// credential is loaded: `--offline`, the shared runtime-mode restriction, and the machine policy
/// (missing, invalid or `network_ceiling=offline` all block). Repository policy and data classes are
/// evaluated on top of this by `evaluate_outbound_policy_with_policy_file` for operations that send
/// repository-derived data.
pub fn evaluate_machine_outbound_policy(policy_file: &Path, offline_flag: bool) -> Result<MachinePolicy, PolicyError> {
    if offline_flag {
        return Err(PolicyError::Blocked(
            "Outbound blocked: --offline flag enforces zero-network mode.".to_string(),
        ));
    }
    match resolve_runtime_mode(policy_file).restriction {
        Some(RuntimeRestriction { status: RuntimeModeStatus::Invalid(err), .. }) => {
            return Err(PolicyError::Blocked(format!("Outbound blocked: invalid runtime mode file: {err}")))
        }
        Some(_) => {
            return Err(PolicyError::Blocked(
                "Outbound blocked: configured runtime mode is offline (`priornoesis mode online` enables optional online enrichment; policy restrictions still apply).".to_string(),
            ))
        }
        None => {}
    }

    let m_cfg = match load_machine_policy_strict(policy_file) {
        PolicyLoadStatus::Invalid(err) => return Err(PolicyError::Blocked(format!("Outbound blocked: {err}"))),
        PolicyLoadStatus::Missing => {
            return Err(PolicyError::Blocked(
                "Outbound data policy not configured (R2-06). Run `priornoesis policy set --default online|offline` before sending project data."
                    .to_string(),
            ))
        }
        PolicyLoadStatus::Valid(cfg) => cfg,
    };

    if m_cfg.network_ceiling == "offline" {
        return Err(PolicyError::Blocked(
            "Outbound blocked: machine policy enforces `network_ceiling=offline`.".to_string(),
        ));
    }
    Ok(m_cfg)
}

/// Enforce Round-2 outbound policy matrix against an explicit machine policy file path.
pub fn evaluate_outbound_policy_with_policy_file(
    policy_file: &Path,
    repo_paths: Option<&[PathBuf]>,
    data_classes: Option<&[String]>,
    require_repo_identity: bool,
    offline_flag: bool,
) -> Result<PolicyEvaluation, PolicyError> {
    let m_cfg = evaluate_machine_outbound_policy(policy_file, offline_flag)?;

    let mut targets = Vec::new();
    match repo_paths {
        Some(rps) if !rps.is_empty() => {
            for rp in rps {
                let p = fs::canonicalize(rp).map_err(|e| {
                    PolicyError::Blocked(format!("Outbound blocked: invalid repository path ({e})."))
                })?;
                if require_repo_identity && !p.exists() {
                    return Err(PolicyError::Blocked(format!(
                        "Outbound blocked: repository identity could not be verified ({}).",
                        p.display()
                    )));
                }
                targets.push(p);
            }
        }
        _ => {
            if require_repo_identity {
                return Err(PolicyError::Blocked(
                    "Outbound blocked: repository identity required but missing.".to_string(),
                ));
            }
            let cwd = std::env::current_dir()
                .and_then(fs::canonicalize)
                .map_err(|e| PolicyError::Blocked(format!("Outbound blocked: cwd unavailable ({e}).")))?;
            targets.push(cwd);
        }
    }

    let explicit_classes: Vec<String> = data_classes
        .unwrap_or(&[])
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let has_explicit_classes = !explicit_classes.is_empty();
    let classes = if has_explicit_classes {
        explicit_classes
    } else {
        vec!["general_payload".to_string()]
    };

    let mut scope_material = vec![
        m_cfg.default_unconfigured_repo.clone(),
        m_cfg.network_ceiling.clone(),
        m_cfg.allow_repo_exceptions.to_string(),
    ];

    for tpath in &targets {
        let rfiles = discover_repo_policy_files(tpath);
        if rfiles.is_empty() {
            if m_cfg.default_unconfigured_repo == "offline" {
                let name = tpath.file_name().and_then(|n| n.to_str()).unwrap_or("repo");
                return Err(PolicyError::Blocked(format!(
                    "Outbound blocked for unconfigured repo ({name}): machine default_unconfigured_repo=offline."
                )));
            }
            continue;
        }

        let mut saw_outbound_grant = false;
        for rf in rfiles {
            let rf_name = rf.file_name().and_then(|n| n.to_str()).unwrap_or(".jevpolicy.json");
            let r_cfg = match load_repo_policy_strict(&rf) {
                PolicyLoadStatus::Invalid(err) => return Err(PolicyError::Blocked(format!("Outbound blocked: {err}"))),
                PolicyLoadStatus::Missing => continue,
                PolicyLoadStatus::Valid(c) => c,
            };
            scope_material.push(format!("{}:{}", rf.display(), r_cfg.network));
            match r_cfg.network.as_str() {
                "offline" => {
                    return Err(PolicyError::Blocked(format!(
                        "Outbound blocked by repo policy ({rf_name}: network=offline)."
                    )))
                }
                "restricted" => {
                    if !has_explicit_classes {
                        return Err(PolicyError::Blocked(format!(
                            "Outbound blocked by repo policy ({rf_name}: network=restricted requires explicit data_classes)."
                        )));
                    }
                    let deny_set: HashSet<&str> = r_cfg
                        .deny
                        .as_deref()
                        .unwrap_or(&[])
                        .iter()
                        .map(|s| s.as_str())
                        .collect();
                    let allow_set: Option<HashSet<&str>> = r_cfg
                        .allow
                        .as_ref()
                        .map(|v| v.iter().map(|s| s.as_str()).collect());
                    for cls in &classes {
                        if deny_set.contains(cls.as_str()) {
                            return Err(PolicyError::Blocked(format!(
                                "Outbound blocked by repo policy ({rf_name}: data class '{cls}' denied)."
                            )));
                        }
                        if let Some(ref allow) = allow_set {
                            if !allow.contains(cls.as_str()) {
                                return Err(PolicyError::Blocked(format!(
                                    "Outbound blocked by repo policy ({rf_name}: data class '{cls}' not in allowlist)."
                                )));
                            }
                        }
                    }
                    saw_outbound_grant = true;
                }
                "online" => {
                    saw_outbound_grant = true;
                }
                _ => {}
            }
        }

        if saw_outbound_grant && m_cfg.default_unconfigured_repo == "offline" && !m_cfg.allow_repo_exceptions {
            return Err(PolicyError::Blocked(
                "Outbound blocked: machine policy forbids repository-level online/restricted exceptions."
                    .to_string(),
            ));
        }
    }

    scope_material.extend(classes.iter().cloned());
    let mut hasher = Sha256::new();
    for item in &scope_material {
        hasher.update(item.as_bytes());
        hasher.update(b"|");
    }
    let scope_hash = hex::encode(&hasher.finalize()[..8]);

    Ok(PolicyEvaluation {
        allowed: true,
        machine_policy: m_cfg,
        targets: targets.into_iter().map(|p| p.to_string_lossy().into_owned()).collect(),
        data_classes: classes,
        policy_scope_hash: scope_hash,
    })
}

pub fn write_machine_policy(
    default_unconfigured_repo: &str,
    network_ceiling: &str,
    allow_repo_exceptions: bool,
    policy_file: Option<&Path>,
) -> Result<PathBuf, crate::paths::PathError> {
    let target = policy_file
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| ResolvedPaths::resolve(None).policy_file);
    let doc = json!({
        "version": 1,
        "default_unconfigured_repo": default_unconfigured_repo,
        "network_ceiling": network_ceiling,
        "allow_repo_exceptions": allow_repo_exceptions,
        "updated_at": now_unix_secs(),
    });
    let bytes = serde_json::to_vec_pretty(&doc).unwrap_or_default();
    let mut out = bytes;
    out.push(b'\n');
    write_private_atomic(&target, &out)?;
    Ok(target)
}

/// File name of the persistent runtime-mode preference inside the config directory.
pub const RUNTIME_MODE_FILE: &str = "runtime_mode.json";

/// Configured runtime-mode preference. It can only narrow outbound authorization: `Online`
/// never overrides machine or repository policy; `Offline` blocks every outbound request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeModeStatus {
    /// No preference recorded (installations created before 2.0.0-alpha.2): policy alone decides.
    Unset,
    Online,
    Offline,
    /// Unreadable or malformed preference: treated as offline (fail closed).
    Invalid(String),
}

impl RuntimeModeStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unset => "unset",
            Self::Online => "online",
            Self::Offline => "offline",
            Self::Invalid(_) => "invalid",
        }
    }
}

pub fn load_runtime_mode(config_dir: &Path) -> RuntimeModeStatus {
    let path = config_dir.join(RUNTIME_MODE_FILE);
    let raw = match std::fs::read_to_string(&path) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return RuntimeModeStatus::Unset,
        Err(e) => return RuntimeModeStatus::Invalid(format!("unreadable {}: {e}", path.display())),
    };
    let v: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => return RuntimeModeStatus::Invalid(format!("malformed {}: {e}", path.display())),
    };
    match v.get("mode").and_then(|m| m.as_str()) {
        Some("online") => RuntimeModeStatus::Online,
        Some("offline") => RuntimeModeStatus::Offline,
        other => RuntimeModeStatus::Invalid(format!("unsupported mode {other:?} in {}", path.display())),
    }
}

/// An applicable runtime-mode restriction: an `offline` or malformed `runtime_mode.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeRestriction {
    pub status: RuntimeModeStatus,
    pub dir: PathBuf,
    /// `true` when found beside a relocated policy file rather than in the resolved config dir.
    pub policy_adjacent: bool,
}

/// Authoritative runtime-mode resolution shared by outbound policy evaluation, `mode status` and
/// the automatic update notice. The configured mode is the preference in the resolved config
/// directory. A restriction applies if either that directory or the directory of the effective
/// policy file holds an `offline` or malformed preference (config dir checked first), so a relocated
/// `PRIORNOESIS_POLICY_FILE`/`JEV_POLICY_FILE` can neither bypass nor be bypassed. Never writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeModeResolution {
    pub configured: RuntimeModeStatus,
    pub restriction: Option<RuntimeRestriction>,
}

pub fn resolve_runtime_mode(policy_file: &Path) -> RuntimeModeResolution {
    let cfg = ResolvedPaths::resolve(None).config_dir;
    let configured = load_runtime_mode(&cfg);
    let mut dirs: Vec<(PathBuf, bool)> = vec![(cfg.clone(), false)];
    if let Some(dir) = policy_file.parent() {
        if dir != cfg.as_path() {
            dirs.push((dir.to_path_buf(), true));
        }
    }
    let restriction = dirs.into_iter().find_map(|(dir, adjacent)| {
        let st = if adjacent { load_runtime_mode(&dir) } else { configured.clone() };
        matches!(st, RuntimeModeStatus::Offline | RuntimeModeStatus::Invalid(_)).then_some(RuntimeRestriction { status: st, dir, policy_adjacent: adjacent })
    });
    RuntimeModeResolution { configured, restriction }
}

/// Persist the runtime-mode preference (private atomic write). Never touches `policy.json`.
pub fn write_runtime_mode(config_dir: &Path, online: bool) -> Result<PathBuf, crate::paths::PathError> {
    let target = config_dir.join(RUNTIME_MODE_FILE);
    let doc = json!({"version": 1, "mode": if online { "online" } else { "offline" }, "updated_at": now_unix_secs()});
    let mut out = serde_json::to_vec_pretty(&doc).unwrap_or_default();
    out.push(b'\n');
    write_private_atomic(&target, &out)?;
    Ok(target)
}
