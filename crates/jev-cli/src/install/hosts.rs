use crate::install::assets::{BinaryIdentity, RULE_BLOCK_END, RULE_BLOCK_START};
use crate::install::manifest::OwnedHookRecord;
use jev_core::paths::sha256_hex;
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookFlavor {
    Antigravity,
    Claude,
    Codex,
    DevinGlobal,
    DevinProjectV1,
}

impl HookFlavor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::DevinGlobal => "devin_global",
            Self::DevinProjectV1 => "devin_hooks_v1",
        }
    }

    pub fn events(self) -> &'static [&'static str] {
        match self {
            Self::Antigravity => &["SessionStart", "PreInvocation", "PostToolUse"],
            Self::Claude => &["SessionStart", "UserPromptSubmit", "PostToolUse", "PreCompact"],
            Self::Codex => &[
                "SessionStart",
                "UserPromptSubmit",
                "PostToolUse",
                "PreCompact",
                "PostCompact",
            ],
            Self::DevinGlobal | Self::DevinProjectV1 => &[
                "SessionStart",
                "UserPromptSubmit",
                "PostToolUse",
                "PostCompaction",
            ],
        }
    }
}

pub fn global_hook_targets(home: &Path) -> Vec<(PathBuf, HookFlavor, u32)> {
    vec![
        (
            home.join(".gemini").join("config").join("hooks.json"),
            HookFlavor::Antigravity,
            0o600,
        ),
        (
            home.join(".config").join("devin").join("config.json"),
            HookFlavor::DevinGlobal,
            0o600,
        ),
        (
            home.join(".claude").join("settings.json"),
            HookFlavor::Claude,
            0o644,
        ),
        (
            home.join(".codex").join("hooks.json"),
            HookFlavor::Codex,
            0o644,
        ),
    ]
}

pub fn project_hook_targets(proj: &Path) -> Vec<(PathBuf, HookFlavor, u32)> {
    vec![
        (
            proj.join(".agents").join("hooks.json"),
            HookFlavor::Antigravity,
            0o600,
        ),
        (
            proj.join(".devin").join("hooks.v1.json"),
            HookFlavor::DevinProjectV1,
            0o644,
        ),
        (
            proj.join(".claude").join("settings.local.json"),
            HookFlavor::Claude,
            0o644,
        ),
        (
            proj.join(".codex").join("hooks.json"),
            HookFlavor::Codex,
            0o644,
        ),
    ]
}

pub fn global_rule_targets(home: &Path) -> Vec<PathBuf> {
    vec![
        home.join(".gemini").join("config").join("GEMINI.md"),
        home.join(".claude").join("CLAUDE.md"),
        home.join(".codex").join("AGENTS.md"),
        home.join(".config").join("devin").join("AGENTS.md"),
    ]
}

pub fn global_rule_uninstall_extra_targets(home: &Path) -> Vec<PathBuf> {
    vec![home.join(".gemini").join("GEMINI.md")]
}

/// Extract first shell token (argv[0]) and trailing rest from a command string.
fn split_first_cmd_token(cmd: &str) -> Option<(String, &str)> {
    let s = cmd.trim_start();
    if s.is_empty() {
        return None;
    }
    let mut chars = s.char_indices().peekable();
    let mut tok = String::new();
    match chars.peek().copied() {
        Some((_, '\'')) => {
            chars.next();
            while let Some((idx, ch)) = chars.next() {
                if ch == '\'' {
                    if s[idx + 1..].starts_with("\\''") {
                        tok.push('\'');
                        chars.next();
                        chars.next();
                        chars.next();
                        continue;
                    }
                    return Some((tok, s[idx + 1..].trim_start()));
                }
                tok.push(ch);
            }
            None
        }
        Some((_, '"')) => {
            chars.next();
            for (idx, ch) in chars.by_ref() {
                if ch == '"' {
                    return Some((tok, s[idx + 1..].trim_start()));
                }
                tok.push(ch);
            }
            None
        }
        _ => {
            let mut end = s.len();
            for (idx, ch) in chars {
                if ch.is_whitespace() {
                    end = idx;
                    break;
                }
                tok.push(ch);
            }
            Some((tok, s[end..].trim_start()))
        }
    }
}

/// Match ONLY hook commands owned by JEV of the exact same binary identity (or recorded in manifest).
pub fn is_our_native_hook_cmd(
    cmd: &str,
    identity: BinaryIdentity,
    manifest_cmds: &[String],
) -> bool {
    let trimmed = cmd.trim();
    if manifest_cmds.iter().any(|c| c.trim() == trimmed) {
        return true;
    }
    let Some((argv0, rest)) = split_first_cmd_token(trimmed) else {
        return false;
    };
    if rest != "hook" {
        return false;
    }
    let base = Path::new(&argv0)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    match identity {
        BinaryIdentity::Jev => base == "jev" || base == "jev.exe",
        BinaryIdentity::JevOffline => base == "jev-offline" || base == "jev-offline.exe",
    }
}

fn read_existing_regular_text(path: &Path) -> Result<Option<(String, Option<u32>)>, String> {
    match fs::symlink_metadata(path) {
        Ok(md) => {
            if md.file_type().is_symlink() || md.is_dir() {
                return Err(format!(
                    "Refusing to read/write symlink or directory at '{}'",
                    path.display()
                ));
            }
            let raw = fs::read_to_string(path)
                .map_err(|e| format!("Failed reading '{}': {e}", path.display()))?;
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                Some(md.permissions().mode() & 0o777)
            };
            #[cfg(not(unix))]
            let mode = None;
            Ok(Some((raw, mode)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("Failed inspecting '{}': {e}", path.display())),
    }
}

pub struct PlannedHookMutation {
    pub config_path: PathBuf,
    pub original_bytes: Option<Vec<u8>>,
    pub new_bytes: Option<Vec<u8>>,
    pub delete_if_empty: bool,
    pub mode: u32,
    pub record: OwnedHookRecord,
}

pub fn plan_hook_upsert(
    path: &Path,
    flavor: HookFlavor,
    default_mode: u32,
    hook_cmd: &str,
    identity: BinaryIdentity,
    manifest_cmds: &[String],
) -> Result<PlannedHookMutation, String> {
    let existing_opt = read_existing_regular_text(path)?;
    let (original_bytes, mut root, mode) = match existing_opt {
        Some((raw, m)) => {
            let val: Value = serde_json::from_str(&raw).map_err(|e| {
                format!(
                    "MALFORMED_HOST_CONFIG: Invalid JSON in '{}': {e}",
                    path.display()
                )
            })?;
            let map = val.as_object().cloned().ok_or_else(|| {
                format!(
                    "MALFORMED_HOST_CONFIG: Root value in '{}' must be a JSON object",
                    path.display()
                )
            })?;
            (Some(raw.into_bytes()), map, m.unwrap_or(default_mode))
        }
        None => (None, Map::new(), default_mode),
    };

    if flavor == HookFlavor::Antigravity {
        if let Some(existing_grp) = root.get("jev_anchor") {
            let grp_obj = existing_grp.as_object().ok_or_else(|| {
                format!(
                    "MALFORMED_HOST_CONFIG: 'jev_anchor' in '{}' must be a JSON object",
                    path.display()
                )
            })?;
            for (k, v) in grp_obj {
                let arr = v.as_array().ok_or_else(|| {
                    format!(
                        "MALFORMED_HOST_CONFIG: 'jev_anchor.{k}' in '{}' must be an array",
                        path.display()
                    )
                })?;
                for entry in arr {
                    if let Some(c) = entry.get("command").and_then(Value::as_str) {
                        if !is_our_native_hook_cmd(c, identity, manifest_cmds) {
                            return Err(format!(
                                "AMBIGUOUS_HOST_CONFIG: Existing 'jev_anchor.{k}' in '{}' contains foreign command '{c}'",
                                path.display()
                            ));
                        }
                    }
                    if let Some(inner) = entry.get("hooks").and_then(Value::as_array) {
                        for h in inner {
                            if let Some(c) = h.get("command").and_then(Value::as_str) {
                                if !is_our_native_hook_cmd(c, identity, manifest_cmds) {
                                    return Err(format!(
                                        "AMBIGUOUS_HOST_CONFIG: Existing 'jev_anchor.{k}' in '{}' contains foreign command '{c}'",
                                        path.display()
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
        root.insert(
            "jev_anchor".to_string(),
            json!({
                "SessionStart": [{"type": "command", "command": hook_cmd, "timeout": 5}],
                "PreInvocation": [{"type": "command", "command": hook_cmd, "timeout": 5}],
                "PostToolUse": [{
                    "matcher": "*",
                    "hooks": [{"type": "command", "command": hook_cmd, "timeout": 5}]
                }]
            }),
        );
    } else {
        let hooks_map: &mut Map<String, Value> = if flavor == HookFlavor::DevinProjectV1 {
            &mut root
        } else {
            let entry = root
                .entry("hooks".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            entry.as_object_mut().ok_or_else(|| {
                format!(
                    "MALFORMED_HOST_CONFIG: 'hooks' field in '{}' must be a JSON object",
                    path.display()
                )
            })?
        };

        for ev in flavor.events() {
            let cur_arr = match hooks_map.get(*ev) {
                Some(v) => v.as_array().cloned().ok_or_else(|| {
                    format!(
                        "MALFORMED_HOST_CONFIG: Event '{ev}' in '{}' must be a JSON array",
                        path.display()
                    )
                })?,
                None => Vec::new(),
            };
            let mut cleaned = strip_our_hook_entries(cur_arr, identity, manifest_cmds);
            cleaned.push(json!({
                "matcher": "",
                "hooks": [{"type": "command", "command": hook_cmd, "timeout": 5}],
            }));
            hooks_map.insert((*ev).to_string(), Value::Array(cleaned));
        }
    }

    let mut rendered = serde_json::to_vec_pretty(&Value::Object(root))
        .map_err(|e| format!("Failed serializing '{}': {e}", path.display()))?;
    rendered.push(b'\n');

    let changed = original_bytes.as_deref() != Some(rendered.as_slice());
    Ok(PlannedHookMutation {
        config_path: path.to_path_buf(),
        original_bytes,
        new_bytes: changed.then_some(rendered),
        delete_if_empty: false,
        mode,
        record: OwnedHookRecord {
            config_path: path.to_string_lossy().into_owned(),
            flavor: flavor.as_str().to_string(),
            command: hook_cmd.to_string(),
            events: flavor.events().iter().map(|s| (*s).to_string()).collect(),
        },
    })
}

fn strip_our_hook_entries(
    entries: Vec<Value>,
    identity: BinaryIdentity,
    manifest_cmds: &[String],
) -> Vec<Value> {
    let mut out = Vec::new();
    for item in entries {
        let Some(mut obj) = item.as_object().cloned() else {
            out.push(item);
            continue;
        };
        if let Some(inner) = obj.get("hooks").and_then(Value::as_array) {
            let kept: Vec<Value> = inner
                .iter()
                .filter(|h| {
                    let is_ours = h
                        .get("command")
                        .and_then(Value::as_str)
                        .is_some_and(|c| is_our_native_hook_cmd(c, identity, manifest_cmds));
                    !is_ours
                })
                .cloned()
                .collect();
            if !kept.is_empty() {
                obj.insert("hooks".to_string(), Value::Array(kept));
                out.push(Value::Object(obj));
            }
        } else {
            out.push(Value::Object(obj));
        }
    }
    out
}

pub fn plan_hook_remove(
    path: &Path,
    flavor: HookFlavor,
    identity: BinaryIdentity,
    manifest_cmds: &[String],
) -> Result<Option<PlannedHookMutation>, String> {
    let Some((raw, mode_opt)) = read_existing_regular_text(path)? else {
        return Ok(None);
    };
    let val: Value = serde_json::from_str(&raw).map_err(|e| {
        format!(
            "MALFORMED_HOST_CONFIG: Invalid JSON in '{}': {e}",
            path.display()
        )
    })?;
    let mut root = val.as_object().cloned().ok_or_else(|| {
        format!(
            "MALFORMED_HOST_CONFIG: Root value in '{}' must be a JSON object",
            path.display()
        )
    })?;
    let original_bytes = raw.into_bytes();
    let mode = mode_opt.unwrap_or(0o644);
    let mut changed = false;

    if flavor == HookFlavor::Antigravity {
        if let Some(grp_val) = root.get("jev_anchor") {
            let grp_obj = grp_val.as_object().ok_or_else(|| {
                format!(
                    "MALFORMED_HOST_CONFIG: 'jev_anchor' in '{}' must be an object",
                    path.display()
                )
            })?;
            let mut has_foreign = false;
            for v in grp_obj.values() {
                if let Some(arr) = v.as_array() {
                    for entry in arr {
                        if let Some(c) = entry.get("command").and_then(Value::as_str) {
                            if !is_our_native_hook_cmd(c, identity, manifest_cmds) {
                                has_foreign = true;
                            }
                        }
                        if let Some(inner) = entry.get("hooks").and_then(Value::as_array) {
                            for h in inner {
                                if let Some(c) = h.get("command").and_then(Value::as_str) {
                                    if !is_our_native_hook_cmd(c, identity, manifest_cmds) {
                                        has_foreign = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if has_foreign {
                return Err(format!(
                    "AMBIGUOUS_HOST_CONFIG: 'jev_anchor' in '{}' contains non-managed commands; refusing uninstall mutation.",
                    path.display()
                ));
            }
            root.remove("jev_anchor");
            changed = true;
        }
    } else {
        let hooks_opt = if flavor == HookFlavor::DevinProjectV1 {
            Some(&mut root)
        } else {
            match root.get_mut("hooks") {
                Some(v) => Some(v.as_object_mut().ok_or_else(|| {
                    format!(
                        "MALFORMED_HOST_CONFIG: 'hooks' in '{}' must be an object",
                        path.display()
                    )
                })?),
                None => None,
            }
        };
        if let Some(hooks_obj) = hooks_opt {
            let keys: Vec<String> = hooks_obj.keys().cloned().collect();
            for ev in keys {
                let Some(arr) = hooks_obj.get(&ev).and_then(Value::as_array).cloned() else {
                    continue;
                };
                let prev_len = serde_json::to_string(&arr).unwrap_or_default();
                let kept = strip_our_hook_entries(arr, identity, manifest_cmds);
                let after_len = serde_json::to_string(&kept).unwrap_or_default();
                if prev_len != after_len {
                    changed = true;
                    if kept.is_empty() {
                        hooks_obj.remove(&ev);
                    } else {
                        hooks_obj.insert(ev, Value::Array(kept));
                    }
                }
            }
            if flavor != HookFlavor::DevinProjectV1
                && root
                    .get("hooks")
                    .and_then(Value::as_object)
                    .is_some_and(|m| m.is_empty())
            {
                root.remove("hooks");
                changed = true;
            }
        }
    }

    if !changed {
        return Ok(None);
    }

    let delete_if_empty = root.is_empty();
    let new_bytes = if delete_if_empty {
        None
    } else {
        let mut buf = serde_json::to_vec_pretty(&Value::Object(root))
            .map_err(|e| format!("Failed serializing '{}': {e}", path.display()))?;
        buf.push(b'\n');
        Some(buf)
    };

    Ok(Some(PlannedHookMutation {
        config_path: path.to_path_buf(),
        original_bytes: Some(original_bytes),
        new_bytes,
        delete_if_empty,
        mode,
        record: OwnedHookRecord {
            config_path: path.to_string_lossy().into_owned(),
            flavor: flavor.as_str().to_string(),
            command: String::new(),
            events: Vec::new(),
        },
    }))
}

pub enum RuleBlockPlan {
    Write {
        path: PathBuf,
        original_bytes: Option<Vec<u8>>,
        new_bytes: Option<Vec<u8>>,
        delete_if_empty: bool,
        mode: u32,
        block_sha256: String,
    },
    Skip {
        path: PathBuf,
        reason: String,
    },
}

fn find_unique_rule_block(text: &str, path: &Path) -> Result<Option<(usize, usize)>, String> {
    let starts: Vec<usize> = text.match_indices(RULE_BLOCK_START).map(|(i, _)| i).collect();
    let ends: Vec<usize> = text.match_indices(RULE_BLOCK_END).map(|(i, _)| i).collect();
    match (starts.len(), ends.len()) {
        (0, 0) => Ok(None),
        (1, 1) if ends[0] > starts[0] => Ok(Some((starts[0], ends[0] + RULE_BLOCK_END.len()))),
        _ => Err(format!(
            "AMBIGUOUS_HOST_CONFIG: Malformed or duplicated JEV rule markers in '{}'",
            path.display()
        )),
    }
}

pub fn plan_rule_block_upsert(
    path: &Path,
    new_block: &str,
    expected_manifest_sha: Option<&str>,
) -> Result<RuleBlockPlan, String> {
    let existing_opt = read_existing_regular_text(path)?;
    let block_sha256 = sha256_hex(new_block.as_bytes());
    let (original_bytes, existing_text, mode) = match existing_opt {
        Some((raw, m)) => {
            let b = raw.as_bytes().to_vec();
            (Some(b), raw, m.unwrap_or(0o644))
        }
        None => (None, String::new(), 0o644),
    };

    if let Some((s, e)) = find_unique_rule_block(&existing_text, path)? {
        let cur_block = &existing_text[s..e];
        let cur_sha = sha256_hex(cur_block.as_bytes());
        match expected_manifest_sha {
            Some(exp) if exp == cur_sha => {}
            Some(_) => {
                return Ok(RuleBlockPlan::Skip {
                    path: path.to_path_buf(),
                    reason: "modified_managed_preserved".to_string(),
                });
            }
            None => {
                return Ok(RuleBlockPlan::Skip {
                    path: path.to_path_buf(),
                    reason: "unverified_marker_preserved".to_string(),
                });
            }
        }
        let mut updated = String::with_capacity(existing_text.len() + new_block.len());
        updated.push_str(&existing_text[..s]);
        updated.push_str(new_block);
        updated.push_str(&existing_text[e..]);
        let new_bytes = updated.into_bytes();
        let changed = original_bytes.as_deref() != Some(new_bytes.as_slice());
        return Ok(RuleBlockPlan::Write {
            path: path.to_path_buf(),
            original_bytes,
            new_bytes: changed.then_some(new_bytes),
            delete_if_empty: false,
            mode,
            block_sha256,
        });
    }

    let updated = if existing_text.trim().is_empty() {
        format!("{new_block}\n")
    } else {
        format!("{}\n\n{new_block}\n", existing_text.trim_end_matches('\n'))
    };
    let new_bytes = updated.into_bytes();
    let changed = original_bytes.as_deref() != Some(new_bytes.as_slice());
    Ok(RuleBlockPlan::Write {
        path: path.to_path_buf(),
        original_bytes,
        new_bytes: changed.then_some(new_bytes),
        delete_if_empty: false,
        mode,
        block_sha256,
    })
}

pub fn plan_rule_block_remove(
    path: &Path,
    expected_manifest_sha: Option<&str>,
) -> Result<Option<RuleBlockPlan>, String> {
    let Some((existing_text, mode_opt)) = read_existing_regular_text(path)? else {
        return Ok(None);
    };
    let Some((s, e)) = find_unique_rule_block(&existing_text, path)? else {
        return Ok(None);
    };
    let cur_sha = sha256_hex(&existing_text.as_bytes()[s..e]);
    match expected_manifest_sha {
        Some(exp) if exp == cur_sha => {}
        Some(_) => {
            return Ok(Some(RuleBlockPlan::Skip {
                path: path.to_path_buf(),
                reason: "modified_managed_preserved".to_string(),
            }));
        }
        None => {
            return Ok(Some(RuleBlockPlan::Skip {
                path: path.to_path_buf(),
                reason: "unverified_marker_preserved".to_string(),
            }));
        }
    }

    let before = existing_text[..s].trim_end_matches('\n');
    let after = existing_text[e..].trim_start_matches('\n');
    let cleaned = match (before.trim().is_empty(), after.trim().is_empty()) {
        (true, true) => String::new(),
        (false, true) => format!("{before}\n"),
        (true, false) => format!("{after}\n"),
        (false, false) => format!("{before}\n\n{after}\n"),
    };
    let delete_if_empty = cleaned.is_empty();
    let orig_bytes = existing_text.into_bytes();
    Ok(Some(RuleBlockPlan::Write {
        path: path.to_path_buf(),
        original_bytes: Some(orig_bytes),
        new_bytes: (!delete_if_empty).then_some(cleaned.into_bytes()),
        delete_if_empty,
        mode: mode_opt.unwrap_or(0o644),
        block_sha256: String::new(),
    }))
}
