use crate::install::assets::{RULE_BLOCK_END, RULE_BLOCK_START};
use crate::install::manifest::OwnedHookRecord;
use priornoesis_core::paths::sha256_hex;
use serde_json::{json, Map, Value};
use std::collections::HashSet;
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

    pub fn platform_arg(self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::DevinGlobal | Self::DevinProjectV1 => "devin",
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

fn expected_inner_hook(cmd: &str) -> Value {
    json!({"type": "command", "command": cmd, "timeout": 5})
}

fn expected_hook_block(cmd: &str) -> Value {
    json!({
        "matcher": "",
        "hooks": [expected_inner_hook(cmd)],
    })
}

fn expected_antigravity_jev_anchor(cmd: &str) -> Value {
    json!({
        "SessionStart": [{"type": "command", "command": cmd, "timeout": 5}],
        "PreInvocation": [{"type": "command", "command": cmd, "timeout": 5}],
        "PostToolUse": [{
            "matcher": "*",
            "hooks": [{"type": "command", "command": cmd, "timeout": 5}]
        }]
    })
}

fn entry_mentions_command(item: &Value, target_cmd: &str) -> bool {
    let want = target_cmd.trim();
    if item
        .get("command")
        .and_then(Value::as_str)
        .is_some_and(|c| c.trim() == want)
    {
        return true;
    }
    item.get("hooks")
        .and_then(Value::as_array)
        .is_some_and(|inner| {
            inner.iter().any(|h| {
                h.get("command")
                    .and_then(Value::as_str)
                    .is_some_and(|c| c.trim() == want)
            })
        })
}

fn array_mentions_command(entries: &[Value], target_cmd: &str) -> bool {
    entries.iter().any(|item| entry_mentions_command(item, target_cmd))
}

/// Checks JSON strictly for duplicate object keys at any nesting level so ambiguous configs fail closed.
pub(super) fn ensure_no_duplicate_json_keys(raw: &str, path: &Path) -> Result<(), String> {
    struct Scanner<'a> {
        src: &'a str,
        bytes: &'a [u8],
        pos: usize,
        path: &'a Path,
    }

    impl<'a> Scanner<'a> {
        fn skip_ws(&mut self) {
            while self.pos < self.bytes.len()
                && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
            {
                self.pos += 1;
            }
        }

        fn parse_string(&mut self) -> Result<String, String> {
            let start = self.pos;
            if self.bytes.get(self.pos) != Some(&b'"') {
                return Err(format!(
                    "MALFORMED_HOST_CONFIG: Expected JSON string in '{}'",
                    self.path.display()
                ));
            }
            self.pos += 1;
            while self.pos < self.bytes.len() {
                match self.bytes[self.pos] {
                    b'\\' => {
                        self.pos += 2;
                    }
                    b'"' => {
                        self.pos += 1;
                        return serde_json::from_str::<String>(&self.src[start..self.pos]).map_err(
                            |e| {
                                format!(
                                    "MALFORMED_HOST_CONFIG: Invalid JSON string in '{}': {e}",
                                    self.path.display()
                                )
                            },
                        );
                    }
                    _ => self.pos += 1,
                }
            }
            Err(format!(
                "MALFORMED_HOST_CONFIG: Unterminated JSON string in '{}'",
                self.path.display()
            ))
        }

        fn scan_value(&mut self) -> Result<(), String> {
            self.skip_ws();
            let Some(&b) = self.bytes.get(self.pos) else {
                return Err(format!(
                    "MALFORMED_HOST_CONFIG: Unexpected end of JSON in '{}'",
                    self.path.display()
                ));
            };
            match b {
                b'{' => self.scan_object(),
                b'[' => self.scan_array(),
                b'"' => {
                    let _ = self.parse_string()?;
                    Ok(())
                }
                _ => {
                    while self.pos < self.bytes.len()
                        && !matches!(
                            self.bytes[self.pos],
                            b' ' | b'\t' | b'\r' | b'\n' | b',' | b']' | b'}'
                        )
                    {
                        self.pos += 1;
                    }
                    Ok(())
                }
            }
        }

        fn scan_array(&mut self) -> Result<(), String> {
            self.pos += 1;
            self.skip_ws();
            if self.bytes.get(self.pos) == Some(&b']') {
                self.pos += 1;
                return Ok(());
            }
            loop {
                self.scan_value()?;
                self.skip_ws();
                match self.bytes.get(self.pos) {
                    Some(&b',') => self.pos += 1,
                    Some(&b']') => {
                        self.pos += 1;
                        return Ok(());
                    }
                    _ => {
                        return Err(format!(
                            "MALFORMED_HOST_CONFIG: Invalid array syntax in '{}'",
                            self.path.display()
                        ));
                    }
                }
            }
        }

        fn scan_object(&mut self) -> Result<(), String> {
            self.pos += 1;
            self.skip_ws();
            if self.bytes.get(self.pos) == Some(&b'}') {
                self.pos += 1;
                return Ok(());
            }
            let mut seen = HashSet::new();
            loop {
                self.skip_ws();
                let key = self.parse_string()?;
                if !seen.insert(key.clone()) {
                    return Err(format!(
                        "AMBIGUOUS_HOST_CONFIG: Duplicate JSON key '{}' in '{}'",
                        key,
                        self.path.display()
                    ));
                }
                self.skip_ws();
                if self.bytes.get(self.pos) != Some(&b':') {
                    return Err(format!(
                        "MALFORMED_HOST_CONFIG: Expected ':' after object key in '{}'",
                        self.path.display()
                    ));
                }
                self.pos += 1;
                self.scan_value()?;
                self.skip_ws();
                match self.bytes.get(self.pos) {
                    Some(&b',') => self.pos += 1,
                    Some(&b'}') => {
                        self.pos += 1;
                        return Ok(());
                    }
                    _ => {
                        return Err(format!(
                            "MALFORMED_HOST_CONFIG: Invalid object syntax in '{}'",
                            self.path.display()
                        ));
                    }
                }
            }
        }
    }

    let mut scanner = Scanner {
        src: raw,
        bytes: raw.as_bytes(),
        pos: 0,
        path,
    };
    scanner.scan_value()?;
    scanner.skip_ws();
    if scanner.pos != scanner.bytes.len() {
        return Err(format!(
            "MALFORMED_HOST_CONFIG: Trailing content after JSON value in '{}'",
            path.display()
        ));
    }
    Ok(())
}

/// Exact hook-entry ownership check bound to a verified manifest record for `(config_path, flavor, event)`.
pub fn is_manifest_owned_hook_entry(
    entry: &Value,
    owned_hook: Option<&OwnedHookRecord>,
    event: &str,
) -> bool {
    let Some(rec) = owned_hook else {
        return false;
    };
    if !rec.events.iter().any(|e| e == event) {
        return false;
    }
    entry == &expected_inner_hook(&rec.command) || entry == &expected_hook_block(&rec.command)
}

pub(super) fn read_existing_regular_text(
    path: &Path,
) -> Result<Option<(String, Option<u32>)>, String> {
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

#[derive(Debug, Clone)]
pub struct PlannedHookSkipped {
    pub event_or_group: String,
    pub reason: String,
}

pub struct PlannedHookMutation {
    pub config_path: PathBuf,
    pub original_bytes: Option<Vec<u8>>,
    pub new_bytes: Option<Vec<u8>>,
    pub delete_if_empty: bool,
    pub mode: u32,
    pub record: Option<OwnedHookRecord>,
    pub skipped_items: Vec<PlannedHookSkipped>,
}

pub fn plan_hook_upsert(
    path: &Path,
    flavor: HookFlavor,
    default_mode: u32,
    hook_cmd: &str,
    owned_hook: Option<&OwnedHookRecord>,
) -> Result<PlannedHookMutation, String> {
    let existing_opt = read_existing_regular_text(path)?;
    let (original_bytes, mut root, mode) = match existing_opt {
        Some((raw, m)) => {
            ensure_no_duplicate_json_keys(&raw, path)?;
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

    let mut skipped_items = Vec::new();
    let record = if flavor == HookFlavor::Antigravity {
        if let Some(existing_grp) = root.get("jev_anchor") {
            let Some(rec) = owned_hook else {
                return Err(format!(
                    "AMBIGUOUS_HOST_CONFIG: Existing 'jev_anchor' in '{}' has no established manifest ownership; refusing overwrite.",
                    path.display()
                ));
            };
            let has_all_events = flavor
                .events()
                .iter()
                .all(|ev| rec.events.iter().any(|e| e == ev));
            if !has_all_events || existing_grp != &expected_antigravity_jev_anchor(&rec.command) {
                return Err(format!(
                    "AMBIGUOUS_HOST_CONFIG: Existing 'jev_anchor' in '{}' has been modified or differs from manifest-owned entry; refusing overwrite.",
                    path.display()
                ));
            }
        }
        root.insert(
            "jev_anchor".to_string(),
            expected_antigravity_jev_anchor(hook_cmd),
        );
        Some(OwnedHookRecord {
            config_path: path.to_string_lossy().into_owned(),
            flavor: flavor.as_str().to_string(),
            command: hook_cmd.to_string(),
            events: flavor.events().iter().map(|s| (*s).to_string()).collect(),
        })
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

        let mut recorded_events = Vec::new();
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
            let owned_for_event =
                owned_hook.filter(|rec| rec.events.iter().any(|e| e == ev));
            if let Some(rec) = owned_for_event {
                let (mut cleaned, removed_exact) = strip_our_hook_entries(cur_arr, rec, ev);
                if !removed_exact && array_mentions_command(&cleaned, &rec.command) {
                    // Modified managed hook (e.g. edited matcher/timeout/fields): preserve intact without duplicating.
                    skipped_items.push(PlannedHookSkipped {
                        event_or_group: (*ev).to_string(),
                        reason: "modified_managed_preserved".to_string(),
                    });
                    recorded_events.push((*ev).to_string());
                } else if !removed_exact && array_mentions_command(&cleaned, hook_cmd) {
                    skipped_items.push(PlannedHookSkipped {
                        event_or_group: (*ev).to_string(),
                        reason: "unverified_hook_preserved".to_string(),
                    });
                } else {
                    cleaned.push(expected_hook_block(hook_cmd));
                    hooks_map.insert((*ev).to_string(), Value::Array(cleaned));
                    recorded_events.push((*ev).to_string());
                }
            } else if array_mentions_command(&cur_arr, hook_cmd) {
                // Pre-existing identical user hook without manifest ownership: do not adopt or duplicate.
                skipped_items.push(PlannedHookSkipped {
                    event_or_group: (*ev).to_string(),
                    reason: "unverified_hook_preserved".to_string(),
                });
            } else {
                let mut next = cur_arr;
                next.push(expected_hook_block(hook_cmd));
                hooks_map.insert((*ev).to_string(), Value::Array(next));
                recorded_events.push((*ev).to_string());
            }
        }
        if recorded_events.is_empty() {
            if flavor != HookFlavor::DevinProjectV1
                && original_bytes.is_none()
                && root
                    .get("hooks")
                    .and_then(Value::as_object)
                    .is_some_and(|m| m.is_empty())
            {
                root.remove("hooks");
            }
            None
        } else {
            Some(OwnedHookRecord {
                config_path: path.to_string_lossy().into_owned(),
                flavor: flavor.as_str().to_string(),
                command: hook_cmd.to_string(),
                events: recorded_events,
            })
        }
    };

    let mut rendered = serde_json::to_vec_pretty(&Value::Object(root))
        .map_err(|e| format!("Failed serializing '{}': {e}", path.display()))?;
    rendered.push(b'\n');

    let changed = if record.is_none() && original_bytes.is_none() {
        false
    } else {
        original_bytes.as_deref() != Some(rendered.as_slice())
    };
    Ok(PlannedHookMutation {
        config_path: path.to_path_buf(),
        original_bytes,
        new_bytes: changed.then_some(rendered),
        delete_if_empty: false,
        mode,
        record,
        skipped_items,
    })
}

/// Strip AT MOST ONE exact unmodified managed entry bound to `(owned_hook, event)` inside an
/// unmodified `matcher: ""` wrapper, preserving all custom entries, custom matchers, and modified hooks.
fn strip_our_hook_entries(
    entries: Vec<Value>,
    owned_hook: &OwnedHookRecord,
    event: &str,
) -> (Vec<Value>, bool) {
    let mut removed_one = false;
    let mut out = Vec::new();
    for item in entries {
        if removed_one {
            out.push(item);
            continue;
        }
        let Some(mut obj) = item.as_object().cloned() else {
            out.push(item);
            continue;
        };
        let is_unmodified_empty_matcher =
            obj.get("matcher").and_then(Value::as_str) == Some("");
        if !is_unmodified_empty_matcher {
            out.push(Value::Object(obj));
            continue;
        }
        if let Some(inner) = obj.get("hooks").and_then(Value::as_array) {
            let mut inner_removed = false;
            let mut kept = Vec::with_capacity(inner.len());
            for h in inner {
                if !inner_removed && is_manifest_owned_hook_entry(h, Some(owned_hook), event) {
                    inner_removed = true;
                    removed_one = true;
                } else {
                    kept.push(h.clone());
                }
            }
            if inner_removed {
                let only_default_wrapper =
                    kept.is_empty() && obj.len() == 2 && obj.contains_key("matcher");
                if !only_default_wrapper {
                    obj.insert("hooks".to_string(), Value::Array(kept));
                    out.push(Value::Object(obj));
                }
            } else {
                out.push(Value::Object(obj));
            }
        } else {
            out.push(Value::Object(obj));
        }
    }
    (out, removed_one)
}

pub fn plan_hook_remove(
    path: &Path,
    flavor: HookFlavor,
    owned_hook: Option<&OwnedHookRecord>,
) -> Result<Option<PlannedHookMutation>, String> {
    let Some((raw, mode_opt)) = read_existing_regular_text(path)? else {
        return Ok(None);
    };
    ensure_no_duplicate_json_keys(&raw, path)?;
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

    let Some(rec) = owned_hook else {
        if flavor == HookFlavor::Antigravity && root.contains_key("jev_anchor") {
            return Ok(Some(PlannedHookMutation {
                config_path: path.to_path_buf(),
                original_bytes: Some(raw.into_bytes()),
                new_bytes: None,
                delete_if_empty: false,
                mode: mode_opt.unwrap_or(0o600),
                record: None,
                skipped_items: vec![PlannedHookSkipped {
                    event_or_group: "jev_anchor".to_string(),
                    reason: "unmanaged_preserved".to_string(),
                }],
            }));
        }
        return Ok(None);
    };

    let original_bytes = raw.into_bytes();
    let mode = mode_opt.unwrap_or(0o644);
    let mut changed = false;
    let mut skipped_items = Vec::new();
    let mut remaining_events = Vec::new();

    if flavor == HookFlavor::Antigravity {
        if let Some(grp_val) = root.get("jev_anchor") {
            let has_all_events = flavor
                .events()
                .iter()
                .all(|ev| rec.events.iter().any(|e| e == ev));
            if has_all_events && grp_val == &expected_antigravity_jev_anchor(&rec.command) {
                root.remove("jev_anchor");
                changed = true;
            } else {
                skipped_items.push(PlannedHookSkipped {
                    event_or_group: "jev_anchor".to_string(),
                    reason: "modified_managed_preserved".to_string(),
                });
                remaining_events = rec.events.clone();
            }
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
            for ev in &rec.events {
                let Some(arr) = hooks_obj.get(ev).and_then(Value::as_array).cloned() else {
                    continue;
                };
                let (kept, removed_exact) = strip_our_hook_entries(arr, rec, ev);
                if removed_exact {
                    changed = true;
                    if kept.is_empty() {
                        hooks_obj.remove(ev);
                    } else {
                        hooks_obj.insert(ev.clone(), Value::Array(kept));
                    }
                } else if array_mentions_command(&kept, &rec.command) {
                    skipped_items.push(PlannedHookSkipped {
                        event_or_group: ev.clone(),
                        reason: "modified_managed_preserved".to_string(),
                    });
                    remaining_events.push(ev.clone());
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

    let remaining_record = (!remaining_events.is_empty()).then(|| OwnedHookRecord {
        config_path: rec.config_path.clone(),
        flavor: rec.flavor.clone(),
        command: rec.command.clone(),
        events: remaining_events,
    });

    if !changed && skipped_items.is_empty() {
        return Ok(None);
    }

    let delete_if_empty = changed && root.is_empty() && remaining_record.is_none();
    let new_bytes = if !changed || delete_if_empty {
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
        record: remaining_record,
        skipped_items,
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

pub(super) fn find_unique_rule_block(
    text: &str,
    path: &Path,
) -> Result<Option<(usize, usize)>, String> {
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
        let updated_bytes = render_upserted_rule_block_text(&existing_text, new_block, path)?;
        let changed = original_bytes.as_deref() != Some(updated_bytes.as_slice());
        return Ok(RuleBlockPlan::Write {
            path: path.to_path_buf(),
            original_bytes,
            new_bytes: changed.then_some(updated_bytes),
            delete_if_empty: false,
            mode,
            block_sha256,
        });
    }

    let updated_bytes = render_upserted_rule_block_text(&existing_text, new_block, path)?;
    let changed = original_bytes.as_deref() != Some(updated_bytes.as_slice());
    Ok(RuleBlockPlan::Write {
        path: path.to_path_buf(),
        original_bytes,
        new_bytes: changed.then_some(updated_bytes),
        delete_if_empty: false,
        mode,
        block_sha256,
    })
}

pub(super) fn render_upserted_rule_block_text(
    existing_text: &str,
    new_block: &str,
    path: &Path,
) -> Result<Vec<u8>, String> {
    if let Some((s, e)) = find_unique_rule_block(existing_text, path)? {
        let mut updated = String::with_capacity(existing_text.len() + new_block.len());
        updated.push_str(&existing_text[..s]);
        updated.push_str(new_block);
        updated.push_str(&existing_text[e..]);
        return Ok(updated.into_bytes());
    }
    let updated = if existing_text.trim().is_empty() {
        format!("{new_block}\n")
    } else {
        format!("{}\n\n{new_block}\n", existing_text.trim_end_matches('\n'))
    };
    Ok(updated.into_bytes())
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
