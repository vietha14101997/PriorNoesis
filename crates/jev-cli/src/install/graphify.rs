use crate::install::assets::{
    always_on_rule_block_variant, quote_cli_arg, render_project_locate_rule, BinaryIdentity,
};
use crate::install::hosts::{
    ensure_no_duplicate_json_keys, find_unique_rule_block, global_rule_targets,
    global_rule_uninstall_extra_targets, read_existing_regular_text, PlannedHookMutation,
    RuleBlockPlan,
};
use crate::install::manifest::{load_manifest, manifest_path_for, save_manifest, InstallScope};
use crate::install::{
    check_not_protected_path, ensure_safe_directory_target, ensure_safe_file_target,
    format_skill_root, revalidate_existing_with_sha, same_logical_path, write_pending_backups,
    InstallError, PendingBackup, PendingBackupKind,
};
use jev_core::paths::{
    ensure_private_dir, expand_tilde, path_is_within_workspace_checked, resolve_home_dir,
    resolve_path_fail_closed, sha256_hex, write_atomic_mode, write_private_atomic, ResolvedPaths,
};
use jev_core::{now_unix_secs, ExitCode};
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

const RESTORE_MANIFEST_FILENAME: &str = "restore_manifest.json";
const RESTORE_MANIFEST_VERSION: u64 = 1;

#[derive(Debug, Clone)]
pub struct StagedDirFile {
    pub rel_path: String,
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub mode: u32,
}

#[derive(Debug, Clone)]
pub struct DirArchivePlan {
    pub orig_path: PathBuf,
    pub backup_rel: String,
    pub files: Vec<StagedDirFile>,
}

#[derive(Debug, Clone)]
pub struct FileArchivePlan {
    pub orig_path: PathBuf,
    pub backup_rel: String,
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub mode: u32,
}

#[derive(Debug, Clone)]
pub struct SymlinkArchivePlan {
    pub orig_path: PathBuf,
    pub backup_rel: String,
    pub link_target: String,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct CopyEditPlan {
    pub orig_path: PathBuf,
    pub backup_rel: String,
    pub pre_retire_bytes: Vec<u8>,
    pub pre_retire_sha256: String,
    pub post_retire_bytes: Vec<u8>,
    pub post_retire_sha256: String,
    pub mode: u32,
    pub comes_from_native_write: bool,
}

#[derive(Debug, Clone)]
pub struct RetireSkipped {
    pub path: String,
    pub reason: String,
}

pub struct RetireGraphifyPlan {
    pub scope: InstallScope,
    pub target_root: PathBuf,
    pub backup_dir: PathBuf,
    pub actions: Vec<String>,
    pub dir_archives: Vec<DirArchivePlan>,
    pub file_archives: Vec<FileArchivePlan>,
    pub symlink_archives: Vec<SymlinkArchivePlan>,
    pub copy_edits: Vec<CopyEditPlan>,
    pub skipped: Vec<RetireSkipped>,
}

impl RetireGraphifyPlan {
    pub fn has_mutations(&self) -> bool {
        !self.dir_archives.is_empty()
            || !self.file_archives.is_empty()
            || !self.symlink_archives.is_empty()
            || !self.copy_edits.is_empty()
    }

    pub fn retired_count(&self) -> usize {
        self.dir_archives.len()
            + self.file_archives.len()
            + self.symlink_archives.len()
            + self.copy_edits.len()
    }

    pub fn planned_write_paths(&self) -> Vec<String> {
        let mut out = Vec::new();
        for ce in &self.copy_edits {
            out.push(ce.orig_path.to_string_lossy().into_owned());
        }
        for sa in &self.symlink_archives {
            out.push(sa.orig_path.to_string_lossy().into_owned());
        }
        for fa in &self.file_archives {
            out.push(fa.orig_path.to_string_lossy().into_owned());
        }
        for da in &self.dir_archives {
            out.push(da.orig_path.to_string_lossy().into_owned());
        }
        if self.has_mutations() {
            out.push(
                self.backup_dir
                    .join(RESTORE_MANIFEST_FILENAME)
                    .to_string_lossy()
                    .into_owned(),
            );
        }
        out
    }
}

fn global_artifact_rel_targets() -> &'static [&'static str] {
    &[
        ".gemini/config/skills/graphify",
        ".gemini/skills/graphify",
        ".agents/skills/graphify",
        ".claude/skills/graphify",
        ".codex/skills/graphify",
        ".config/devin/skills/graphify",
        ".gemini/config/rules/graphify.md",
        ".gemini/config/workflows/graphify.md",
        ".agents/rules/graphify.md",
        ".agents/workflows/graphify.md",
        ".claude/rules/graphify.md",
        ".claude/commands/graphify.md",
        ".codex/prompts/graphify.md",
        ".config/devin/rules/graphify.md",
    ]
}

fn project_artifact_rel_targets() -> &'static [&'static str] {
    &[
        ".agents/skills/graphify",
        ".claude/skills/graphify",
        ".codex/skills/graphify",
        ".devin/skills/graphify",
        ".gemini/skills/graphify",
        ".agents/rules/graphify.md",
        ".agents/workflows/graphify.md",
        ".claude/rules/graphify.md",
        ".claude/commands/graphify.md",
        ".devin/rules/graphify.md",
        ".gemini/rules/graphify.md",
        ".cursor/rules/graphify.mdc",
    ]
}

fn global_json_rel_targets() -> &'static [&'static str] {
    &[
        ".gemini/antigravity/mcp_config.json",
        ".gemini/settings.json",
        ".gemini/config/settings.json",
        ".gemini/config/hooks.json",
        ".claude.json",
        ".claude/settings.json",
        ".codex/hooks.json",
        ".config/devin/config.json",
    ]
}

fn project_json_rel_targets() -> &'static [&'static str] {
    &[
        ".mcp.json",
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".gemini/settings.json",
        ".agents/hooks.json",
        ".codex/hooks.json",
        ".devin/hooks.v1.json",
    ]
}

fn global_md_rel_targets() -> &'static [&'static str] {
    &[
        ".gemini/config/GEMINI.md",
        ".gemini/GEMINI.md",
        ".claude/CLAUDE.md",
        ".codex/AGENTS.md",
        ".config/devin/AGENTS.md",
    ]
}

fn project_md_rel_targets() -> &'static [&'static str] {
    &[".claude/CLAUDE.md"]
}

fn global_toml_rel_targets() -> &'static [&'static str] {
    &[".codex/config.toml"]
}

fn project_toml_rel_targets() -> &'static [&'static str] {
    &[".codex/config.toml"]
}

fn global_mcp_cache_parent_rels() -> &'static [&'static str] {
    &[".gemini/antigravity/mcp", ".gemini/antigravity-cli/mcp"]
}

fn tag_for_rel(rel: &str) -> String {
    rel.replace('/', "__")
}

/// Match Graphify MCP server configurations strictly by `command`/`args`, never by server key name.
pub fn is_graphify_mcp_server(cmd: &str, args: &[String]) -> bool {
    let cmd_norm = cmd.trim().to_ascii_lowercase();
    let args_norm: Vec<String> = args
        .iter()
        .map(|a| a.trim().to_ascii_lowercase())
        .collect();
    let mut tokens = Vec::with_capacity(1 + args_norm.len());
    tokens.push(cmd_norm.clone());
    tokens.extend(args_norm.iter().cloned());
    let joined = tokens.join(" ");

    if joined.contains("graphify.serve") || joined.contains("graphifyy") {
        return true;
    }

    let cmd_base = Path::new(&cmd_norm)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let mentions_graphify =
        matches!(cmd_base, "graphify" | "graphify.exe") || args_norm.iter().any(|a| a == "graphify");
    mentions_graphify
        && ["serve", "mcp", "graphify-out", "graph.json"]
            .iter()
            .any(|marker| joined.contains(marker))
}

fn is_graphify_mcp_json_value(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    let cmd = obj.get("command").and_then(Value::as_str).unwrap_or("");
    let args: Vec<String> = obj
        .get("args")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| match v {
                    Value::String(s) => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    Value::Bool(b) => Some(b.to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    is_graphify_mcp_server(cmd, &args)
}

fn is_jev_owned_command_hint(cmd: &str) -> bool {
    let lower = cmd.trim().replace('\\', "/").to_ascii_lowercase();
    if lower.contains("jev/scripts/") {
        return true;
    }
    let toks: Vec<&str> = lower.split_whitespace().collect();
    for pair in toks.windows(2) {
        let exe = pair[0].trim_matches(['"', '\'']);
        let base = Path::new(exe)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        if matches!(base, "jev" | "jev.exe" | "jev-offline" | "jev-offline.exe")
            && pair[1].trim_matches(['"', '\'']) == "hook"
        {
            return true;
        }
    }
    false
}

/// Match standalone Graphify hook commands using POSIX-style token boundaries while ignoring
/// native JEV hooks and unrelated `custom-graphify-*` script paths.
pub fn is_standalone_graphify_cmd(cmd: &str) -> bool {
    if is_jev_owned_command_hint(cmd) {
        return false;
    }
    let lower = cmd.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let needle = b"graphify";
    let mut idx = 0usize;
    while idx + needle.len() <= bytes.len() {
        if &bytes[idx..idx + needle.len()] == needle {
            let prev_ok = idx == 0
                || matches!(
                    bytes[idx - 1],
                    b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'\\' | b'"' | b'\''
                );
            let mut end = idx + needle.len();
            if bytes.get(end) == Some(&b'y') {
                end += 1;
            }
            let next_ok = end == bytes.len()
                || matches!(
                    bytes[end],
                    b' ' | b'\t' | b'\r' | b'\n' | b'.' | b'"' | b'\''
                );
            if prev_ok && next_ok {
                return true;
            }
        }
        idx += 1;
    }
    false
}

/// Match Devin `permissions.allow` Graphify execution permissions (`Exec(graphify...)` only).
pub fn is_graphify_exec_permission(item: &str) -> bool {
    let lower = item.trim().to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("exec") else {
        return false;
    };
    let rest = rest.trim_start();
    let Some(inner) = rest.strip_prefix('(') else {
        return false;
    };
    let inner = inner.trim_start();
    if inner.contains("graphify-out/.graphify_python") {
        return true;
    }
    if let Some(after) = inner.strip_prefix("graphify") {
        let after = after.strip_prefix('y').unwrap_or(after);
        return after
            .bytes()
            .next()
            .is_some_and(|b| !(b.is_ascii_alphanumeric() || b == b'_'));
    }
    false
}

fn clean_hooks_map(hooks_obj: &mut Map<String, Value>) -> bool {
    let mut changed = false;
    let keys: Vec<String> = hooks_obj.keys().cloned().collect();
    for ev in keys {
        if ev == "jev_anchor" {
            continue;
        }
        if ev.to_ascii_lowercase().contains("graphify") {
            hooks_obj.remove(&ev);
            changed = true;
            continue;
        }
        let Some(entries) = hooks_obj.get(&ev).and_then(Value::as_array).cloned() else {
            continue;
        };
        let mut new_entries = Vec::with_capacity(entries.len());
        let mut ev_changed = false;
        for item in entries {
            let Some(obj) = item.as_object() else {
                new_entries.push(item);
                continue;
            };
            if let Some(inner) = obj.get("hooks").and_then(Value::as_array) {
                let kept: Vec<Value> = inner
                    .iter()
                    .filter(|h| {
                        !h.get("command")
                            .and_then(Value::as_str)
                            .is_some_and(is_standalone_graphify_cmd)
                    })
                    .cloned()
                    .collect();
                if kept.len() != inner.len() {
                    ev_changed = true;
                }
                if !kept.is_empty() {
                    let mut cloned = obj.clone();
                    cloned.insert("hooks".to_string(), Value::Array(kept));
                    new_entries.push(Value::Object(cloned));
                }
            } else if obj
                .get("command")
                .and_then(Value::as_str)
                .is_some_and(is_standalone_graphify_cmd)
            {
                ev_changed = true;
            } else {
                new_entries.push(item);
            }
        }
        if ev_changed {
            changed = true;
            if new_entries.is_empty() {
                hooks_obj.remove(&ev);
            } else {
                hooks_obj.insert(ev, Value::Array(new_entries));
            }
        }
    }
    changed
}

pub fn clean_graphify_json_value(
    root: &mut Map<String, Value>,
    file_name: &str,
    retired_mcp_keys: &mut BTreeSet<String>,
) -> Vec<String> {
    let mut actions = Vec::new();

    if let Some(servers) = root.get_mut("mcpServers").and_then(Value::as_object_mut) {
        let rm_keys: Vec<String> = servers
            .iter()
            .filter(|(_, v)| is_graphify_mcp_json_value(v))
            .map(|(k, _)| k.clone())
            .collect();
        if !rm_keys.is_empty() {
            for k in &rm_keys {
                servers.remove(k);
                retired_mcp_keys.insert(k.clone());
            }
            actions.push(format!("removed_mcp:{}@{file_name}", rm_keys.join(",")));
        }
    }

    if let Some(projects) = root.get_mut("projects").and_then(Value::as_object_mut) {
        for proj_val in projects.values_mut() {
            if let Some(proj_obj) = proj_val.as_object_mut() {
                if let Some(servers) = proj_obj.get_mut("mcpServers").and_then(Value::as_object_mut) {
                    let rm_p: Vec<String> = servers
                        .iter()
                        .filter(|(_, v)| is_graphify_mcp_json_value(v))
                        .map(|(k, _)| k.clone())
                        .collect();
                    if !rm_p.is_empty() {
                        for k in &rm_p {
                            servers.remove(k);
                            retired_mcp_keys.insert(k.clone());
                        }
                        actions.push(format!("removed_project_mcp:{}@{file_name}", rm_p.join(",")));
                    }
                }
            }
        }
    }

    if let Some(allow_arr) = root
        .get_mut("permissions")
        .and_then(Value::as_object_mut)
        .and_then(|p| p.get_mut("allow"))
        .and_then(Value::as_array_mut)
    {
        let before = allow_arr.len();
        allow_arr.retain(|v| !v.as_str().is_some_and(is_graphify_exec_permission));
        if allow_arr.len() != before {
            actions.push(format!("cleaned_permissions@{file_name}"));
        }
    }

    let hooks_changed = if let Some(hobj) = root.get_mut("hooks").and_then(Value::as_object_mut) {
        clean_hooks_map(hobj)
    } else if matches!(file_name, "hooks.json" | "hooks.v1.json") {
        clean_hooks_map(root)
    } else {
        false
    };
    if hooks_changed {
        actions.push(format!("removed_graphify_hooks@{file_name}"));
    }

    actions
}

fn parse_toml_string_literal(raw: &str) -> Option<String> {
    let trimmed = strip_toml_inline_comment(raw).trim();
    if trimmed.len() < 2 {
        return None;
    }
    if trimmed.starts_with('"') && trimmed.ends_with('"') {
        serde_json::from_str::<String>(trimmed).ok()
    } else if trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        Some(trimmed[1..trimmed.len() - 1].to_string())
    } else {
        None
    }
}

fn strip_toml_inline_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' => return &line[..i],
                _ => {}
            }
        }
    }
    line
}

fn parse_toml_string_array(raw: &str) -> Vec<String> {
    if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(raw) {
        return arr
            .into_iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
    }
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let start = i;
                i += 1;
                let mut esc = false;
                while i < bytes.len() {
                    if esc {
                        esc = false;
                    } else if bytes[i] == b'\\' {
                        esc = true;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                if let Ok(s) = serde_json::from_str::<String>(&inner[start..i]) {
                    items.push(s);
                }
            }
            b'\'' => {
                let start = i + 1;
                i += 1;
                while i < bytes.len() && bytes[i] != b'\'' {
                    i += 1;
                }
                if i <= bytes.len() {
                    items.push(inner[start..i].to_string());
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    items
}

fn parse_toml_mcp_header(line: &str) -> Option<(String, Option<String>)> {
    let trimmed = strip_toml_inline_comment(line).trim();
    if trimmed.starts_with("[[") || !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return None;
    }
    let inner = trimmed[1..trimmed.len() - 1].trim();
    let lower = inner.to_ascii_lowercase();
    if !lower.starts_with("mcp_servers.") {
        return None;
    }
    let rest = &inner["mcp_servers.".len()..];
    if rest.is_empty() {
        return None;
    }
    if let Some((first, sub)) = rest.split_once('.') {
        Some((
            first.trim().trim_matches(['"', '\'']).to_string(),
            Some(sub.trim().to_string()),
        ))
    } else {
        Some((rest.trim().trim_matches(['"', '\'']).to_string(), None))
    }
}

fn is_toml_section_header(line: &str) -> bool {
    let trimmed = strip_toml_inline_comment(line).trim();
    trimmed.starts_with('[') && trimmed.ends_with(']')
}

fn parse_toml_mcp_block(block_lines: &[&str]) -> (String, Vec<String>) {
    let mut cmd = String::new();
    let mut args = Vec::new();
    let mut idx = 0usize;
    while idx < block_lines.len() {
        let stripped = strip_toml_inline_comment(block_lines[idx]).trim();
        if let Some((k, v)) = stripped.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "command" {
                if let Some(parsed) = parse_toml_string_literal(val) {
                    cmd = parsed;
                }
            } else if key == "args" {
                let mut combined = val.to_string();
                let mut depth = bracket_delta(val);
                while depth > 0 && idx + 1 < block_lines.len() {
                    idx += 1;
                    let next_part = strip_toml_inline_comment(block_lines[idx]).trim();
                    depth += bracket_delta(next_part);
                    combined.push(' ');
                    combined.push_str(next_part);
                }
                args = parse_toml_string_array(&combined);
            }
        }
        idx += 1;
    }
    (cmd, args)
}

fn bracket_delta(s: &str) -> isize {
    let mut in_single = false;
    let mut in_double = false;
    let mut esc = false;
    let mut d = 0isize;
    for b in s.bytes() {
        if in_double {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'[' => d += 1,
                b']' => d -= 1,
                _ => {}
            }
        }
    }
    d
}

/// Remove only verified Graphify `[mcp_servers.*]` tables from Codex `config.toml`, preserving
/// unrelated tables, custom `*-graphify-*` servers, comments, and formatting.
pub fn strip_graphify_toml_mcp(raw: &str) -> (String, bool) {
    let lines: Vec<&str> = raw.split_inclusive('\n').collect();
    if lines.is_empty() {
        return (raw.to_string(), false);
    }

    let mut out = String::with_capacity(raw.len());
    let mut changed = false;
    let mut retired_tables: HashSet<String> = HashSet::new();
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i];
        if let Some((srv_key, subtable)) = parse_toml_mcp_header(line) {
            let mut j = i + 1;
            let mut arr_depth = 0isize;
            while j < lines.len() {
                if arr_depth <= 0 && is_toml_section_header(lines[j]) {
                    break;
                }
                arr_depth += bracket_delta(strip_toml_inline_comment(lines[j]));
                j += 1;
            }

            if subtable.is_none() {
                let (cmd, args) = parse_toml_mcp_block(&lines[i + 1..j]);
                if is_graphify_mcp_server(&cmd, &args) {
                    retired_tables.insert(srv_key.to_ascii_lowercase());
                    changed = true;
                    i = j;
                    continue;
                }
            } else if retired_tables.contains(&srv_key.to_ascii_lowercase()) {
                changed = true;
                i = j;
                continue;
            }

            for seg in &lines[i..j] {
                out.push_str(seg);
            }
            i = j;
        } else {
            out.push_str(line);
            i += 1;
        }
    }

    if !changed {
        return (raw.to_string(), false);
    }
    let normalized = if out.trim().is_empty() {
        String::new()
    } else {
        out
    };
    (normalized, true)
}

fn md_fence_prefix(trimmed_start: &str) -> Option<(u8, usize)> {
    let first = *trimmed_start.as_bytes().first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let count = trimmed_start
        .bytes()
        .take_while(|&b| b == first)
        .count();
    (count >= 3).then_some((first, count))
}

fn is_graphify_marker_line(line: &str, closing: bool) -> bool {
    let trimmed = line.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("<!--") || !lower.ends_with("-->") {
        return false;
    }
    let inner = lower[4..lower.len() - 3].trim();
    if closing {
        let Some(rest) = inner.strip_prefix("/graphify") else {
            return false;
        };
        rest.is_empty() || rest.starts_with(|c: char| c.is_whitespace())
    } else {
        let Some(rest) = inner.strip_prefix("graphify") else {
            return false;
        };
        rest.is_empty() || rest.starts_with(|c: char| c.is_whitespace())
    }
}

fn is_h2_graphify_heading(line: &str) -> bool {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let Some(rest) = trimmed.strip_prefix("##") else {
        return false;
    };
    if rest.is_empty() || !matches!(rest.as_bytes()[0], b' ' | b'\t') {
        return false;
    }
    rest.trim().eq_ignore_ascii_case("graphify")
}

fn is_h1_or_h2_section_start(line: &str) -> bool {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    if let Some(after1) = trimmed.strip_prefix("#") {
        if let Some(b) = after1.as_bytes().first() {
            if matches!(b, b' ' | b'\t') && !after1.trim().is_empty() {
                return true;
            }
            if let Some(after2) = after1.strip_prefix('#') {
                return after2
                    .as_bytes()
                    .first()
                    .is_some_and(|b2| matches!(b2, b' ' | b'\t'))
                    && !after2.trim().is_empty();
            }
        }
    }
    false
}

fn body_has_verified_graphify_ref(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    if lower.contains("graphify-out")
        || lower.contains("graph_report.md")
        || lower.contains("query_graph")
    {
        return true;
    }
    let bytes = lower.as_bytes();
    let needle = b"graphify";
    let mut i = 0usize;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let left_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let end = i + needle.len();
            let right_ok =
                end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Remove verified standalone `<!-- graphify -->` blocks and `## graphify` H2 sections while
/// preserving fenced examples, H1 headers, unrelated H2 sections, and JEV rule blocks.
pub fn strip_graphify_md_section_safe(text: &str) -> String {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    if lines.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut fence: Option<(u8, usize)> = None;
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i];
        let trimmed_start = line.trim_start();
        if let Some((fch, flen)) = md_fence_prefix(trimmed_start) {
            match fence {
                None => fence = Some((fch, flen)),
                Some((open_ch, open_len)) if fch == open_ch && flen >= open_len => {
                    fence = None;
                }
                _ => {}
            }
            out.push_str(line);
            i += 1;
            continue;
        }

        if fence.is_none() && is_graphify_marker_line(line, false) {
            let mut j = i + 1;
            let mut sub_fence: Option<(u8, usize)> = None;
            let mut found_close = false;
            while j < lines.len() {
                let cand = lines[j];
                if let Some((fch, flen)) = md_fence_prefix(cand.trim_start()) {
                    match sub_fence {
                        None => sub_fence = Some((fch, flen)),
                        Some((open_ch, open_len)) if fch == open_ch && flen >= open_len => {
                            sub_fence = None;
                        }
                        _ => {}
                    }
                    j += 1;
                    continue;
                }
                if sub_fence.is_none() && is_graphify_marker_line(cand, true) {
                    found_close = true;
                    break;
                }
                j += 1;
            }
            if found_close {
                i = j + 1;
                continue;
            }
        }

        if fence.is_none() && is_h2_graphify_heading(line) {
            let mut j = i + 1;
            let mut sub_fence: Option<(u8, usize)> = None;
            while j < lines.len() {
                let cand = lines[j];
                if let Some((fch, flen)) = md_fence_prefix(cand.trim_start()) {
                    match sub_fence {
                        None => sub_fence = Some((fch, flen)),
                        Some((open_ch, open_len)) if fch == open_ch && flen >= open_len => {
                            sub_fence = None;
                        }
                        _ => {}
                    }
                    j += 1;
                    continue;
                }
                if sub_fence.is_none()
                    && (is_h1_or_h2_section_start(cand)
                        || cand.trim_start().starts_with("<!-- jev-locate-routing:start -->"))
                {
                    break;
                }
                j += 1;
            }
            let body: String = lines[i + 1..j].concat();
            if body_has_verified_graphify_ref(&body) {
                i = j;
                continue;
            }
        }

        out.push_str(line);
        i += 1;
    }

    let trimmed = out.trim();
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}\n")
    }
}

fn mode_or_default(md: &fs::Metadata, _default: u32) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        md.permissions().mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        let _ = md;
        _default
    }
}

fn resolve_backup_dir(paths: &ResolvedPaths, home: &Path, scope: &InstallScope, run_stamp: &str) -> Result<PathBuf, InstallError> {
    if let Ok(raw) = std::env::var("JEV_GRAPHIFY_BACKUP_DIR") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let expanded = expand_tilde(trimmed);
            if expanded.to_string_lossy().contains('\0')
                || expanded.components().any(|c| matches!(c, Component::ParentDir))
            {
                return Err(InstallError::new(
                    "BACKUP_FAILED",
                    format!("Unsafe JEV_GRAPHIFY_BACKUP_DIR path '{}'.", expanded.display()),
                ));
            }
            let home_graphify = home.join("graphify-out");
            let proj_graphify = scope.project_root().map(|pr| pr.join("graphify-out"));
            if path_is_within_workspace_checked(&expanded, &paths.config_dir).unwrap_or(true)
                || path_is_within_workspace_checked(&expanded, &paths.cache_dir).unwrap_or(true)
                || path_is_within_workspace_checked(&expanded, &home_graphify).unwrap_or(true)
                || proj_graphify.as_ref().is_some_and(|pg| {
                    path_is_within_workspace_checked(&expanded, pg).unwrap_or(true)
                })
            {
                return Err(InstallError::new(
                    "BACKUP_FAILED",
                    format!(
                        "JEV_GRAPHIFY_BACKUP_DIR '{}' conflicts with protected directory.",
                        expanded.display()
                    ),
                ));
            }
            match fs::symlink_metadata(&expanded) {
                Ok(md) if md.file_type().is_symlink() || !md.is_dir() => {
                    return Err(InstallError::new(
                        "BACKUP_FAILED",
                        format!(
                            "JEV_GRAPHIFY_BACKUP_DIR '{}' is a symlink or non-directory.",
                            expanded.display()
                        ),
                    ));
                }
                Ok(_) if expanded.join(RESTORE_MANIFEST_FILENAME).exists() => {
                    return Err(InstallError::new(
                        "BACKUP_FAILED",
                        format!(
                            "Backup directory '{}' already contains {}.",
                            expanded.display(),
                            RESTORE_MANIFEST_FILENAME
                        ),
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(InstallError::new(
                        "BACKUP_FAILED",
                        format!("Failed inspecting JEV_GRAPHIFY_BACKUP_DIR '{}': {e}", expanded.display()),
                    ));
                }
            }
            ensure_safe_directory_target(&expanded)?;
            return Ok(expanded);
        }
    }
    let subdir = crate::install::unique_private_backup_subdir(
        &paths.data_dir,
        "retired-standalone-graphify",
        run_stamp,
    );
    Ok(paths.data_dir.join("backups").join(subdir))
}

fn collect_dir_files_checked(root: &Path) -> Result<Vec<StagedDirFile>, InstallError> {
    fn walk(
        cur: &Path,
        root: &Path,
        out: &mut Vec<StagedDirFile>,
    ) -> Result<(), InstallError> {
        let mut ents: Vec<fs::DirEntry> = fs::read_dir(cur)
            .map_err(|e| {
                InstallError::new(
                    "UNSAFE_TARGET_PATH",
                    format!("Failed reading directory '{}': {e}", cur.display()),
                )
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                InstallError::new(
                    "UNSAFE_TARGET_PATH",
                    format!("Failed listing directory '{}': {e}", cur.display()),
                )
            })?;
        ents.sort_by_key(|e| e.file_name());
        for ent in ents {
            let p = ent.path();
            let md = fs::symlink_metadata(&p).map_err(|e| {
                InstallError::new(
                    "UNSAFE_TARGET_PATH",
                    format!("Failed inspecting '{}': {e}", p.display()),
                )
            })?;
            if md.file_type().is_symlink() {
                return Err(InstallError::new(
                    "UNSAFE_TARGET_PATH",
                    format!("Refusing nested symlink '{}' inside Graphify directory.", p.display()),
                ));
            }
            if md.is_dir() {
                walk(&p, root, out)?;
            } else if md.is_file() {
                let bytes = fs::read(&p).map_err(|e| {
                    InstallError::new(
                        "BACKUP_FAILED",
                        format!("Failed reading '{}': {e}", p.display()),
                    )
                })?;
                let rel = p
                    .strip_prefix(root)
                    .map_err(|_| {
                        InstallError::new(
                            "UNSAFE_TARGET_PATH",
                            format!("Internal path prefix mismatch at '{}'", p.display()),
                        )
                    })?
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push(StagedDirFile {
                    rel_path: rel,
                    sha256: sha256_hex(&bytes),
                    bytes,
                    mode: mode_or_default(&md, 0o644),
                });
            } else {
                return Err(InstallError::new(
                    "UNSAFE_TARGET_PATH",
                    format!("Refusing non-regular entry at '{}'", p.display()),
                ));
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(root, root, &mut files)?;
    Ok(files)
}

fn dir_contains_verified_graphify_skill(dir: &Path) -> Result<bool, InstallError> {
    let ver = dir.join(".graphify_version");
    if let Ok(md) = fs::symlink_metadata(&ver) {
        if !md.file_type().is_symlink() && md.is_file() {
            return Ok(true);
        }
    }
    let sk = dir.join("SKILL.md");
    if let Ok(md) = fs::symlink_metadata(&sk) {
        if !md.file_type().is_symlink() && md.is_file() {
            let txt = fs::read_to_string(&sk).unwrap_or_default().to_ascii_lowercase();
            return Ok(txt.contains("graphify")
                && ["graphify-out", "graphify query", "graphify.serve", "query_graph"]
                    .iter()
                    .any(|m| txt.contains(m)));
        }
    }
    Ok(false)
}

fn file_contains_verified_graphify_doc(file_path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(file_path) else {
        return false;
    };
    let lower = raw.to_ascii_lowercase();
    ["graphify-out", "graphify query", "query_graph", "graphify.serve"]
        .iter()
        .any(|m| lower.contains(m))
}

fn mcp_cache_dir_has_schema_markers(dir: &Path) -> bool {
    const MARKERS: [&str; 4] = [
        "query_graph.json",
        "god_nodes.json",
        "graph_stats.json",
        "get_neighbors.json",
    ];
    let mut hits = 0usize;
    for m in MARKERS {
        let p = dir.join(m);
        if fs::symlink_metadata(&p).is_ok_and(|md| !md.file_type().is_symlink() && md.is_file()) {
            hits += 1;
        }
    }
    hits >= 2
}

pub fn plan_graphify_retirement(
    scope: &InstallScope,
    home: &Path,
    paths: &ResolvedPaths,
    run_stamp: &str,
    rule_mutations: &[RuleBlockPlan],
    hook_mutations: &[PlannedHookMutation],
) -> Result<RetireGraphifyPlan, InstallError> {
    let target_root = match scope {
        InstallScope::Global => home.to_path_buf(),
        InstallScope::Project(p) => p.clone(),
    };
    let backup_dir = resolve_backup_dir(paths, home, scope, run_stamp)?;

    let mut native_overrides: HashMap<PathBuf, Vec<u8>> = HashMap::new();
    for rm in rule_mutations {
        if let RuleBlockPlan::Write {
            path,
            new_bytes: Some(bytes),
            ..
        } = rm
        {
            native_overrides.insert(path.clone(), bytes.clone());
        }
    }
    for hm in hook_mutations {
        if let Some(ref bytes) = hm.new_bytes {
            native_overrides.insert(hm.config_path.clone(), bytes.clone());
        }
    }

    let mut plan = RetireGraphifyPlan {
        scope: scope.clone(),
        target_root: target_root.clone(),
        backup_dir,
        actions: Vec::new(),
        dir_archives: Vec::new(),
        file_archives: Vec::new(),
        symlink_archives: Vec::new(),
        copy_edits: Vec::new(),
        skipped: Vec::new(),
    };

    // 1. Standalone Graphify skills, workflows, rules, commands
    let rel_targets = match scope {
        InstallScope::Global => global_artifact_rel_targets(),
        InstallScope::Project(_) => project_artifact_rel_targets(),
    };
    for rel in rel_targets {
        let p = target_root.join(rel);
        if let Some(par) = p.parent() {
            ensure_safe_directory_target(par)?;
        }
        let md = match fs::symlink_metadata(&p) {
            Ok(md) => md,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(InstallError::new(
                    "UNSAFE_TARGET_PATH",
                    format!("Failed inspecting '{}': {e}", p.display()),
                ))
            }
        };
        let tag = tag_for_rel(rel);
        if md.file_type().is_symlink() {
            let resolved = match resolve_path_fail_closed(&p) {
                Ok(r) => r,
                Err(_) => {
                    plan.skipped.push(RetireSkipped {
                        path: p.to_string_lossy().into_owned(),
                        reason: "unverified_symlink_preserved".to_string(),
                    });
                    continue;
                }
            };
            if check_not_protected_path(&resolved, paths, home, scope).is_err() {
                plan.skipped.push(RetireSkipped {
                    path: p.to_string_lossy().into_owned(),
                    reason: "protected_target_skipped".to_string(),
                });
                continue;
            }
            let verified = if resolved.is_dir() {
                dir_contains_verified_graphify_skill(&resolved)?
            } else if resolved.is_file() {
                file_contains_verified_graphify_doc(&resolved)
            } else {
                false
            };
            if !verified {
                plan.skipped.push(RetireSkipped {
                    path: p.to_string_lossy().into_owned(),
                    reason: "unverified_graphify_preserved".to_string(),
                });
                continue;
            }
            let raw_target = fs::read_link(&p).map_err(|e| {
                InstallError::new(
                    "UNSAFE_TARGET_PATH",
                    format!("Failed reading symlink '{}': {e}", p.display()),
                )
            })?;
            let link_str = raw_target.to_string_lossy().into_owned();
            if link_str.is_empty() || link_str.contains('\0') || link_str.contains('\n') {
                return Err(InstallError::new(
                    "UNSAFE_TARGET_PATH",
                    format!("Unsupported control characters in symlink '{}'", p.display()),
                ));
            }
            let bname = format!("{tag}.symlink.txt");
            plan.symlink_archives.push(SymlinkArchivePlan {
                orig_path: p.clone(),
                backup_rel: bname,
                sha256: sha256_hex(link_str.as_bytes()),
                link_target: link_str,
            });
            plan.actions.push(format!("retired:{}", p.display()));
        } else if md.is_dir() {
            if !dir_contains_verified_graphify_skill(&p)? {
                plan.skipped.push(RetireSkipped {
                    path: p.to_string_lossy().into_owned(),
                    reason: "unverified_graphify_preserved".to_string(),
                });
                continue;
            }
            let files = collect_dir_files_checked(&p)?;
            plan.dir_archives.push(DirArchivePlan {
                orig_path: p.clone(),
                backup_rel: tag,
                files,
            });
            plan.actions.push(format!("retired:{}", p.display()));
        } else if md.is_file() {
            if !file_contains_verified_graphify_doc(&p) {
                plan.skipped.push(RetireSkipped {
                    path: p.to_string_lossy().into_owned(),
                    reason: "unverified_graphify_preserved".to_string(),
                });
                continue;
            }
            let bytes = fs::read(&p).map_err(|e| {
                InstallError::new("BACKUP_FAILED", format!("Failed reading '{}': {e}", p.display()))
            })?;
            plan.file_archives.push(FileArchivePlan {
                orig_path: p.clone(),
                backup_rel: tag,
                sha256: sha256_hex(&bytes),
                bytes,
                mode: mode_or_default(&md, 0o644),
            });
            plan.actions.push(format!("retired:{}", p.display()));
        }
    }

    // 2. JSON configs (MCP servers, Devin allow permissions, hooks)
    let json_rels = match scope {
        InstallScope::Global => global_json_rel_targets(),
        InstallScope::Project(_) => project_json_rel_targets(),
    };
    let mut retired_mcp_keys = BTreeSet::new();
    for rel in json_rels {
        let jcfg = target_root.join(rel);
        ensure_safe_file_target(&jcfg)?;

        let (pre_bytes, mode, comes_from_native) = if let Some(ov) = native_overrides.get(&jcfg) {
            let live_mode = fs::symlink_metadata(&jcfg)
                .ok()
                .map(|m| mode_or_default(&m, 0o644))
                .unwrap_or(0o644);
            (ov.clone(), live_mode, true)
        } else {
            let Some((raw, mode_opt)) = read_existing_regular_text(&jcfg).map_err(|msg| {
                InstallError::new("MALFORMED_HOST_CONFIG", msg)
            })?
            else {
                continue;
            };
            (raw.into_bytes(), mode_opt.unwrap_or(0o644), false)
        };

        let pre_str = String::from_utf8(pre_bytes.clone()).map_err(|e| {
            InstallError::new(
                "MALFORMED_HOST_CONFIG",
                format!("Invalid UTF-8 in '{}': {e}", jcfg.display()),
            )
        })?;
        ensure_no_duplicate_json_keys(&pre_str, &jcfg)
            .map_err(|msg| InstallError::new("AMBIGUOUS_HOST_CONFIG", msg))?;
        let val: Value = serde_json::from_str(&pre_str).map_err(|e| {
            InstallError::new(
                "MALFORMED_HOST_CONFIG",
                format!("Invalid JSON in '{}': {e}", jcfg.display()),
            )
        })?;
        let mut root = val.as_object().cloned().ok_or_else(|| {
            InstallError::new(
                "MALFORMED_HOST_CONFIG",
                format!("Root JSON value in '{}' must be an object", jcfg.display()),
            )
        })?;

        let file_name = jcfg.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let mut file_actions = clean_graphify_json_value(&mut root, file_name, &mut retired_mcp_keys);
        if !file_actions.is_empty() {
            let mut post_bytes = serde_json::to_vec_pretty(&Value::Object(root)).map_err(|e| {
                InstallError::new(
                    "WRITE_FAILED",
                    format!("Failed serializing '{}': {e}", jcfg.display()),
                )
            })?;
            post_bytes.push(b'\n');
            let bname = format!("{}.bak", tag_for_rel(rel));
            plan.copy_edits.push(CopyEditPlan {
                orig_path: jcfg.clone(),
                backup_rel: bname,
                pre_retire_sha256: sha256_hex(&pre_bytes),
                pre_retire_bytes: pre_bytes,
                post_retire_sha256: sha256_hex(&post_bytes),
                post_retire_bytes: post_bytes,
                mode,
                comes_from_native_write: comes_from_native,
            });
            plan.actions.append(&mut file_actions);
        }
    }

    // 2b. Cached Graphify MCP schemas (global only)
    if matches!(scope, InstallScope::Global) {
        for parent_rel in global_mcp_cache_parent_rels() {
            let mcp_parent = target_root.join(parent_rel);
            match fs::symlink_metadata(&mcp_parent) {
                Ok(md) if !md.file_type().is_symlink() && md.is_dir() => {}
                Ok(md) if md.file_type().is_symlink() => {
                    return Err(InstallError::new(
                        "UNSAFE_TARGET_PATH",
                        format!("Refusing symlinked MCP cache dir '{}'", mcp_parent.display()),
                    ));
                }
                _ => continue,
            }
            let mut children: Vec<fs::DirEntry> = fs::read_dir(&mcp_parent)
                .map_err(|e| {
                    InstallError::new(
                        "UNSAFE_TARGET_PATH",
                        format!("Failed scanning '{}': {e}", mcp_parent.display()),
                    )
                })?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| {
                    InstallError::new(
                        "UNSAFE_TARGET_PATH",
                        format!("Failed reading '{}': {e}", mcp_parent.display()),
                    )
                })?;
            children.sort_by_key(|e| e.file_name());
            for child in children {
                let p = child.path();
                let Ok(md) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if md.file_type().is_symlink() || !md.is_dir() {
                    continue;
                }
                let cname = child.file_name().to_string_lossy().into_owned();
                if retired_mcp_keys.contains(&cname) || mcp_cache_dir_has_schema_markers(&p) {
                    let rel = format!("{parent_rel}/{cname}");
                    let files = collect_dir_files_checked(&p)?;
                    plan.dir_archives.push(DirArchivePlan {
                        orig_path: p.clone(),
                        backup_rel: tag_for_rel(&rel),
                        files,
                    });
                    plan.actions.push(format!("retired:{}", p.display()));
                }
            }
        }
    }

    // 3. Codex TOML MCP tables
    let toml_rels = match scope {
        InstallScope::Global => global_toml_rel_targets(),
        InstallScope::Project(_) => project_toml_rel_targets(),
    };
    for rel in toml_rels {
        let cfg_path = target_root.join(rel);
        ensure_safe_file_target(&cfg_path)?;
        let Some((raw, mode_opt)) = read_existing_regular_text(&cfg_path)
            .map_err(|msg| InstallError::new("MALFORMED_HOST_CONFIG", msg))?
        else {
            continue;
        };
        let (cleaned, changed) = strip_graphify_toml_mcp(&raw);
        if changed {
            let pre_bytes = raw.into_bytes();
            let post_bytes = cleaned.into_bytes();
            let bname = format!("{}.bak", tag_for_rel(rel));
            plan.copy_edits.push(CopyEditPlan {
                orig_path: cfg_path.clone(),
                backup_rel: bname,
                pre_retire_sha256: sha256_hex(&pre_bytes),
                pre_retire_bytes: pre_bytes,
                post_retire_sha256: sha256_hex(&post_bytes),
                post_retire_bytes: post_bytes,
                mode: mode_opt.unwrap_or(0o644),
                comes_from_native_write: false,
            });
            plan.actions.push("removed_codex_mcp@config.toml".to_string());
        }
    }

    // 4. Markdown rule files (fence-aware, H1/H2-aware)
    let md_rels = match scope {
        InstallScope::Global => global_md_rel_targets(),
        InstallScope::Project(_) => project_md_rel_targets(),
    };
    for rel in md_rels {
        let mdf = target_root.join(rel);
        ensure_safe_file_target(&mdf)?;
        let (pre_bytes, mode, comes_from_native) = if let Some(ov) = native_overrides.get(&mdf) {
            let live_mode = fs::symlink_metadata(&mdf)
                .ok()
                .map(|m| mode_or_default(&m, 0o644))
                .unwrap_or(0o644);
            (ov.clone(), live_mode, true)
        } else {
            let Some((raw, mode_opt)) = read_existing_regular_text(&mdf)
                .map_err(|msg| InstallError::new("MALFORMED_HOST_CONFIG", msg))?
            else {
                continue;
            };
            (raw.into_bytes(), mode_opt.unwrap_or(0o644), false)
        };
        let pre_str = String::from_utf8(pre_bytes.clone()).map_err(|e| {
            InstallError::new(
                "MALFORMED_HOST_CONFIG",
                format!("Invalid UTF-8 in '{}': {e}", mdf.display()),
            )
        })?;
        let cleaned = strip_graphify_md_section_safe(&pre_str);
        if cleaned != pre_str {
            let post_bytes = cleaned.into_bytes();
            let bname = format!("{}.bak", tag_for_rel(rel));
            let fname = mdf.file_name().and_then(|n| n.to_str()).unwrap_or("md");
            plan.copy_edits.push(CopyEditPlan {
                orig_path: mdf.clone(),
                backup_rel: bname,
                pre_retire_sha256: sha256_hex(&pre_bytes),
                pre_retire_bytes: pre_bytes,
                post_retire_sha256: sha256_hex(&post_bytes),
                post_retire_bytes: post_bytes,
                mode,
                comes_from_native_write: comes_from_native,
            });
            plan.actions.push(format!("stripped_graphify_section@{fname}"));
        }
    }

    Ok(plan)
}

pub fn revalidate_retire_targets(plan: &RetireGraphifyPlan) -> Result<(), InstallError> {
    for ce in &plan.copy_edits {
        if !ce.comes_from_native_write {
            revalidate_existing_with_sha(
                &ce.orig_path,
                &ce.pre_retire_sha256,
                "Graphify retirement target",
            )?;
        }
    }
    for fa in &plan.file_archives {
        revalidate_existing_with_sha(&fa.orig_path, &fa.sha256, "Graphify artifact file")?;
    }
    for sa in &plan.symlink_archives {
        let md = fs::symlink_metadata(&sa.orig_path).map_err(|e| {
            InstallError::new(
                "UNSAFE_TARGET_PATH",
                format!("Target '{}' vanished during revalidation: {e}", sa.orig_path.display()),
            )
        })?;
        if !md.file_type().is_symlink() {
            return Err(InstallError::new(
                "UNSAFE_TARGET_PATH",
                format!("Target '{}' ceased to be a symlink.", sa.orig_path.display()),
            ));
        }
    }
    for da in &plan.dir_archives {
        let md = fs::symlink_metadata(&da.orig_path).map_err(|e| {
            InstallError::new(
                "UNSAFE_TARGET_PATH",
                format!("Directory '{}' vanished during revalidation: {e}", da.orig_path.display()),
            )
        })?;
        if md.file_type().is_symlink() || !md.is_dir() {
            return Err(InstallError::new(
                "UNSAFE_TARGET_PATH",
                format!("Target '{}' is no longer a regular directory.", da.orig_path.display()),
            ));
        }
    }
    Ok(())
}

pub fn stage_retire_backups(plan: &RetireGraphifyPlan) -> Result<Vec<PathBuf>, InstallError> {
    if !plan.has_mutations() {
        return Ok(Vec::new());
    }
    ensure_private_dir(&plan.backup_dir).map_err(|e| {
        InstallError::new(
            "BACKUP_FAILED",
            format!(
                "Failed preparing Graphify backup directory '{}': {e}",
                plan.backup_dir.display()
            ),
        )
    })?;

    let mut written_files: Vec<PathBuf> = Vec::new();
    let cleanup = |files: &[PathBuf], bak_root: &Path| {
        for f in files.iter().rev() {
            let _ = fs::remove_file(f);
        }
        let _ = fs::remove_dir_all(bak_root);
    };

    for sa in &plan.symlink_archives {
        let dst = plan.backup_dir.join(&sa.backup_rel);
        if let Err(e) = write_private_atomic(&dst, format!("{}\n", sa.link_target).as_bytes()) {
            cleanup(&written_files, &plan.backup_dir);
            return Err(InstallError::new(
                "BACKUP_FAILED",
                format!("Failed writing Graphify symlink backup '{}': {e}", dst.display()),
            ));
        }
        written_files.push(dst);
    }

    for fa in &plan.file_archives {
        let dst = plan.backup_dir.join(&fa.backup_rel);
        if let Err(e) = write_atomic_mode(&dst, &fa.bytes, Some(fa.mode)) {
            cleanup(&written_files, &plan.backup_dir);
            return Err(InstallError::new(
                "BACKUP_FAILED",
                format!("Failed writing Graphify file backup '{}': {e}", dst.display()),
            ));
        }
        written_files.push(dst);
    }

    for da in &plan.dir_archives {
        let dir_dst = plan.backup_dir.join(&da.backup_rel);
        if let Err(e) = ensure_private_dir(&dir_dst) {
            cleanup(&written_files, &plan.backup_dir);
            return Err(InstallError::new(
                "BACKUP_FAILED",
                format!("Failed creating Graphify backup subdir '{}': {e}", dir_dst.display()),
            ));
        }
        for f in &da.files {
            let file_dst = dir_dst.join(&f.rel_path);
            if let Err(e) = write_atomic_mode(&file_dst, &f.bytes, Some(f.mode)) {
                cleanup(&written_files, &plan.backup_dir);
                return Err(InstallError::new(
                    "BACKUP_FAILED",
                    format!("Failed writing Graphify dir backup '{}': {e}", file_dst.display()),
                ));
            }
            written_files.push(file_dst);
        }
    }

    for ce in &plan.copy_edits {
        let dst = plan.backup_dir.join(&ce.backup_rel);
        if let Err(e) = write_atomic_mode(&dst, &ce.pre_retire_bytes, Some(ce.mode)) {
            cleanup(&written_files, &plan.backup_dir);
            return Err(InstallError::new(
                "BACKUP_FAILED",
                format!("Failed writing Graphify config backup '{}': {e}", dst.display()),
            ));
        }
        written_files.push(dst);
    }

    Ok(written_files)
}

pub fn apply_retire_mutations(
    plan: &RetireGraphifyPlan,
    completed: &mut Vec<String>,
) -> Result<Option<PathBuf>, String> {
    if !plan.has_mutations() {
        return Ok(None);
    }

    let mut manifest_entries = Vec::new();

    for ce in &plan.copy_edits {
        write_atomic_mode(&ce.orig_path, &ce.post_retire_bytes, Some(ce.mode))
            .map_err(|e| format!("Failed updating '{}': {e}", ce.orig_path.display()))?;
        completed.push(ce.orig_path.to_string_lossy().into_owned());
        manifest_entries.push(json!({
            "kind": "copy",
            "backup": ce.backup_rel,
            "original": ce.orig_path.to_string_lossy(),
            "original_sha256": ce.pre_retire_sha256,
            "post_retire_sha256": ce.post_retire_sha256,
            "mode": ce.mode,
        }));
    }

    for sa in &plan.symlink_archives {
        fs::remove_file(&sa.orig_path)
            .map_err(|e| format!("Failed removing symlink '{}': {e}", sa.orig_path.display()))?;
        completed.push(sa.orig_path.to_string_lossy().into_owned());
        manifest_entries.push(json!({
            "kind": "symlink",
            "backup": sa.backup_rel,
            "original": sa.orig_path.to_string_lossy(),
            "original_sha256": sa.sha256,
            "post_retire_sha256": Value::Null,
        }));
    }

    for fa in &plan.file_archives {
        fs::remove_file(&fa.orig_path)
            .map_err(|e| format!("Failed removing '{}': {e}", fa.orig_path.display()))?;
        completed.push(fa.orig_path.to_string_lossy().into_owned());
        manifest_entries.push(json!({
            "kind": "move",
            "backup": fa.backup_rel,
            "original": fa.orig_path.to_string_lossy(),
            "original_sha256": fa.sha256,
            "post_retire_sha256": Value::Null,
            "mode": fa.mode,
        }));
    }

    for da in &plan.dir_archives {
        fs::remove_dir_all(&da.orig_path)
            .map_err(|e| format!("Failed removing '{}': {e}", da.orig_path.display()))?;
        completed.push(da.orig_path.to_string_lossy().into_owned());
        let file_hashes: Vec<Value> = da
            .files
            .iter()
            .map(|f| {
                json!({
                    "rel_path": f.rel_path,
                    "sha256": f.sha256,
                    "mode": f.mode,
                })
            })
            .collect();
        manifest_entries.push(json!({
            "kind": "move",
            "backup": da.backup_rel,
            "original": da.orig_path.to_string_lossy(),
            "original_files": file_hashes,
            "post_retire_sha256": Value::Null,
        }));
    }

    let manifest_val = json!({
        "version": RESTORE_MANIFEST_VERSION,
        "scope": plan.scope.kind_str(),
        "target_root": plan.target_root.to_string_lossy(),
        "created_at": now_unix_secs(),
        "restores": manifest_entries,
    });
    let mut bytes = serde_json::to_vec_pretty(&manifest_val)
        .map_err(|e| format!("Failed serializing {}: {e}", RESTORE_MANIFEST_FILENAME))?;
    bytes.push(b'\n');
    let mf_path = plan.backup_dir.join(RESTORE_MANIFEST_FILENAME);
    write_private_atomic(&mf_path, &bytes)
        .map_err(|e| format!("Failed writing '{}': {e}", mf_path.display()))?;
    completed.push(mf_path.to_string_lossy().into_owned());
    Ok(Some(mf_path))
}

#[derive(Debug, Clone)]
enum RestorePayload {
    Copy {
        backup_bytes: Vec<u8>,
        mode: u32,
        overwrite_backup_orig_bytes: Option<Vec<u8>>,
    },
    MoveFile {
        backup_bytes: Vec<u8>,
        mode: u32,
    },
    MoveDir {
        files: Vec<StagedDirFile>,
    },
    Symlink {
        link_target: String,
    },
}

#[derive(Debug, Clone)]
struct RestoreItemPlan {
    original: PathBuf,
    payload: RestorePayload,
}

pub struct RestorePlan {
    pub backup_dir: PathBuf,
    pub scope: InstallScope,
    pub data_dir: PathBuf,
    pub run_stamp: String,
    items: Vec<RestoreItemPlan>,
    rule_syncs: Vec<RuleSyncTarget>,
}

#[derive(Debug, Clone)]
enum RuleSyncTarget {
    GlobalRule {
        path: PathBuf,
        original_bytes: Vec<u8>,
        new_bytes: Vec<u8>,
        mode: u32,
        old_block_sha256: String,
        new_block_sha256: String,
        update_manifest_record: bool,
    },
    ProjectRule {
        path: PathBuf,
        original_bytes: Vec<u8>,
        new_bytes: Vec<u8>,
        mode: u32,
        new_file_sha256: String,
    },
}

pub struct RestoreOutcome {
    pub restored_paths: Vec<String>,
    pub rule_paths_updated: Vec<String>,
    pub backup_records: Vec<String>,
}

fn validate_safe_rel_backup_path(raw: &str) -> Result<PathBuf, InstallError> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err(InstallError::new(
            "INVALID_BACKUP_MANIFEST",
            format!("Invalid relative backup path '{raw}'."),
        ));
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        return Err(InstallError::new(
            "INVALID_BACKUP_MANIFEST",
            format!("Backup entry path '{raw}' must be relative, not absolute."),
        ));
    }
    let mut has_normal = false;
    for comp in p.components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            _ => {
                return Err(InstallError::new(
                    "INVALID_BACKUP_MANIFEST",
                    format!("Backup entry path '{raw}' contains forbidden path traversal."),
                ));
            }
        }
    }
    if !has_normal {
        return Err(InstallError::new(
            "INVALID_BACKUP_MANIFEST",
            format!("Backup entry path '{raw}' is empty."),
        ));
    }
    Ok(p.to_path_buf())
}

fn ensure_no_symlink_under_root(root: &Path, rel: &Path) -> Result<fs::Metadata, InstallError> {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        let md = fs::symlink_metadata(&cur).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                InstallError::new(
                    "MISSING_BACKUP_FILE",
                    format!("MISSING_BACKUP_FILE: '{}'", cur.display()),
                )
            } else {
                InstallError::new(
                    "INVALID_BACKUP_MANIFEST",
                    format!("Failed inspecting backup path '{}': {e}", cur.display()),
                )
            }
        })?;
        if md.file_type().is_symlink() {
            return Err(InstallError::new(
                "UNSAFE_TARGET_PATH",
                format!("Refusing symlink inside backup directory at '{}'", cur.display()),
            ));
        }
    }
    fs::symlink_metadata(&cur).map_err(|e| {
        InstallError::new(
            "MISSING_BACKUP_FILE",
            format!("MISSING_BACKUP_FILE: '{}': {e}", cur.display()),
        )
    })
}

fn is_allowlisted_restore_target(
    orig: &Path,
    scope: &InstallScope,
    root: &Path,
    kind: &str,
) -> bool {
    let exact_rels: Vec<PathBuf> = match kind {
        "copy" => {
            let mut out = Vec::new();
            let (js, tm, mds) = match scope {
                InstallScope::Global => (
                    global_json_rel_targets(),
                    global_toml_rel_targets(),
                    global_md_rel_targets(),
                ),
                InstallScope::Project(_) => (
                    project_json_rel_targets(),
                    project_toml_rel_targets(),
                    project_md_rel_targets(),
                ),
            };
            for r in js.iter().chain(tm.iter()).chain(mds.iter()) {
                out.push(root.join(r));
            }
            out
        }
        "move" | "symlink" => {
            let arts = match scope {
                InstallScope::Global => global_artifact_rel_targets(),
                InstallScope::Project(_) => project_artifact_rel_targets(),
            };
            arts.iter().map(|r| root.join(r)).collect()
        }
        _ => return false,
    };

    if exact_rels.iter().any(|cand| same_logical_path(orig, cand)) {
        return true;
    }

    if matches!(scope, InstallScope::Global) && matches!(kind, "move" | "symlink") {
        if let (Some(orig_par), Some(name)) = (orig.parent(), orig.file_name()) {
            let single_ok = !name.is_empty() && name != "." && name != "..";
            if single_ok {
                return global_mcp_cache_parent_rels()
                    .iter()
                    .any(|rel| same_logical_path(orig_par, &root.join(rel)));
            }
        }
    }
    false
}

fn verify_sha_field_if_present(
    item_obj: &Map<String, Value>,
    field: &str,
    actual_sha: &str,
    required: bool,
    context: &Path,
) -> Result<(), InstallError> {
    match item_obj.get(field) {
        Some(Value::String(expected)) => {
            if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(InstallError::new(
                    "INVALID_BACKUP_MANIFEST",
                    format!("Malformed '{field}' digest in restore manifest for '{}'.", context.display()),
                ));
            }
            if !expected.eq_ignore_ascii_case(actual_sha) {
                return Err(InstallError::new(
                    "BACKUP_CORRUPTED",
                    format!(
                        "Backup payload SHA-256 mismatch for '{}' (expected {}, actual {}).",
                        context.display(),
                        expected,
                        actual_sha
                    ),
                ));
            }
            Ok(())
        }
        Some(_) => Err(InstallError::new(
            "INVALID_BACKUP_MANIFEST",
            format!("Field '{field}' must be a hex SHA-256 string for '{}'.", context.display()),
        )),
        None if required => Err(InstallError::new(
            "INVALID_BACKUP_MANIFEST",
            format!("Versioned backup manifest missing required '{field}' for '{}'.", context.display()),
        )),
        None => Ok(()),
    }
}

pub fn handle_restore_graphify(bak_dir: &Path, force: bool, dry_run: bool, as_json: bool) -> ExitCode {
    let plan = match build_restore_plan(bak_dir, force) {
        Ok(p) => p,
        Err(e) => {
            crate::install::emit_install_err(as_json, e);
            return ExitCode::BadRequest;
        }
    };

    if dry_run {
        print_restore_report(&plan, None, true, as_json);
        return ExitCode::Ok;
    }

    match apply_restore_plan(&plan) {
        Ok(outcome) => {
            print_restore_report(&plan, Some(&outcome), false, as_json);
            ExitCode::Ok
        }
        Err(e) => {
            crate::install::emit_install_err(as_json, e);
            ExitCode::BadRequest
        }
    }
}

pub fn build_restore_plan(raw_bak_dir: &Path, force: bool) -> Result<RestorePlan, InstallError> {
    let expanded = expand_tilde(&raw_bak_dir.to_string_lossy());
    if expanded.to_string_lossy().is_empty()
        || expanded.to_string_lossy().contains('\0')
        || expanded
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(InstallError::new(
            "INVALID_BACKUP_MANIFEST",
            format!("Unsafe backup directory path '{}'.", expanded.display()),
        ));
    }
    let abs_bak = if expanded.is_absolute() {
        expanded
    } else {
        std::env::current_dir()
            .map_err(|e| InstallError::new("BAD_REQUEST", format!("Failed getting cwd: {e}")))?
            .join(expanded)
    };
    let root_md = fs::symlink_metadata(&abs_bak).map_err(|e| {
        InstallError::new(
            "BACKUP_NOT_FOUND",
            format!("Backup directory not found '{}': {e}", abs_bak.display()),
        )
    })?;
    if root_md.file_type().is_symlink() || !root_md.is_dir() {
        return Err(InstallError::new(
            "UNSAFE_TARGET_PATH",
            format!("Backup directory '{}' is a symlink or not a directory.", abs_bak.display()),
        ));
    }
    ensure_safe_directory_target(&abs_bak)?;

    let mf_path = abs_bak.join(RESTORE_MANIFEST_FILENAME);
    let mf_md = fs::symlink_metadata(&mf_path).map_err(|e| {
        InstallError::new(
            "INVALID_BACKUP_MANIFEST",
            format!(
                "restore_manifest.json not found in '{}': {e}",
                abs_bak.display()
            ),
        )
    })?;
    if mf_md.file_type().is_symlink() || !mf_md.is_file() {
        return Err(InstallError::new(
            "INVALID_BACKUP_MANIFEST",
            format!("restore_manifest.json in '{}' must be a regular file.", abs_bak.display()),
        ));
    }
    let mf_raw = fs::read_to_string(&mf_path).map_err(|e| {
        InstallError::new(
            "INVALID_BACKUP_MANIFEST",
            format!("Failed reading '{}': {e}", mf_path.display()),
        )
    })?;
    ensure_no_duplicate_json_keys(&mf_raw, &mf_path)
        .map_err(|msg| InstallError::new("INVALID_BACKUP_MANIFEST", msg))?;
    let mf_val: Value = serde_json::from_str(&mf_raw).map_err(|e| {
        InstallError::new(
            "INVALID_BACKUP_MANIFEST",
            format!("Invalid JSON in '{}': {e}", mf_path.display()),
        )
    })?;
    let mf_obj = mf_val.as_object().ok_or_else(|| {
        InstallError::new(
            "INVALID_BACKUP_MANIFEST",
            "restore_manifest.json root must be a JSON object.",
        )
    })?;

    let is_versioned = match mf_obj.get("version") {
        None => false,
        Some(Value::Number(n)) if n.as_u64() == Some(RESTORE_MANIFEST_VERSION) => true,
        Some(_) => {
            return Err(InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                "Unsupported restore_manifest.json version.",
            ))
        }
    };

    let scope_str = mf_obj
        .get("scope")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                "restore_manifest.json missing string 'scope'.",
            )
        })?;
    let home = resolve_home_dir();
    let home_canon = resolve_path_fail_closed(&home).map_err(|e| {
        InstallError::new("UNSAFE_TARGET_PATH", format!("Failed resolving HOME: {e}"))
    })?;

    let scope = match scope_str {
        "global" => {
            if let Some(tr_val) = mf_obj.get("target_root") {
                let tr = tr_val.as_str().ok_or_else(|| {
                    InstallError::new("INVALID_BACKUP_MANIFEST", "'target_root' must be a string.")
                })?;
                if !same_logical_path(Path::new(tr), &home) {
                    return Err(InstallError::new(
                        "INVALID_BACKUP_MANIFEST",
                        format!(
                            "Global restore_manifest target_root '{}' does not match HOME '{}'.",
                            tr,
                            home.display()
                        ),
                    ));
                }
            }
            InstallScope::Global
        }
        "project" => {
            let tr = mf_obj
                .get("target_root")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    InstallError::new(
                        "INVALID_BACKUP_MANIFEST",
                        "Project restore_manifest.json missing 'target_root'.",
                    )
                })?;
            let tp = Path::new(tr);
            if !tp.is_absolute()
                || tr.contains('\0')
                || tp
                    .components()
                    .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
            {
                return Err(InstallError::new(
                    "INVALID_BACKUP_MANIFEST",
                    format!("Unsafe project 'target_root' '{}'.", tr),
                ));
            }
            let canon = resolve_path_fail_closed(tp).map_err(|e| {
                InstallError::new("UNSAFE_TARGET_PATH", format!("Failed resolving target_root: {e}"))
            })?;
            if !canon.is_dir() {
                return Err(InstallError::new(
                    "INVALID_BACKUP_MANIFEST",
                    format!("Project target_root '{}' does not exist.", tr),
                ));
            }
            InstallScope::Project(canon)
        }
        other => {
            return Err(InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                format!("Invalid scope '{other}' in restore_manifest.json."),
            ))
        }
    };

    let scope_root = match &scope {
        InstallScope::Global => home_canon.clone(),
        InstallScope::Project(p) => p.clone(),
    };
    let paths = ResolvedPaths::resolve(scope.project_root());
    check_not_protected_path(&scope_root, &paths, &home, &scope)?;

    let restores_arr = mf_obj
        .get("restores")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                "restore_manifest.json missing 'restores' array.",
            )
        })?;

    let mut seen_originals: Vec<PathBuf> = Vec::new();
    let mut items = Vec::with_capacity(restores_arr.len());
    let mut conflicts: Vec<(&'static str, String)> = Vec::new();

    for entry in restores_arr {
        let obj = entry.as_object().ok_or_else(|| {
            InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                "Each entry in 'restores' must be a JSON object.",
            )
        })?;
        let kind = obj.get("kind").and_then(Value::as_str).ok_or_else(|| {
            InstallError::new("INVALID_BACKUP_MANIFEST", "Restore entry missing string 'kind'.")
        })?;
        if !matches!(kind, "copy" | "move" | "symlink") {
            return Err(InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                format!("Unsupported restore entry kind '{kind}'."),
            ));
        }
        let backup_raw = obj.get("backup").and_then(Value::as_str).ok_or_else(|| {
            InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                "Restore entry missing string 'backup'.",
            )
        })?;
        let orig_raw = obj.get("original").and_then(Value::as_str).ok_or_else(|| {
            InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                "Restore entry missing string 'original'.",
            )
        })?;
        if orig_raw.is_empty() || orig_raw.contains('\0') {
            return Err(InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                "Restore entry has empty or invalid 'original' path.",
            ));
        }

        let orig = PathBuf::from(orig_raw);
        if !orig.is_absolute()
            || orig
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err(InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                format!("Unsafe restore 'original' path '{}'.", orig.display()),
            ));
        }
        if seen_originals.iter().any(|p| same_logical_path(p, &orig)) {
            return Err(InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                format!("Duplicate restore target '{}' in manifest.", orig.display()),
            ));
        }
        seen_originals.push(orig.clone());

        check_not_protected_path(&orig, &paths, &home, &scope)?;
        if let Some(par) = orig.parent() {
            ensure_safe_directory_target(par)?;
        }
        if !is_allowlisted_restore_target(&orig, &scope, &scope_root, kind) {
            return Err(InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                format!(
                    "Restore target '{}' is outside allowlisted Graphify integration scope.",
                    orig.display()
                ),
            ));
        }

        let rel_bak = validate_safe_rel_backup_path(backup_raw)?;
        let bak_md = ensure_no_symlink_under_root(&abs_bak, &rel_bak)?;
        let bak_path = abs_bak.join(&rel_bak);

        let entry_mode = match obj.get("mode") {
            None => None,
            Some(Value::Number(n)) => {
                let raw_mode = n.as_u64().ok_or_else(|| {
                    InstallError::new("INVALID_BACKUP_MANIFEST", "Invalid negative mode.")
                })?;
                if raw_mode > 0o777 {
                    return Err(InstallError::new(
                        "INVALID_BACKUP_MANIFEST",
                        format!("Out-of-range POSIX mode {raw_mode:o} in restore manifest."),
                    ));
                }
                Some(raw_mode as u32)
            }
            Some(_) => {
                return Err(InstallError::new(
                    "INVALID_BACKUP_MANIFEST",
                    "Restore entry 'mode' must be an integer.",
                ));
            }
        };

        let payload = match kind {
            "copy" => {
                if !bak_md.is_file() {
                    return Err(InstallError::new(
                        "INVALID_BACKUP_MANIFEST",
                        format!("Copy backup '{}' must be a regular file.", bak_path.display()),
                    ));
                }
                let bytes = fs::read(&bak_path).map_err(|e| {
                    InstallError::new(
                        "BACKUP_CORRUPTED",
                        format!("Failed reading backup '{}': {e}", bak_path.display()),
                    )
                })?;
                let actual_sha = sha256_hex(&bytes);
                verify_sha_field_if_present(
                    obj,
                    "original_sha256",
                    &actual_sha,
                    is_versioned,
                    &bak_path,
                )?;

                ensure_safe_file_target(&orig)?;
                let mut overwrite_orig_bytes = None;
                let live_orig_bytes = match fs::symlink_metadata(&orig) {
                    Ok(md) => {
                        if md.file_type().is_symlink() || !md.is_file() {
                            return Err(InstallError::new(
                                "UNSAFE_TARGET_PATH",
                                format!("Refusing non-regular file at '{}'.", orig.display()),
                            ));
                        }
                        let raw = fs::read(&orig).map_err(|e| {
                            InstallError::new(
                                "UNSAFE_TARGET_PATH",
                                format!("Failed reading '{}': {e}", orig.display()),
                            )
                        })?;
                        Some(raw)
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => {
                        return Err(InstallError::new(
                            "UNSAFE_TARGET_PATH",
                            format!("Failed inspecting '{}': {e}", orig.display()),
                        ))
                    }
                };
                let cur_sha = live_orig_bytes.as_deref().map(sha256_hex);

                match obj.get("post_retire_sha256") {
                    Some(Value::String(exp_sha)) => {
                        if exp_sha.len() != 64 || !exp_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return Err(InstallError::new(
                                "INVALID_BACKUP_MANIFEST",
                                format!("Malformed post_retire_sha256 for '{}'.", orig.display()),
                            ));
                        }
                        if cur_sha
                            .as_deref()
                            .is_none_or(|c| !c.eq_ignore_ascii_case(exp_sha))
                        {
                            if !force {
                                conflicts.push((
                                    "RESTORE_CONFLICT",
                                    format!(
                                        "RESTORE_CONFLICT: '{}' was modified after retirement",
                                        orig.display()
                                    ),
                                ));
                            } else {
                                overwrite_orig_bytes = live_orig_bytes;
                            }
                        }
                    }
                    Some(Value::Null) | None => {
                        if is_versioned {
                            return Err(InstallError::new(
                                "INVALID_BACKUP_MANIFEST",
                                format!(
                                    "Versioned copy entry '{}' missing 'post_retire_sha256'.",
                                    orig.display()
                                ),
                            ));
                        }
                        if live_orig_bytes.is_some() {
                            if !force {
                                conflicts.push((
                                    "LEGACY_BACKUP_UNVERIFIED",
                                    format!(
                                        "LEGACY_BACKUP_UNVERIFIED: '{}' has no post_retire_sha256 fingerprint (pass --force to overwrite)",
                                        orig.display()
                                    ),
                                ));
                            } else {
                                overwrite_orig_bytes = live_orig_bytes;
                            }
                        }
                    }
                    Some(_) => {
                        return Err(InstallError::new(
                            "INVALID_BACKUP_MANIFEST",
                            format!(
                                "Field 'post_retire_sha256' for '{}' must be a string or null.",
                                orig.display()
                            ),
                        ));
                    }
                }

                let live_mode = fs::symlink_metadata(&orig)
                    .ok()
                    .map(|m| mode_or_default(&m, 0o644))
                    .unwrap_or(0o644);
                RestorePayload::Copy {
                    backup_bytes: bytes,
                    mode: entry_mode.unwrap_or(live_mode),
                    overwrite_backup_orig_bytes: overwrite_orig_bytes,
                }
            }
            "symlink" => {
                if matches!(obj.get("post_retire_sha256"), Some(v) if !v.is_null()) {
                    return Err(InstallError::new(
                        "INVALID_BACKUP_MANIFEST",
                        format!("Symlink entry '{}' cannot expect live post_retire_sha256.", orig.display()),
                    ));
                }
                if !bak_md.is_file() {
                    return Err(InstallError::new(
                        "INVALID_BACKUP_MANIFEST",
                        format!("Symlink backup '{}' must be a regular file.", bak_path.display()),
                    ));
                }
                let raw_link = fs::read_to_string(&bak_path).map_err(|e| {
                    InstallError::new(
                        "BACKUP_CORRUPTED",
                        format!("Failed reading symlink backup '{}': {e}", bak_path.display()),
                    )
                })?;
                let target_str = raw_link.trim().to_string();
                if target_str.is_empty() || target_str.contains('\0') || target_str.contains('\n') {
                    return Err(InstallError::new(
                        "BACKUP_CORRUPTED",
                        format!("Invalid symlink target inside '{}'.", bak_path.display()),
                    ));
                }
                verify_sha_field_if_present(
                    obj,
                    "original_sha256",
                    &sha256_hex(target_str.as_bytes()),
                    is_versioned,
                    &bak_path,
                )?;
                let target_p = Path::new(&target_str);
                let check_target = if target_p.is_absolute() {
                    target_p.to_path_buf()
                } else if let Some(par) = orig.parent() {
                    par.join(target_p)
                } else {
                    target_p.to_path_buf()
                };
                check_not_protected_path(&check_target, &paths, &home, &scope)?;
                if fs::symlink_metadata(&orig).is_ok() {
                    conflicts.push((
                        "RESTORE_CONFLICT",
                        format!(
                            "RESTORE_CONFLICT: '{}' already exists (recreated after retirement)",
                            orig.display()
                        ),
                    ));
                }
                RestorePayload::Symlink {
                    link_target: target_str,
                }
            }
            "move" => {
                if matches!(obj.get("post_retire_sha256"), Some(v) if !v.is_null()) {
                    return Err(InstallError::new(
                        "INVALID_BACKUP_MANIFEST",
                        format!("Move entry '{}' cannot expect live post_retire_sha256.", orig.display()),
                    ));
                }
                if fs::symlink_metadata(&orig).is_ok() {
                    conflicts.push((
                        "RESTORE_CONFLICT",
                        format!(
                            "RESTORE_CONFLICT: '{}' already exists (recreated after retirement)",
                            orig.display()
                        ),
                    ));
                }
                if bak_md.is_dir() {
                    let files = collect_dir_files_checked(&bak_path)?;
                    if let Some(expected_val) = obj.get("original_files") {
                        let expected_arr = expected_val.as_array().ok_or_else(|| {
                            InstallError::new(
                                "INVALID_BACKUP_MANIFEST",
                                "'original_files' must be an array.",
                            )
                        })?;
                        if expected_arr.len() != files.len() {
                            return Err(InstallError::new(
                                "BACKUP_CORRUPTED",
                                format!(
                                    "Backup directory '{}' file count mismatch ({} vs expected {}).",
                                    bak_path.display(),
                                    files.len(),
                                    expected_arr.len()
                                ),
                            ));
                        }
                        let actual_map: HashMap<&str, &StagedDirFile> = files
                            .iter()
                            .map(|f| (f.rel_path.as_str(), f))
                            .collect();
                        for exp in expected_arr {
                            let eobj = exp.as_object().ok_or_else(|| {
                                InstallError::new(
                                    "INVALID_BACKUP_MANIFEST",
                                    "Invalid entry in 'original_files'.",
                                )
                            })?;
                            let rp = eobj
                                .get("rel_path")
                                .and_then(Value::as_str)
                                .ok_or_else(|| {
                                    InstallError::new(
                                        "INVALID_BACKUP_MANIFEST",
                                        "Missing 'rel_path' in 'original_files'.",
                                    )
                                })?;
                            let esha = eobj
                                .get("sha256")
                                .and_then(Value::as_str)
                                .ok_or_else(|| {
                                    InstallError::new(
                                        "INVALID_BACKUP_MANIFEST",
                                        "Missing 'sha256' in 'original_files'.",
                                    )
                                })?;
                            let Some(actual) = actual_map.get(rp) else {
                                return Err(InstallError::new(
                                    "BACKUP_CORRUPTED",
                                    format!("Missing file '{rp}' in backup dir '{}'.", bak_path.display()),
                                ));
                            };
                            if !actual.sha256.eq_ignore_ascii_case(esha) {
                                return Err(InstallError::new(
                                    "BACKUP_CORRUPTED",
                                    format!(
                                        "Checksum mismatch for '{rp}' in backup dir '{}'.",
                                        bak_path.display()
                                    ),
                                ));
                            }
                        }
                    } else if is_versioned {
                        return Err(InstallError::new(
                            "INVALID_BACKUP_MANIFEST",
                            format!(
                                "Versioned move directory '{}' missing 'original_files'.",
                                bak_path.display()
                            ),
                        ));
                    }
                    RestorePayload::MoveDir { files }
                } else if bak_md.is_file() {
                    let bytes = fs::read(&bak_path).map_err(|e| {
                        InstallError::new(
                            "BACKUP_CORRUPTED",
                            format!("Failed reading '{}': {e}", bak_path.display()),
                        )
                    })?;
                    verify_sha_field_if_present(
                        obj,
                        "original_sha256",
                        &sha256_hex(&bytes),
                        is_versioned,
                        &bak_path,
                    )?;
                    RestorePayload::MoveFile {
                        backup_bytes: bytes,
                        mode: entry_mode.unwrap_or_else(|| mode_or_default(&bak_md, 0o644)),
                    }
                } else {
                    return Err(InstallError::new(
                        "INVALID_BACKUP_MANIFEST",
                        format!("Unsupported backup filesystem entry at '{}'.", bak_path.display()),
                    ));
                }
            }
            _ => unreachable!(),
        };

        items.push(RestoreItemPlan {
            original: orig,
            payload,
        });
    }

    if !conflicts.is_empty() {
        let primary_code = if conflicts
            .iter()
            .any(|(c, _)| *c == "LEGACY_BACKUP_UNVERIFIED")
        {
            "LEGACY_BACKUP_UNVERIFIED"
        } else {
            "RESTORE_CONFLICT"
        };
        let msgs: Vec<&str> = conflicts.iter().map(|(_, m)| m.as_str()).collect();
        let conflict_details: Vec<Value> = conflicts
            .iter()
            .map(|(c, m)| json!({ "code": c, "message": m }))
            .collect();
        return Err(InstallError::new(
            primary_code,
            format!(
                "{} Aborting restore with zero files modified.",
                msgs.join("; ")
            ),
        )
        .with_details(json!({ "conflicts": conflict_details })));
    }

    let copy_final_contents: HashMap<PathBuf, Vec<u8>> = items
        .iter()
        .filter_map(|it| match &it.payload {
            RestorePayload::Copy { backup_bytes, .. } => Some((it.original.clone(), backup_bytes.clone())),
            _ => None,
        })
        .collect();
    let rule_syncs = plan_post_restore_rule_sync(&scope, &home, &paths, &copy_final_contents)?;

    Ok(RestorePlan {
        backup_dir: abs_bak,
        scope,
        data_dir: paths.data_dir,
        run_stamp: format!("{}", now_unix_secs() as u64),
        items,
        rule_syncs,
    })
}

fn plan_post_restore_rule_sync(
    scope: &InstallScope,
    home: &Path,
    paths: &ResolvedPaths,
    restored_copy_bytes: &HashMap<PathBuf, Vec<u8>>,
) -> Result<Vec<RuleSyncTarget>, InstallError> {
    let manifest_path = manifest_path_for(&paths.data_dir, scope);
    let manifest_opt = load_manifest(&manifest_path)
        .map_err(|msg| InstallError::new("INVALID_MANIFEST", msg))?;

    let bin_cmd = match &manifest_opt {
        Some(m) => quote_cli_arg(Path::new(&m.binary.path))
            .map_err(|msg| InstallError::new("INVALID_MANIFEST", msg))?,
        None => BinaryIdentity::current().as_str().to_string(),
    };
    let skill_root = format_skill_root(scope);
    let mut out = Vec::new();

    match scope {
        InstallScope::Global => {
            let unretired_block = always_on_rule_block_variant(&bin_cmd, &skill_root, false);
            let new_block_sha = sha256_hex(unretired_block.as_bytes());

            let owned_rule_map: HashMap<String, String> = manifest_opt
                .as_ref()
                .map(|m| {
                    m.owned_rule_blocks
                        .iter()
                        .map(|r| (r.path.clone(), r.block_sha256.clone()))
                        .collect()
                })
                .unwrap_or_default();

            let mut targets = global_rule_targets(home);
            for extra in global_rule_uninstall_extra_targets(home) {
                if !targets.contains(&extra) {
                    targets.push(extra);
                }
            }

            for rf in targets {
                ensure_safe_file_target(&rf)?;
                let (text, mode) = if let Some(b) = restored_copy_bytes
                    .iter()
                    .find(|(p, _)| same_logical_path(p, &rf))
                    .map(|(_, b)| b)
                {
                    let s = String::from_utf8(b.clone()).map_err(|e| {
                        InstallError::new(
                            "MALFORMED_HOST_CONFIG",
                            format!("Invalid UTF-8 in restored rule '{}': {e}", rf.display()),
                        )
                    })?;
                    let live_mode = fs::symlink_metadata(&rf)
                        .ok()
                        .map(|m| mode_or_default(&m, 0o644))
                        .unwrap_or(0o644);
                    (s, live_mode)
                } else {
                    let Some((s, mode_opt)) = read_existing_regular_text(&rf)
                        .map_err(|msg| InstallError::new("AMBIGUOUS_HOST_CONFIG", msg))?
                    else {
                        continue;
                    };
                    (s, mode_opt.unwrap_or(0o644))
                };

                let Some((s_idx, e_idx)) = find_unique_rule_block(&text, &rf)
                    .map_err(|msg| InstallError::new("AMBIGUOUS_HOST_CONFIG", msg))?
                else {
                    continue;
                };
                let cur_block = &text[s_idx..e_idx];
                let cur_sha = sha256_hex(cur_block.as_bytes());
                let manifest_rec = owned_rule_map
                    .iter()
                    .find(|(k, _)| same_logical_path(Path::new(k), &rf));
                let is_owned_match = manifest_rec.is_some_and(|(_, sha)| sha == &cur_sha);
                let is_unmodified_retired_fallback = manifest_rec.is_none()
                    && cur_block.contains("Always-On Suite")
                    && cur_block.contains("NEVER invoke standalone");
                if !is_owned_match && !is_unmodified_retired_fallback {
                    continue;
                }
                if cur_sha == new_block_sha {
                    continue;
                }

                let mut updated = String::with_capacity(text.len() + unretired_block.len());
                updated.push_str(&text[..s_idx]);
                updated.push_str(&unretired_block);
                updated.push_str(&text[e_idx..]);
                let orig_bytes = text.into_bytes();
                let new_bytes = updated.into_bytes();
                if orig_bytes != new_bytes {
                    out.push(RuleSyncTarget::GlobalRule {
                        path: rf,
                        original_bytes: orig_bytes,
                        new_bytes,
                        mode,
                        old_block_sha256: cur_sha,
                        new_block_sha256: new_block_sha.clone(),
                        update_manifest_record: is_owned_match,
                    });
                }
            }
        }
        InstallScope::Project(proj) => {
            let Some(ref manifest) = manifest_opt else {
                return Ok(Vec::new());
            };
            let retired_rule = render_project_locate_rule(&bin_cmd, &skill_root, true);
            let retired_sha = sha256_hex(retired_rule.as_bytes());
            let default_rule = render_project_locate_rule(&bin_cmd, &skill_root, false);
            let default_sha = sha256_hex(default_rule.as_bytes());

            for agent in [".agents", ".devin", ".claude"] {
                let rp = proj.join(agent).join("rules").join("locate.md");
                ensure_safe_file_target(&rp)?;
                let Some(owned) = manifest
                    .owned_files
                    .iter()
                    .find(|f| same_logical_path(Path::new(&f.path), &rp))
                else {
                    continue;
                };
                if owned.sha256 != retired_sha {
                    continue;
                }
                let Some((live_text, mode_opt)) = read_existing_regular_text(&rp)
                    .map_err(|msg| InstallError::new("MALFORMED_HOST_CONFIG", msg))?
                else {
                    continue;
                };
                let orig_bytes = live_text.into_bytes();
                if sha256_hex(&orig_bytes) != retired_sha {
                    continue;
                }
                out.push(RuleSyncTarget::ProjectRule {
                    path: rp,
                    original_bytes: orig_bytes,
                    new_bytes: default_rule.as_bytes().to_vec(),
                    mode: mode_opt.unwrap_or(0o644),
                    new_file_sha256: default_sha.clone(),
                });
            }
        }
    }

    Ok(out)
}

pub fn apply_restore_plan(plan: &RestorePlan) -> Result<RestoreOutcome, InstallError> {
    // Phase B: Create backups of overwritten target files & updated rules BEFORE any write.
    let mut pending_backups = Vec::new();
    let mut need_subdir = false;
    for item in &plan.items {
        if let RestorePayload::Copy {
            overwrite_backup_orig_bytes: Some(orig_bytes),
            ..
        } = &item.payload
        {
            need_subdir = true;
            pending_backups.push((item.original.clone(), orig_bytes.clone()));
        }
    }
    for rs in &plan.rule_syncs {
        need_subdir = true;
        match rs {
            RuleSyncTarget::GlobalRule {
                path,
                original_bytes,
                ..
            }
            | RuleSyncTarget::ProjectRule {
                path,
                original_bytes,
                ..
            } => pending_backups.push((path.clone(), original_bytes.clone())),
        }
    }

    let created_backups = if need_subdir {
        let subdir =
            crate::install::unique_private_backup_subdir(&plan.data_dir, "restore", &plan.run_stamp);
        let mapped: Vec<PendingBackup> = pending_backups
            .into_iter()
            .enumerate()
            .map(|(idx, (orig_path, orig_bytes))| {
                let base = orig_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("file");
                PendingBackup {
                    kind: PendingBackupKind::PrivateSubdir {
                        subdir: subdir.clone(),
                        file_name: format!("{idx:03}_{base}"),
                        orig_path,
                    },
                    orig_bytes,
                }
            })
            .collect();
        write_pending_backups(&plan.data_dir, &plan.run_stamp, mapped)?
    } else {
        Vec::new()
    };

    // Phase C: Apply validated restore writes atomically.
    let mut restored_paths = Vec::with_capacity(plan.items.len());
    for item in &plan.items {
        if let Some(par) = item.original.parent() {
            ensure_safe_directory_target(par)?;
        }
        match &item.payload {
            RestorePayload::Copy {
                backup_bytes,
                mode,
                ..
            } => {
                write_atomic_mode(&item.original, backup_bytes, Some(*mode)).map_err(|e| {
                    InstallError::new(
                        "WRITE_FAILED",
                        format!("Failed restoring '{}': {e}", item.original.display()),
                    )
                })?;
            }
            RestorePayload::MoveFile { backup_bytes, mode } => {
                write_atomic_mode(&item.original, backup_bytes, Some(*mode)).map_err(|e| {
                    InstallError::new(
                        "WRITE_FAILED",
                        format!("Failed restoring '{}': {e}", item.original.display()),
                    )
                })?;
            }
            RestorePayload::MoveDir { files } => {
                fs::create_dir_all(&item.original).map_err(|e| {
                    InstallError::new(
                        "WRITE_FAILED",
                        format!("Failed creating directory '{}': {e}", item.original.display()),
                    )
                })?;
                for f in files {
                    let dst = item.original.join(&f.rel_path);
                    write_atomic_mode(&dst, &f.bytes, Some(f.mode)).map_err(|e| {
                        InstallError::new(
                            "WRITE_FAILED",
                            format!("Failed restoring '{}': {e}", dst.display()),
                        )
                    })?;
                }
            }
            RestorePayload::Symlink { link_target } => {
                if let Some(par) = item.original.parent() {
                    fs::create_dir_all(par).map_err(|e| {
                        InstallError::new(
                            "WRITE_FAILED",
                            format!("Failed creating parent '{}': {e}", par.display()),
                        )
                    })?;
                }
                create_symlink(&item.original, Path::new(link_target)).map_err(|e| {
                    InstallError::new(
                        "WRITE_FAILED",
                        format!("Failed restoring symlink '{}': {e}", item.original.display()),
                    )
                })?;
            }
        }
        restored_paths.push(item.original.to_string_lossy().into_owned());
    }

    let mut rule_paths_updated = Vec::new();
    let mf_path = manifest_path_for(&plan.data_dir, &plan.scope);
    let mut updated_manifest = load_manifest(&mf_path)
        .map_err(|msg| InstallError::new("INVALID_MANIFEST", msg))?;
    let mut manifest_dirty = false;

    for rs in &plan.rule_syncs {
        match rs {
            RuleSyncTarget::GlobalRule {
                path,
                new_bytes,
                mode,
                old_block_sha256,
                new_block_sha256,
                update_manifest_record,
                ..
            } => {
                write_atomic_mode(path, new_bytes, Some(*mode)).map_err(|e| {
                    InstallError::new(
                        "WRITE_FAILED",
                        format!("Failed syncing rule '{}': {e}", path.display()),
                    )
                })?;
                rule_paths_updated.push(path.to_string_lossy().into_owned());
                if *update_manifest_record {
                    if let Some(ref mut m) = updated_manifest {
                        for rec in &mut m.owned_rule_blocks {
                            if same_logical_path(Path::new(&rec.path), path)
                                && rec.block_sha256 == *old_block_sha256
                            {
                                rec.block_sha256 = new_block_sha256.clone();
                                manifest_dirty = true;
                            }
                        }
                    }
                }
            }
            RuleSyncTarget::ProjectRule {
                path,
                new_bytes,
                mode,
                new_file_sha256,
                ..
            } => {
                write_atomic_mode(path, new_bytes, Some(*mode)).map_err(|e| {
                    InstallError::new(
                        "WRITE_FAILED",
                        format!("Failed syncing rule '{}': {e}", path.display()),
                    )
                })?;
                rule_paths_updated.push(path.to_string_lossy().into_owned());
                if let Some(ref mut m) = updated_manifest {
                    for rec in &mut m.owned_files {
                        if same_logical_path(Path::new(&rec.path), path) {
                            rec.sha256 = new_file_sha256.clone();
                            manifest_dirty = true;
                        }
                    }
                }
            }
        }
    }

    if manifest_dirty {
        if let Some(ref m) = updated_manifest {
            save_manifest(&mf_path, m).map_err(|msg| InstallError::new("WRITE_FAILED", msg))?;
        }
    }

    Ok(RestoreOutcome {
        restored_paths,
        rule_paths_updated,
        backup_records: created_backups.into_iter().map(|b| b.backup_path).collect(),
    })
}

#[cfg(unix)]
fn create_symlink(link_path: &Path, target: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link_path)
}

#[cfg(not(unix))]
fn create_symlink(link_path: &Path, target: &Path) -> std::io::Result<()> {
    if target.is_dir() {
        std::os::windows::fs::symlink_dir(target, link_path)
    } else {
        std::os::windows::fs::symlink_file(target, link_path)
    }
}

fn print_restore_report(
    plan: &RestorePlan,
    outcome: Option<&RestoreOutcome>,
    dry_run: bool,
    as_json: bool,
) {
    let restored: Vec<String> = outcome
        .map(|o| o.restored_paths.clone())
        .unwrap_or_else(|| {
            plan.items
                .iter()
                .map(|i| i.original.to_string_lossy().into_owned())
                .collect()
        });
    let rule_paths: Vec<String> = outcome
        .map(|o| o.rule_paths_updated.clone())
        .unwrap_or_else(|| {
            plan.rule_syncs
                .iter()
                .map(|r| match r {
                    RuleSyncTarget::GlobalRule { path, .. }
                    | RuleSyncTarget::ProjectRule { path, .. } => {
                        path.to_string_lossy().into_owned()
                    }
                })
                .collect()
        });
    let backups: Vec<String> = outcome
        .map(|o| o.backup_records.clone())
        .unwrap_or_default();

    if as_json {
        let out = json!({
            "ok": true,
            "mode": "restore_standalone_graphify",
            "dry_run": dry_run,
            "backup_dir": plan.backup_dir,
            "scope": plan.scope.kind_str(),
            "project_root": plan.scope.project_root(),
            "restored_count": restored.len(),
            "restored": restored,
            "rule_blocks_updated": rule_paths,
            "backups": backups,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        return;
    }

    let prefix = if dry_run { "[dry-run:restore-graphify] " } else { "[restore-graphify] " };
    println!(
        "{prefix}Restored {} item(s) from {} (scope={})",
        restored.len(),
        plan.backup_dir.display(),
        plan.scope.kind_str()
    );
    for r in &restored {
        println!("{prefix}restored: {r}");
    }
    for rp in &rule_paths {
        println!("{prefix}rule_updated: {rp}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standalone_graphify_cmd_and_mcp_detectors_are_strictly_bounded() {
        assert!(is_standalone_graphify_cmd("graphify hook pre-tool"));
        assert!(is_standalone_graphify_cmd("/usr/local/bin/graphify hook"));
        assert!(is_standalone_graphify_cmd("uv run --with graphifyy -m graphify.serve"));
        assert!(!is_standalone_graphify_cmd("python3 /usr/local/bin/my_guard.py"));
        assert!(!is_standalone_graphify_cmd("/usr/local/bin/custom-graphify-hook.sh"));
        assert!(!is_standalone_graphify_cmd("/Users/alice/graphify/app/my_hook.sh"));
        assert!(!is_standalone_graphify_cmd("~/.agents/skills/jev/scripts/anchor.py hook"));
        assert!(!is_standalone_graphify_cmd("\"/tmp/graphify test/bin/jev\" hook"));
        assert!(!is_standalone_graphify_cmd("jev hook"));
        assert!(!is_standalone_graphify_cmd("jev-offline hook"));

        assert!(is_graphify_mcp_server(
            "uv",
            &["run".into(), "-m".into(), "graphify.serve".into()]
        ));
        assert!(is_graphify_mcp_server(
            "uv",
            &["run".into(), "--with".into(), "graphifyy".into()]
        ));
        assert!(is_graphify_mcp_server(
            "/opt/bin/graphify",
            &["serve".into()]
        ));
        assert!(!is_graphify_mcp_server(
            "custom-analytics",
            &["--port".into(), "9000".into()]
        ));
        assert!(!is_graphify_mcp_server(
            "custom-graphify-analytics",
            &["--port".into(), "9000".into()]
        ));

        assert!(is_graphify_exec_permission("Exec(graphify)"));
        assert!(is_graphify_exec_permission("  exec ( graphifyy )"));
        assert!(is_graphify_exec_permission(
            "Exec(/repo/graphify-out/.graphify_python -m foo)"
        ));
        assert!(!is_graphify_exec_permission("Exec(pytest)"));
        assert!(!is_graphify_exec_permission("Exec(my-graphify)"));
        assert!(!is_graphify_exec_permission("Exec(graphify_custom)"));
    }

    #[test]
    fn md_section_and_toml_stripping_preserve_fences_h1_comments_and_custom_servers() {
        let md = "\
# Project\n\n\
```md\n\
<!-- graphify -->\n\
example only\n\
<!-- /graphify -->\n\
```\n\n\
```md\n\
## graphify\n\
fenced example\n\
```\n\n\
<!-- graphify -->\n\
Remove this real block\n\
<!-- /graphify -->\n\n\
## graphify\n\
Use graphify query on graphify-out/.\n\n\
# Unrelated heading\n\
Preserve this rule.\n\n\
## Custom Section\n\
Keep me too.\n";
        let cleaned = strip_graphify_md_section_safe(md);
        assert!(cleaned.contains("example only"));
        assert!(cleaned.contains("fenced example"));
        assert!(cleaned.contains("# Project"));
        assert!(cleaned.contains("# Unrelated heading"));
        assert!(cleaned.contains("Preserve this rule."));
        assert!(cleaned.contains("## Custom Section"));
        assert!(cleaned.contains("Keep me too."));
        assert!(!cleaned.contains("Remove this real block"));
        assert!(!cleaned.contains("Use graphify query"));

        let unclosed_md = "# Keep\n<!-- graphify -->\nUnclosed must be preserved\n";
        assert_eq!(strip_graphify_md_section_safe(unclosed_md), unclosed_md);

        let toml = "\
# Codex config\n\
model = \"gpt-5\"\n\n\
[mcp_servers.my-graphify-analytics]\n\
command = \"custom-graphify-analytics\"\n\
args = [\"--port\", \"9000\"]\n\n\
[mcp_servers.graphify_real]\n\
command = \"uv\"\n\
args = [\n\
  \"run\",\n\
  \"-m\",\n\
  \"graphify.serve\"\n\
]\n\n\
[mcp_servers.other]\n\
command = \"other\"\n";
        let (toml_cleaned, changed) = strip_graphify_toml_mcp(toml);
        assert!(changed);
        assert!(toml_cleaned.contains("# Codex config"));
        assert!(toml_cleaned.contains("[mcp_servers.my-graphify-analytics]"));
        assert!(toml_cleaned.contains("[mcp_servers.other]"));
        assert!(!toml_cleaned.contains("[mcp_servers.graphify_real]"));
    }

    #[test]
    fn restore_safety_rejects_traversal_symlink_tamper_and_protected_even_with_force() {
        let tmp = tempfile::tempdir().unwrap();
        let bak = tmp.path().join("bak");
        fs::create_dir_all(&bak).unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let cfg = tmp.path().join("cfg");
        let data = tmp.path().join("data");
        let cache = tmp.path().join("cache");
        fs::create_dir_all(&cfg).unwrap();
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&cache).unwrap();

        // Test relative backup path validation directly
        assert!(validate_safe_rel_backup_path("../escape").is_err());
        assert!(validate_safe_rel_backup_path("/abs/escape").is_err());
        assert!(validate_safe_rel_backup_path("ok_entry.bak").is_ok());

        // Symlink inside backup dir must fail closed
        #[cfg(unix)]
        {
            fs::write(tmp.path().join("secret.txt"), b"top-secret").unwrap();
            std::os::unix::fs::symlink(tmp.path().join("secret.txt"), bak.join("evil.bak")).unwrap();
            let err = ensure_no_symlink_under_root(&bak, Path::new("evil.bak")).unwrap_err();
            assert_eq!(err.code, "UNSAFE_TARGET_PATH");
        }

        // Tampered original_sha256 must fail even when force=true
        let mut obj = Map::new();
        obj.insert("original_sha256".into(), json!("0".repeat(64)));
        let err = verify_sha_field_if_present(
            &obj,
            "original_sha256",
            &sha256_hex(b"modified"),
            true,
            Path::new("/tmp/bak/x"),
        )
        .unwrap_err();
        assert_eq!(err.code, "BACKUP_CORRUPTED");

        // Protected & non-allowlisted destinations must fail allowlist check
        let scope = InstallScope::Global;
        assert!(!is_allowlisted_restore_target(
            &home.join(".bashrc"),
            &scope,
            &home,
            "copy"
        ));
        assert!(is_allowlisted_restore_target(
            &home.join(".gemini/antigravity/mcp_config.json"),
            &scope,
            &home,
            "copy"
        ));
    }
}
