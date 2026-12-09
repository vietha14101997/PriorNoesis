use crate::install::assets::{
    always_on_rule_block_variant, quote_cli_arg, render_project_locate_rule, BinaryIdentity,
};
use crate::install::hosts::{
    ensure_no_duplicate_json_keys, find_unique_rule_block, read_existing_regular_text,
    render_upserted_rule_block_text, PlannedHookMutation, RuleBlockPlan,
};
use crate::install::manifest::{load_manifest, manifest_path_for, save_manifest, InstallScope};
use crate::install::{
    check_not_protected_path, ensure_safe_directory_target, ensure_safe_file_target,
    format_skill_root, partial_apply_error, revalidate_existing_with_sha, same_logical_path,
    unique_private_backup_subdir, validate_manifest_for_scope, validate_sha256_hex,
    write_pending_backups, InstallError, PendingBackup, PendingBackupKind,
};
use priornoesis_core::paths::{
    current_euid, expand_tilde, resolve_home_dir, resolve_path_fail_closed, sha256_hex,
    validate_existing_file_security, write_atomic_mode, write_private_atomic, ResolvedPaths,
};
use priornoesis_core::{now_unix_secs, ExitCode};
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

const RESTORE_MANIFEST_FILENAME: &str = "restore_manifest.json";
const RESTORE_MANIFEST_VERSION: u64 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedDirEntry {
    pub rel_path: String,
    pub mode: u32,
}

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
    pub root_mode: u32,
    pub dirs: Vec<StagedDirEntry>,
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

    /// Lists only live-target Phase C mutations; `restore_manifest.json` is written and verified in Phase B.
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
    &["GEMINI.md", "CLAUDE.md", "AGENTS.md"]
}

fn global_toml_rel_targets() -> &'static [&'static str] {
    &[".codex/config.toml"]
}

fn project_toml_rel_targets() -> &'static [&'static str] {
    &[".codex/config.toml"]
}

fn global_mcp_cache_parent_rels() -> &'static [&'static str] {
    &[".gemini/antigravity/mcp", ".claude/mcp", ".codex/mcp"]
}

fn tag_for_rel(rel: &str) -> String {
    rel.replace('/', "__")
}

// ---------- Structural Positive Identification (I2-R04) ----------

fn split_shell_tokens(cmd: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = cmd.chars().peekable();

    while let Some(c) = chars.next() {
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                } else {
                    cur.push(c);
                }
            }
            Some('"') => match c {
                '"' => quote = None,
                '\\' => match chars.peek().copied() {
                    Some(n @ ('"' | '\\' | '$' | '`')) => {
                        chars.next();
                        cur.push(n);
                    }
                    _ => cur.push(c),
                },
                _ => cur.push(c),
            },
            Some(_) => return None,
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    in_token = true;
                }
                '\\' => {
                    let next = chars.next()?;
                    cur.push(next);
                    in_token = true;
                }
                c if c.is_whitespace() => {
                    if in_token {
                        tokens.push(std::mem::take(&mut cur));
                        in_token = false;
                    }
                }
                ';' | '|' | '&' => {
                    return None;
                }
                _ => {
                    cur.push(c);
                    in_token = true;
                }
            },
        }
    }
    if quote.is_some() {
        return None;
    }
    if in_token {
        tokens.push(cur);
    }
    Some(tokens)
}

fn exe_basename(tok: &str) -> &str {
    let base = tok.rsplit(['/', '\\']).next().unwrap_or(tok);
    base.strip_suffix(".exe").unwrap_or(base)
}

fn is_python_exe(base: &str) -> bool {
    let lower = base.to_ascii_lowercase();
    if matches!(lower.as_str(), "python" | "python3" | "pypy" | "pypy3") {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("python3.") {
        return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit() || c == '.');
    }
    false
}

fn is_graphify_module(mod_name: &str) -> bool {
    let lower = mod_name.to_ascii_lowercase();
    lower == "graphify" || lower.starts_with("graphify.")
}

fn is_graphify_pkg_spec(spec: &str) -> bool {
    let lower = spec.to_ascii_lowercase();
    let head = lower
        .split(['=', '<', '>', '!', '~', '[', '@'])
        .next()
        .unwrap_or("");
    matches!(head, "graphify" | "graphifyy" | "graphify-mcp")
}

fn is_graphify_bin_name(base: &str) -> bool {
    matches!(
        base.to_ascii_lowercase().as_str(),
        "graphify" | "graphify-mcp" | "graphify-server" | "graphify-hook" | "graphify-cli"
    )
}

fn python_tokens_invoke_graphify(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-m" {
            return args.get(i + 1).is_some_and(|m| is_graphify_module(m));
        }
        if let Some(mod_part) = a.strip_prefix("-m") {
            return !mod_part.is_empty() && is_graphify_module(mod_part);
        }
        if a == "--" || !a.starts_with('-') {
            return args
                .get(i)
                .is_some_and(|script| is_graphify_bin_name(exe_basename(script)));
        }
        if matches!(a, "-W" | "-X" | "--check-hash-based-pycs") {
            i += 2;
        } else {
            i += 1;
        }
    }
    false
}

fn runner_tokens_invoke_graphify(args: &[String], skip_first_subcmd: Option<&str>) -> bool {
    let mut idx = 0;
    if let Some(sub) = skip_first_subcmd {
        if args.first().map(String::as_str) != Some(sub) {
            return false;
        }
        idx = 1;
    }

    let mut has_graphify_pkg = false;
    while idx < args.len() {
        let a = args[idx].as_str();
        if a == "--" {
            idx += 1;
            break;
        }
        if let Some(pkg) = a.strip_prefix("--with=").or_else(|| a.strip_prefix("--from=")) {
            if is_graphify_pkg_spec(pkg) {
                has_graphify_pkg = true;
            }
            idx += 1;
            continue;
        }
        if matches!(a, "--with" | "-w" | "--from") {
            if let Some(pkg) = args.get(idx + 1) {
                if is_graphify_pkg_spec(pkg) {
                    has_graphify_pkg = true;
                }
            }
            idx += 2;
            continue;
        }
        if matches!(
            a,
            "-p" | "--python" | "--directory" | "--project" | "--index-url" | "--extra-index-url"
                | "--find-links" | "--env-file" | "--spec"
        ) {
            idx += 2;
            continue;
        }
        if a == "-m" {
            return args.get(idx + 1).is_some_and(|m| is_graphify_module(m));
        }
        if let Some(m) = a.strip_prefix("-m") {
            return !m.is_empty() && is_graphify_module(m);
        }
        if a.starts_with('-') {
            if a.contains('=') {
                idx += 1;
                continue;
            }
            // Unknown option taking values like `--note graphify.serve` stops package/runner matching.
            return false;
        }
        break;
    }

    let Some(target) = args.get(idx) else {
        return false;
    };
    let base = exe_basename(target);
    if is_graphify_bin_name(base) || is_graphify_module(target) || is_graphify_pkg_spec(target) {
        return true;
    }
    if is_python_exe(base) {
        return python_tokens_invoke_graphify(&args[idx + 1..]);
    }
    let _ = has_graphify_pkg;
    false
}

fn is_graphify_invocation_tokens(tokens: &[String]) -> bool {
    let mut i = 0;
    while i < tokens.len() && exe_basename(&tokens[i]) == "env" {
        i += 1;
        while i < tokens.len() && (tokens[i].starts_with('-') || tokens[i].contains('=')) {
            i += 1;
        }
    }
    let Some(cmd) = tokens.get(i) else {
        return false;
    };
    let rest = &tokens[i + 1..];
    let base = exe_basename(cmd);

    if is_graphify_bin_name(base) || is_graphify_module(base) {
        return true;
    }
    if is_python_exe(base) {
        return python_tokens_invoke_graphify(rest);
    }
    match base {
        "uv" => runner_tokens_invoke_graphify(rest, Some("run")),
        "uvx" => runner_tokens_invoke_graphify(rest, None),
        "pipx" => runner_tokens_invoke_graphify(rest, Some("run")),
        "poetry" | "pdm" => runner_tokens_invoke_graphify(rest, Some("run")),
        "sh" | "bash" | "zsh" => {
            for (k, arg) in rest.iter().enumerate() {
                if matches!(arg.as_str(), "-c" | "-lc") {
                    if let Some(script) = rest.get(k + 1) {
                        return split_shell_tokens(script)
                            .is_some_and(|inner| is_graphify_invocation_tokens(&inner));
                    }
                }
            }
            false
        }
        _ => false,
    }
}

pub fn is_graphify_mcp_server(_server_name: &str, cfg: &Value) -> bool {
    let Some(obj) = cfg.as_object() else {
        return false;
    };
    let Some(cmd) = obj.get("command").and_then(Value::as_str) else {
        return false;
    };
    let Some(mut tokens) = split_shell_tokens(cmd) else {
        return false;
    };
    if let Some(args) = obj.get("args") {
        let Some(arr) = args.as_array() else {
            return false;
        };
        for item in arr {
            let Some(s) = item.as_str() else {
                return false;
            };
            tokens.push(s.to_string());
        }
    }
    is_graphify_invocation_tokens(&tokens)
}

pub fn is_standalone_graphify_cmd(cmd: &str) -> bool {
    split_shell_tokens(cmd).is_some_and(|tokens| is_graphify_invocation_tokens(&tokens))
}

// ---------- JSON / Exec / TOML / Markdown Cleanup Helpers ----------

fn is_standalone_graphify_exec(rule: &str) -> bool {
    let inner = rule
        .trim()
        .strip_prefix("Exec(")
        .and_then(|s| s.strip_suffix(')'))
        .map(str::trim);
    match inner {
        Some(cmd) => is_standalone_graphify_cmd(cmd),
        None => false,
    }
}

fn filter_hook_value(v: Value) -> (Value, bool) {
    match v {
        Value::Object(mut map) => {
            let mut changed = false;
            if let Some(Value::Object(hooks_map)) = map.get_mut("hooks") {
                for (_ev, arr_val) in hooks_map.iter_mut() {
                    if let Value::Array(arr) = arr_val {
                        let before = arr.len();
                        arr.retain(|matcher_entry| {
                            if let Some(cmd) = matcher_entry.get("command").and_then(Value::as_str) {
                                return !is_standalone_graphify_cmd(cmd);
                            }
                            if let Some(inner_hooks) =
                                matcher_entry.get("hooks").and_then(Value::as_array)
                            {
                                let has_graphify = inner_hooks.iter().any(|ih| {
                                    ih.get("command")
                                        .and_then(Value::as_str)
                                        .is_some_and(is_standalone_graphify_cmd)
                                });
                                if has_graphify && inner_hooks.len() == 1 {
                                    return false;
                                }
                            }
                            true
                        });
                        for matcher_entry in arr.iter_mut() {
                            if let Some(Value::Array(inner_hooks)) = matcher_entry.get_mut("hooks") {
                                let b = inner_hooks.len();
                                inner_hooks.retain(|ih| {
                                    !ih.get("command")
                                        .and_then(Value::as_str)
                                        .is_some_and(is_standalone_graphify_cmd)
                                });
                                if inner_hooks.len() != b {
                                    changed = true;
                                }
                            }
                        }
                        if arr.len() != before {
                            changed = true;
                        }
                    }
                }
            }
            (Value::Object(map), changed)
        }
        other => (other, false),
    }
}

pub fn clean_graphify_json_value(
    mut root: Value,
    retired_mcp_keys: &mut BTreeSet<String>,
) -> Option<(Value, Vec<String>)> {
    let mut actions = Vec::new();
    let obj = root.as_object_mut()?;

    if let Some(Value::Object(mcp)) = obj.get_mut("mcpServers") {
        let rm_keys: Vec<String> = mcp
            .iter()
            .filter(|(k, v)| is_graphify_mcp_server(k, v))
            .map(|(k, _)| k.clone())
            .collect();
        for k in rm_keys {
            mcp.remove(&k);
            retired_mcp_keys.insert(k.clone());
            actions.push(format!("removed_mcp:{k}"));
        }
    }

    if let Some(Value::Object(projects)) = obj.get_mut("projects") {
        for (_proj_key, proj_val) in projects.iter_mut() {
            if let Some(Value::Object(pmcp)) = proj_val.get_mut("mcpServers") {
                let rm_keys: Vec<String> = pmcp
                    .iter()
                    .filter(|(k, v)| is_graphify_mcp_server(k, v))
                    .map(|(k, _)| k.clone())
                    .collect();
                for k in rm_keys {
                    pmcp.remove(&k);
                    retired_mcp_keys.insert(k.clone());
                    actions.push(format!("removed_project_mcp:{k}"));
                }
            }
        }
    }

    let (filtered_root, hooks_changed) = filter_hook_value(Value::Object(std::mem::take(obj)));
    root = filtered_root;
    if hooks_changed {
        actions.push("removed_graphify_hooks".to_string());
    }

    if let Some(Value::Object(perms)) = root.get_mut("permissions") {
        if let Some(Value::Array(allow)) = perms.get_mut("allow") {
            let before = allow.len();
            allow.retain(|item| !item.as_str().is_some_and(is_standalone_graphify_exec));
            if allow.len() != before {
                actions.push("removed_exec_graphify_allow".to_string());
            }
        }
    }

    if actions.is_empty() {
        None
    } else {
        Some((root, actions))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TomlStringState {
    None,
    MultiBasic,
    MultiLiteral,
}

fn scan_toml_line_state(
    line: &str,
    mut state: TomlStringState,
    bracket_depth: &mut isize,
) -> Result<TomlStringState, String> {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut single_basic = false;
    let mut single_literal = false;
    while i < bytes.len() {
        match state {
            TomlStringState::MultiBasic => {
                if bytes[i..].starts_with(b"\"\"\"") {
                    state = TomlStringState::None;
                    i += 3;
                } else if bytes[i] == b'\\' {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            TomlStringState::MultiLiteral => {
                if bytes[i..].starts_with(b"'''") {
                    state = TomlStringState::None;
                    i += 3;
                } else {
                    i += 1;
                }
            }
            TomlStringState::None => {
                if single_basic {
                    if bytes[i] == b'\\' {
                        i += 2;
                    } else if bytes[i] == b'"' {
                        single_basic = false;
                        i += 1;
                    } else {
                        i += 1;
                    }
                } else if single_literal {
                    if bytes[i] == b'\'' {
                        single_literal = false;
                    }
                    i += 1;
                } else if bytes[i] == b'#' {
                    break;
                } else if bytes[i..].starts_with(b"\"\"\"") {
                    state = TomlStringState::MultiBasic;
                    i += 3;
                } else if bytes[i..].starts_with(b"'''") {
                    state = TomlStringState::MultiLiteral;
                    i += 3;
                } else if bytes[i] == b'"' {
                    single_basic = true;
                    i += 1;
                } else if bytes[i] == b'\'' {
                    single_literal = true;
                    i += 1;
                } else {
                    if bytes[i] == b'[' || bytes[i] == b'{' {
                        *bracket_depth += 1;
                    } else if bytes[i] == b']' || bytes[i] == b'}' {
                        *bracket_depth -= 1;
                        if *bracket_depth < 0 {
                            return Err("unbalanced_toml_closing_delimiter".to_string());
                        }
                    }
                    i += 1;
                }
            }
        }
    }
    if single_basic || single_literal {
        return Err("unclosed_single_line_toml_string".to_string());
    }
    Ok(state)
}

fn parse_toml_header_at_top_level(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if !trimmed.starts_with('[') || trimmed.starts_with("[[") {
        return None;
    }
    let mut in_dq = false;
    let mut in_sq = false;
    let mut esc = false;
    let mut close_idx = None;
    for (idx, c) in trimmed.char_indices().skip(1) {
        if esc {
            esc = false;
            continue;
        }
        if in_dq {
            if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_dq = false;
            }
        } else if in_sq {
            if c == '\'' {
                in_sq = false;
            }
        } else if c == '"' {
            in_dq = true;
        } else if c == '\'' {
            in_sq = true;
        } else if c == ']' {
            close_idx = Some(idx);
            break;
        }
    }
    let end = close_idx?;
    let after = trimmed[end + 1..].trim();
    if !after.is_empty() && !after.starts_with('#') {
        return None;
    }
    Some(trimmed[1..end].trim().to_string())
}

fn parse_toml_kv_line(line: &str) -> Option<(&str, &str)> {
    let trimmed = strip_toml_inline_comment(line).trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
        return None;
    }
    let (k, v) = trimmed.split_once('=')?;
    Some((k.trim(), v.trim()))
}

fn strip_toml_inline_comment(line: &str) -> &str {
    let mut in_dq = false;
    let mut in_sq = false;
    let mut esc = false;
    for (i, c) in line.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        if in_dq {
            if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_dq = false;
            }
        } else if in_sq {
            if c == '\'' {
                in_sq = false;
            }
        } else if c == '"' {
            in_dq = true;
        } else if c == '\'' {
            in_sq = true;
        } else if c == '#' {
            return &line[..i];
        }
    }
    line
}

fn parse_toml_string_atom(v: &str) -> Option<String> {
    let v = v.trim();
    if v.starts_with('"') && v.ends_with('"') && v.len() >= 2 && !v.starts_with("\"\"\"") {
        return serde_json::from_str::<String>(v).ok();
    }
    if v.starts_with('\'') && v.ends_with('\'') && v.len() >= 2 && !v.starts_with("'''") {
        return Some(v[1..v.len() - 1].to_string());
    }
    None
}

fn parse_toml_string_array(v: &str) -> Option<Vec<String>> {
    let inner = v.trim().strip_prefix('[')?.strip_suffix(']')?;
    let mut out = Vec::new();
    let mut i = 0;
    let bytes = inner.as_bytes();
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let quote = bytes[i];
        if quote != b'"' && quote != b'\'' {
            return None;
        }
        let start = i;
        i += 1;
        while i < bytes.len() {
            if quote == b'"' && bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == quote {
                i += 1;
                break;
            }
            i += 1;
        }
        let item = parse_toml_string_atom(&inner[start..i])?;
        out.push(item);
    }
    Some(out)
}

fn eval_toml_mcp_table(server_name: &str, body: &[&str]) -> Result<bool, String> {
    let combined = body.join(" ");
    let mut cmd: Option<String> = None;
    let mut args: Option<Vec<String>> = None;
    let mut collecting_array = false;
    let mut array_buf = String::new();

    for line in body {
        let stripped = strip_toml_inline_comment(line).trim();
        if stripped.is_empty() {
            continue;
        }
        if collecting_array {
            array_buf.push(' ');
            array_buf.push_str(stripped);
            if let Some(parsed) = parse_toml_string_array(&array_buf) {
                args = Some(parsed);
                collecting_array = false;
            }
            continue;
        }
        if let Some((k, v)) = parse_toml_kv_line(stripped) {
            if k == "command" {
                cmd = Some(parse_toml_string_atom(v).ok_or("complex_toml_command")?);
            } else if k == "args" {
                if v.starts_with('[') && !v.ends_with(']') {
                    collecting_array = true;
                    array_buf = v.to_string();
                } else {
                    args = Some(parse_toml_string_array(v).ok_or("complex_toml_args")?);
                }
            }
        } else if stripped.contains("mcp_servers") {
            return Err("ambiguous_toml_syntax".to_string());
        }
    }
    if collecting_array {
        return Err("unclosed_toml_array".to_string());
    }
    if combined.contains("mcp_servers.") {
        return Err("ambiguous_dotted_mcp_key".to_string());
    }
    let Some(c) = cmd else {
        return Ok(false);
    };
    let cfg = match args {
        Some(a) => json!({ "command": c, "args": a }),
        None => json!({ "command": c }),
    };
    Ok(is_graphify_mcp_server(server_name, &cfg))
}

/// Strips positively identified `[mcp_servers.<name>]` Graphify blocks from TOML.
/// Returns `Err(reason)` if TOML structure around `mcp_servers` or strings/brackets is ambiguous.
pub fn strip_graphify_toml_mcp(
    src: &str,
    retired_keys: &mut BTreeSet<String>,
) -> Result<Option<String>, String> {
    let lines: Vec<&str> = src.split_inclusive('\n').collect();
    let mut blocks: Vec<(Option<String>, Vec<&str>)> = vec![(None, Vec::new())];
    let mut seen_headers: HashSet<String> = HashSet::new();
    let mut str_state = TomlStringState::None;
    let mut depth: isize = 0;

    for line in &lines {
        if str_state == TomlStringState::None && depth == 0 {
            if let Some(hdr) = parse_toml_header_at_top_level(line) {
                if !seen_headers.insert(hdr.clone()) {
                    return Err(format!("duplicate_toml_header:{hdr}"));
                }
                blocks.push((Some(hdr), vec![*line]));
                continue;
            }
            if let Some((k, _)) = parse_toml_kv_line(line) {
                if k == "mcp_servers" || k.starts_with("mcp_servers.") {
                    return Err("unsupported_inline_or_dotted_mcp_servers".to_string());
                }
            }
        }
        str_state = scan_toml_line_state(line, str_state, &mut depth)?;
        if let Some(last) = blocks.last_mut() {
            last.1.push(*line);
        }
    }
    if str_state != TomlStringState::None {
        return Err("unclosed_multiline_toml_string".to_string());
    }
    if depth != 0 {
        return Err("unclosed_toml_bracket_or_brace".to_string());
    }

    let mut changed = false;
    let mut out = String::with_capacity(src.len());
    for (hdr_opt, blines) in blocks {
        if let Some(ref hdr) = hdr_opt {
            if let Some(srv_raw) = hdr.strip_prefix("mcp_servers.") {
                let srv = srv_raw.trim_matches(|c| c == '"' || c == '\'' || c == ' ');
                if !srv.is_empty() && !srv.contains('.') && eval_toml_mcp_table(srv, &blines[1..])? {
                    retired_keys.insert(srv.to_string());
                    changed = true;
                    continue;
                }
            } else if hdr == "mcp_servers" && blines[1..].iter().any(|l| l.contains("graphify")) {
                return Err("ambiguous_parent_mcp_servers_table".to_string());
            }
        }
        for l in blines {
            out.push_str(l);
        }
    }
    if !changed {
        return Ok(None);
    }
    while out.ends_with("\n\n\n") {
        out.pop();
    }
    Ok(Some(out))
}

// ---------- Markdown Stripping & Safety (I2-R04) ----------

fn has_standalone_graphify_word(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let needle = b"graphify";
    let mut start = 0;
    while let Some(pos) = lower[start..].find("graphify") {
        let idx = start + pos;
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after_idx = idx + needle.len();
        let after_ok = after_idx >= bytes.len()
            || (!bytes[after_idx].is_ascii_alphanumeric() && bytes[after_idx] != b'-');
        if before_ok && after_ok {
            return true;
        }
        start = idx + needle.len();
    }
    false
}

fn body_has_verified_graphify_ref(text: &str) -> bool {
    text.contains("graphify-out")
        || text.contains(".graphify_version")
        || text.contains("graphify.serve")
        || text.contains("graphifyy")
        || text.lines().any(|line| {
            let clean = line.trim().trim_matches('`');
            split_shell_tokens(clean).is_some_and(|tokens| is_graphify_invocation_tokens(&tokens))
                || clean.split(['`', '"', '\'']).any(|frag| {
                    split_shell_tokens(frag.trim())
                        .is_some_and(|tokens| is_graphify_invocation_tokens(&tokens))
                })
        })
}

pub fn file_contains_verified_graphify_doc(path: &Path) -> bool {
    let Ok(Some((raw, _))) = read_existing_regular_text(path) else {
        return false;
    };
    body_has_verified_graphify_ref(&raw)
}

fn dir_contains_verified_graphify_skill(dir: &Path) -> Result<bool, InstallError> {
    if dir.join(".graphify_version").is_file() || dir.join(".graphify_installed").is_file() {
        return Ok(true);
    }
    let skill_md = dir.join("SKILL.md");
    Ok(skill_md.is_file() && file_contains_verified_graphify_doc(&skill_md))
}

fn update_fence_state(line: &str, active: &mut Option<(char, usize)>) -> bool {
    let trimmed = line.trim_start();
    let ch = match trimmed.chars().next() {
        Some(c @ ('`' | '~')) => c,
        _ => return false,
    };
    let count = trimmed.chars().take_while(|&c| c == ch).count();
    if count < 3 {
        return false;
    }
    match active {
        None => {
            *active = Some((ch, count));
            true
        }
        Some((fch, fmin)) if *fch == ch && count >= *fmin && trimmed[count..].trim().is_empty() => {
            *active = None;
            true
        }
        Some(_) => false,
    }
}

fn heading_graphify_level(line: &str) -> Option<usize> {
    let trimmed = line.trim_start();
    let hashes = trimmed.chars().take_while(|&c| c == '#').count();
    if !(1..=2).contains(&hashes) {
        return None;
    }
    let rest = trimmed[hashes..].trim();
    if hashes == 1 && !rest.eq_ignore_ascii_case("graphify") {
        return None;
    }
    let lower = rest.to_ascii_lowercase();
    if lower == "graphify"
        || lower.starts_with("graphify ")
        || lower.starts_with("graphify:")
        || lower.starts_with("graphify-")
        || lower.starts_with("graphify(")
    {
        Some(hashes)
    } else {
        None
    }
}

fn heading_any_level_le(line: &str, max_level: usize) -> bool {
    let trimmed = line.trim_start();
    let hashes = trimmed.chars().take_while(|&c| c == '#').count();
    (1..=max_level).contains(&hashes)
        && trimmed
            .chars()
            .nth(hashes)
            .is_some_and(|c| c.is_whitespace())
}

pub fn strip_graphify_md_section_safe(src: &str) -> Result<Option<String>, String> {
    let lines: Vec<&str> = src.split_inclusive('\n').collect();
    let mut out = String::with_capacity(src.len());
    let mut removed_any = false;
    let mut fence: Option<(char, usize)> = None;
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if update_fence_state(line, &mut fence) || fence.is_some() {
            out.push_str(line);
            i += 1;
            continue;
        }

        if trimmed == "<!-- /graphify -->" {
            return Err("stray_closing_graphify_marker".to_string());
        }

        if trimmed == "<!-- graphify -->" {
            let mut inner_fence: Option<(char, usize)> = None;
            let mut j = i + 1;
            let mut close_idx = None;
            while j < lines.len() {
                let cand = lines[j];
                if update_fence_state(cand, &mut inner_fence) || inner_fence.is_some() {
                    j += 1;
                    continue;
                }
                let ct = cand.trim();
                if ct == "<!-- graphify -->" {
                    return Err("nested_graphify_marker".to_string());
                }
                if ct == "<!-- /graphify -->" {
                    close_idx = Some(j);
                    break;
                }
                j += 1;
            }
            let Some(end_idx) = close_idx else {
                return Err("unclosed_graphify_marker".to_string());
            };
            removed_any = true;
            i = end_idx + 1;
            continue;
        }

        if let Some(level) = heading_graphify_level(line) {
            let mut sub_fence: Option<(char, usize)> = None;
            let mut j = i + 1;
            while j < lines.len() {
                let cand = lines[j];
                if update_fence_state(cand, &mut sub_fence) || sub_fence.is_some() {
                    j += 1;
                    continue;
                }
                if heading_any_level_le(cand, level)
                    || cand
                        .trim_start()
                        .starts_with("<!-- jev-locate-routing:start -->")
                    || cand.trim() == "<!-- graphify -->"
                {
                    break;
                }
                j += 1;
            }
            let body: String = lines[i + 1..j].concat();
            if body_has_verified_graphify_ref(&body) || has_standalone_graphify_word(&body) {
                removed_any = true;
                i = j;
                continue;
            }
        }

        out.push_str(line);
        i += 1;
    }

    if !removed_any {
        return Ok(None);
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        Ok(Some(String::new()))
    } else {
        Ok(Some(format!("{trimmed}\n")))
    }
}

// ---------- Host Security, Relative Path, & ACL/xattr Enforcement (I2-R03) ----------

fn mode_or_default(md: &fs::Metadata, _default: u32) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        md.permissions().mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        let _ = md;
        default
    }
}

#[cfg(target_os = "macos")]
fn check_no_unsupported_xattrs_or_acl_with_code(
    path: &Path,
    err_code: &'static str,
) -> Result<(), InstallError> {
    use std::ffi::{c_char, c_int, c_void, CString};

    const XATTR_NOFOLLOW: c_int = 0x0001;
    const ACL_TYPE_EXTENDED: u32 = 0x0000_0100;
    const ACL_FIRST_ENTRY: c_int = 0;

    extern "C" {
        fn listxattr(
            path: *const c_char,
            namebuff: *mut c_char,
            size: usize,
            options: c_int,
        ) -> isize;
        fn acl_get_file(path_p: *const c_char, typ: u32) -> *mut c_void;
        fn acl_get_entry(acl: *mut c_void, entry_id: c_int, entry_p: *mut *mut c_void) -> c_int;
        fn acl_free(obj_p: *mut c_void) -> c_int;
    }

    let s = path.to_str().ok_or_else(|| {
        InstallError::new(
            "UNSAFE_TARGET_PATH",
            format!("Non-UTF-8 path unsupported for metadata check: '{}'", path.display()),
        )
    })?;
    let cpath = CString::new(s).map_err(|_| {
        InstallError::new(
            "UNSAFE_TARGET_PATH",
            format!("NUL byte in path '{}'", path.display()),
        )
    })?;

    unsafe {
        let len = listxattr(cpath.as_ptr(), std::ptr::null_mut(), 0, XATTR_NOFOLLOW);
        if len < 0 {
            return Err(InstallError::new(
                err_code,
                format!(
                    "Failed inspecting extended attributes at '{}': {}",
                    path.display(),
                    std::io::Error::last_os_error()
                ),
            ));
        }
        if len > 0 {
            let mut buf = vec![0u8; len as usize];
            let got = listxattr(
                cpath.as_ptr(),
                buf.as_mut_ptr() as *mut c_char,
                buf.len(),
                XATTR_NOFOLLOW,
            );
            if got < 0 {
                return Err(InstallError::new(
                    err_code,
                    format!(
                        "Failed reading extended attributes at '{}': {}",
                        path.display(),
                        std::io::Error::last_os_error()
                    ),
                ));
            }
            for raw_name in buf[..got as usize].split(|&b| b == 0) {
                if raw_name.is_empty() {
                    continue;
                }
                let name = String::from_utf8_lossy(raw_name);
                // macOS attaches immutable OS provenance tags automatically; refuse all user/security xattrs.
                if name != "com.apple.provenance" {
                    return Err(InstallError::new(
                        err_code,
                        format!(
                            "Refusing '{}' with extended attribute '{}' (unsupported metadata).",
                            path.display(),
                            name
                        ),
                    ));
                }
            }
        }

        let acl = acl_get_file(cpath.as_ptr(), ACL_TYPE_EXTENDED);
        if !acl.is_null() {
            let mut entry: *mut c_void = std::ptr::null_mut();
            let has_entry = acl_get_entry(acl, ACL_FIRST_ENTRY, &mut entry) == 0;
            acl_free(acl);
            if has_entry {
                return Err(InstallError::new(
                    err_code,
                    format!(
                        "Refusing '{}' with POSIX/macOS ACL entries (unsupported metadata).",
                        path.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn check_no_unsupported_xattrs_or_acl_with_code(
    path: &Path,
    err_code: &'static str,
) -> Result<(), InstallError> {
    use std::ffi::{c_char, CString};
    extern "C" {
        fn llistxattr(path: *const c_char, list: *mut c_char, size: usize) -> isize;
    }
    let s = path.to_str().ok_or_else(|| {
        InstallError::new("UNSAFE_TARGET_PATH", "Non-UTF-8 path unsupported for xattr check.")
    })?;
    let cpath = CString::new(s).map_err(|_| {
        InstallError::new("UNSAFE_TARGET_PATH", "NUL byte in path.")
    })?;
    let len = unsafe { llistxattr(cpath.as_ptr(), std::ptr::null_mut(), 0) };
    if len != 0 {
        return Err(InstallError::new(
            err_code,
            format!(
                "Refusing '{}' with extended attributes or ACLs (listxattr={len}).",
                path.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn check_no_unsupported_xattrs_or_acl_with_code(
    _path: &Path,
    _err_code: &'static str,
) -> Result<(), InstallError> {
    Ok(())
}

fn check_no_unsupported_xattrs_or_acl(path: &Path) -> Result<(), InstallError> {
    check_no_unsupported_xattrs_or_acl_with_code(path, "BACKUP_FAILED")
}

pub(super) fn validate_dir_entry_security_with_code(
    dir: &Path,
    md: &fs::Metadata,
    dir_err_code: &'static str,
    xattr_err_code: &'static str,
) -> Result<(), InstallError> {
    if md.file_type().is_symlink() || !md.is_dir() {
        return Err(InstallError::new(
            dir_err_code,
            format!("Refusing non-regular or symlinked directory '{}'", dir.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if md.uid() != current_euid() {
            return Err(InstallError::new(
                dir_err_code,
                format!(
                    "Refusing directory owned by uid {} (expected {}) at '{}'",
                    md.uid(),
                    current_euid(),
                    dir.display()
                ),
            ));
        }
        if (md.permissions().mode() & 0o7000) != 0 {
            return Err(InstallError::new(
                dir_err_code,
                format!(
                    "Refusing directory with setuid/setgid/sticky mode bits at '{}'",
                    dir.display()
                ),
            ));
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt as MacosMetadataExt;
        const UF_IMMUTABLE: u32 = 0x0000_0002;
        const SF_IMMUTABLE: u32 = 0x0002_0000;
        if (md.st_flags() & (UF_IMMUTABLE | SF_IMMUTABLE)) != 0 {
            return Err(InstallError::new(
                dir_err_code,
                format!("Refusing immutable directory '{}'", dir.display()),
            ));
        }
    }
    check_no_unsupported_xattrs_or_acl_with_code(dir, xattr_err_code)
}

fn validate_dir_entry_security(dir: &Path, md: &fs::Metadata) -> Result<(), InstallError> {
    validate_dir_entry_security_with_code(dir, md, "UNSAFE_TARGET_PATH", "BACKUP_FAILED")
}

fn validate_move_file_security(file: &Path, md: &fs::Metadata) -> Result<(), InstallError> {
    validate_existing_file_security(file, md).map_err(|e| {
        InstallError::new(
            "UNSAFE_TARGET_PATH",
            format!("Unsafe regular file '{}': {e}", file.display()),
        )
    })?;
    check_no_unsupported_xattrs_or_acl(file)
}

fn validate_safe_rel_backup_path(raw: &str) -> Result<PathBuf, InstallError> {
    if raw.is_empty()
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.starts_with('/')
        || raw.ends_with('/')
        || raw.contains("//")
    {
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
    let mut count = 0usize;
    for comp in p.components() {
        match comp {
            Component::Normal(s) => {
                let st = s.to_str().ok_or_else(|| {
                    InstallError::new(
                        "INVALID_BACKUP_MANIFEST",
                        format!("Non-UTF-8 segment in backup path '{raw}'."),
                    )
                })?;
                if st.is_empty() || st.contains('\\') || st.contains('\0') || st.contains('/') {
                    return Err(InstallError::new(
                        "INVALID_BACKUP_MANIFEST",
                        format!("Unsafe path segment '{st}' in '{raw}'."),
                    ));
                }
                count += 1;
            }
            _ => {
                return Err(InstallError::new(
                    "INVALID_BACKUP_MANIFEST",
                    format!("Backup entry path '{raw}' contains forbidden traversal."),
                ));
            }
        }
    }
    if count == 0 {
        return Err(InstallError::new(
            "INVALID_BACKUP_MANIFEST",
            format!("Backup entry path '{raw}' is empty."),
        ));
    }
    Ok(p.to_path_buf())
}

fn normalize_checked_rel_string(base: &Path, child: &Path) -> Result<String, InstallError> {
    let rel = child.strip_prefix(base).map_err(|e| {
        InstallError::new(
            "UNSAFE_TARGET_PATH",
            format!("Failed computing relative path under '{}': {e}", base.display()),
        )
    })?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os_seg) => {
                let s = os_seg.to_str().ok_or_else(|| {
                    InstallError::new(
                        "UNSAFE_TARGET_PATH",
                        format!("Non-UTF-8 entry inside '{}'", base.display()),
                    )
                })?;
                if s.is_empty() || s.contains('\\') || s.contains('\0') || s.contains('/') {
                    return Err(InstallError::new(
                        "UNSAFE_TARGET_PATH",
                        format!("Unsupported path character in '{}'", child.display()),
                    ));
                }
                parts.push(s);
            }
            _ => {
                return Err(InstallError::new(
                    "UNSAFE_TARGET_PATH",
                    format!("Unsupported path component in '{}'", child.display()),
                ));
            }
        }
    }
    if parts.is_empty() {
        return Err(InstallError::new(
            "UNSAFE_TARGET_PATH",
            format!("Empty relative path for '{}'", child.display()),
        ));
    }
    Ok(parts.join("/"))
}

#[derive(Debug)]
struct CollectedDirTree {
    root_mode: u32,
    dirs: Vec<StagedDirEntry>,
    files: Vec<StagedDirFile>,
}

fn collect_dir_tree_checked(base: &Path) -> Result<CollectedDirTree, InstallError> {
    let root_md = fs::symlink_metadata(base).map_err(|e| {
        InstallError::new(
            "BACKUP_FAILED",
            format!("Failed inspecting directory '{}': {e}", base.display()),
        )
    })?;
    validate_dir_entry_security(base, &root_md)?;

    let mut dirs = Vec::new();
    let mut files = Vec::new();
    let mut stack = vec![base.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let mut entries: Vec<fs::DirEntry> = fs::read_dir(&dir)
            .map_err(|e| {
                InstallError::new(
                    "BACKUP_FAILED",
                    format!("Failed scanning '{}': {e}", dir.display()),
                )
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                InstallError::new(
                    "BACKUP_FAILED",
                    format!("Failed reading entry in '{}': {e}", dir.display()),
                )
            })?;
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let p = entry.path();
            let md = fs::symlink_metadata(&p).map_err(|e| {
                InstallError::new(
                    "UNSAFE_TARGET_PATH",
                    format!("Failed inspecting '{}': {e}", p.display()),
                )
            })?;
            let rel_path = normalize_checked_rel_string(base, &p)?;
            if md.file_type().is_symlink() {
                return Err(InstallError::new(
                    "UNSAFE_TARGET_PATH",
                    format!("Refusing symlink '{}' inside archived directory.", p.display()),
                ));
            }
            if md.is_dir() {
                validate_dir_entry_security(&p, &md)?;
                dirs.push(StagedDirEntry {
                    rel_path,
                    mode: mode_or_default(&md, 0o755),
                });
                stack.push(p);
            } else if md.is_file() {
                validate_move_file_security(&p, &md)?;
                let bytes = fs::read(&p).map_err(|e| {
                    InstallError::new(
                        "BACKUP_FAILED",
                        format!("Failed reading '{}' for backup: {e}", p.display()),
                    )
                })?;
                files.push(StagedDirFile {
                    rel_path,
                    sha256: sha256_hex(&bytes),
                    bytes,
                    mode: mode_or_default(&md, 0o644),
                });
            } else {
                return Err(InstallError::new(
                    "UNSAFE_TARGET_PATH",
                    format!("Refusing special non-regular file '{}'", p.display()),
                ));
            }
        }
    }

    dirs.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(CollectedDirTree {
        root_mode: mode_or_default(&root_md, 0o755),
        dirs,
        files,
    })
}

fn logical_paths_overlap(a: &Path, b: &Path) -> Result<bool, InstallError> {
    let ra = resolve_path_fail_closed(a).map_err(|e| {
        InstallError::new(
            "BACKUP_FAILED",
            format!("Failed resolving backup boundary path '{}': {e}", a.display()),
        )
    })?;
    let rb = resolve_path_fail_closed(b).map_err(|e| {
        InstallError::new(
            "BACKUP_FAILED",
            format!("Failed resolving protected path '{}': {e}", b.display()),
        )
    })?;
    Ok(ra.starts_with(&rb) || rb.starts_with(&ra))
}

fn resolve_fresh_backup_dir(
    paths: &ResolvedPaths,
    run_stamp: &str,
) -> Result<(PathBuf, bool), InstallError> {
    let (cand, is_override) = match priornoesis_core::envcompat::var("JEV_GRAPHIFY_BACKUP_DIR") {
        Ok(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim();
            if trimmed.contains('\0') {
                return Err(InstallError::new(
                    "BACKUP_FAILED",
                    "JEV_GRAPHIFY_BACKUP_DIR contains NUL byte.",
                ));
            }
            (expand_tilde(trimmed), true)
        }
        _ => (
            paths
                .data_dir
                .join("backups")
                .join(unique_private_backup_subdir(&paths.data_dir, "graphify", run_stamp)),
            false,
        ),
    };

    if cand.to_str().is_none() {
        return Err(InstallError::new(
            "BACKUP_FAILED",
            "Backup directory path contains non-UTF-8 characters.",
        ));
    }

    match fs::symlink_metadata(&cand) {
        Ok(_) => {
            return Err(InstallError::new(
                "BACKUP_FAILED",
                format!(
                    "Graphify backup directory '{}' already exists; refusing to reuse, chmod, overwrite, or delete pre-existing directories. Specify a fresh non-existent path.",
                    cand.display()
                ),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(InstallError::new(
                "BACKUP_FAILED",
                format!("Failed inspecting backup path '{}': {e}", cand.display()),
            ));
        }
    }

    ensure_safe_file_target(&cand)?;
    let _ = resolve_path_fail_closed(&cand).map_err(|e| {
        InstallError::new(
            "BACKUP_FAILED",
            format!("Unsafe backup directory path '{}': {e}", cand.display()),
        )
    })?;
    Ok((cand, is_override))
}

fn validate_backup_plan_safety(
    plan: &RetireGraphifyPlan,
    is_override: bool,
    home: &Path,
    paths: &ResolvedPaths,
    extra_install_targets: &[PathBuf],
    rule_mutations: &[RuleBlockPlan],
    hook_mutations: &[PlannedHookMutation],
) -> Result<(), InstallError> {
    let mut forbidden: Vec<PathBuf> = vec![
        paths.config_dir.clone(),
        paths.cache_dir.clone(),
        paths.data_dir.join("manifests"),
        home.join("graphify-out"),
    ];
    if is_override {
        forbidden.push(paths.data_dir.clone());
    }
    if let InstallScope::Project(ref proj) = plan.scope {
        forbidden.push(proj.join("graphify-out"));
        for d in [".agents", ".claude", ".codex", ".devin", ".gemini", ".cursor"] {
            forbidden.push(proj.join(d));
        }
    }
    for d in [
        ".agents",
        ".claude",
        ".codex",
        ".devin",
        ".gemini",
        ".cursor",
        ".config/devin",
        ".claude.json",
    ] {
        forbidden.push(home.join(d));
    }
    forbidden.extend(extra_install_targets.iter().cloned());
    for rm in rule_mutations {
        if let RuleBlockPlan::Write { path, .. } = rm {
            forbidden.push(path.clone());
        }
    }
    for hm in hook_mutations {
        if hm.new_bytes.is_some() {
            forbidden.push(hm.config_path.clone());
        }
    }
    for da in &plan.dir_archives {
        forbidden.push(da.orig_path.clone());
    }
    for fa in &plan.file_archives {
        forbidden.push(fa.orig_path.clone());
    }
    for sa in &plan.symlink_archives {
        forbidden.push(sa.orig_path.clone());
    }
    for ce in &plan.copy_edits {
        forbidden.push(ce.orig_path.clone());
    }
    for sk in &plan.skipped {
        forbidden.push(PathBuf::from(&sk.path));
    }

    for f in &forbidden {
        if logical_paths_overlap(&plan.backup_dir, f)? {
            return Err(InstallError::new(
                "BACKUP_FAILED",
                format!(
                    "Graphify backup directory '{}' overlaps protected or active target path '{}'.",
                    plan.backup_dir.display(),
                    f.display()
                ),
            ));
        }
    }

    let mut seen_rel = HashSet::new();
    for rel in plan
        .symlink_archives
        .iter()
        .map(|s| s.backup_rel.as_str())
        .chain(plan.file_archives.iter().map(|f| f.backup_rel.as_str()))
        .chain(plan.dir_archives.iter().map(|d| d.backup_rel.as_str()))
        .chain(plan.copy_edits.iter().map(|c| c.backup_rel.as_str()))
    {
        if !seen_rel.insert(rel.to_string()) {
            return Err(InstallError::new(
                "BACKUP_FAILED",
                format!("Duplicate backup destination '{}' within retirement plan.", rel),
            ));
        }
    }
    Ok(())
}

// ---------- Retirement Planning (Phase A) ----------

pub fn plan_graphify_retirement(
    scope: &InstallScope,
    home: &Path,
    paths: &ResolvedPaths,
    run_stamp: &str,
    rule_mutations: &[RuleBlockPlan],
    hook_mutations: &[PlannedHookMutation],
    extra_install_targets: &[PathBuf],
) -> Result<RetireGraphifyPlan, InstallError> {
    let target_root = match scope {
        InstallScope::Global => home.to_path_buf(),
        InstallScope::Project(p) => p.clone(),
    };
    let (backup_dir, is_override) = resolve_fresh_backup_dir(paths, run_stamp)?;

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
        check_not_protected_path(&p, paths, home, scope)?;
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
            let link_str = raw_target
                .to_str()
                .ok_or_else(|| {
                    InstallError::new(
                        "UNSAFE_TARGET_PATH",
                        format!("Non-UTF-8 symlink target at '{}'", p.display()),
                    )
                })?
                .to_string();
            if link_str.is_empty()
                || link_str.contains('\0')
                || link_str.contains('\n')
                || link_str.contains('\r')
            {
                return Err(InstallError::new(
                    "UNSAFE_TARGET_PATH",
                    format!("Unsupported control characters in symlink '{}'", p.display()),
                ));
            }
            plan.symlink_archives.push(SymlinkArchivePlan {
                orig_path: p.clone(),
                backup_rel: format!("{tag}.symlink.txt"),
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
            let tree = collect_dir_tree_checked(&p)?;
            plan.dir_archives.push(DirArchivePlan {
                orig_path: p.clone(),
                backup_rel: tag,
                root_mode: tree.root_mode,
                dirs: tree.dirs,
                files: tree.files,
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
            validate_move_file_security(&p, &md)?;
            let bytes = fs::read(&p).map_err(|e| {
                InstallError::new("BACKUP_FAILED", format!("Failed reading '{}': {e}", p.display()))
            })?;
            plan.file_archives.push(FileArchivePlan {
                orig_path: p.clone(),
                backup_rel: tag,
                sha256: sha256_hex(&bytes),
                mode: mode_or_default(&md, 0o644),
                bytes,
            });
            plan.actions.push(format!("retired:{}", p.display()));
        }
    }

    // 2. Host JSON MCP / hook / permission entries
    let mut retired_mcp_keys: BTreeSet<String> = BTreeSet::new();
    let json_rels = match scope {
        InstallScope::Global => global_json_rel_targets(),
        InstallScope::Project(_) => project_json_rel_targets(),
    };
    for rel in json_rels {
        let cfg_path = target_root.join(rel);
        ensure_safe_file_target(&cfg_path)?;
        let Some((disk_raw, disk_mode_opt)) = read_existing_regular_text(&cfg_path)
            .map_err(|msg| InstallError::new("UNSAFE_TARGET_PATH", msg))?
        else {
            continue;
        };
        check_not_protected_path(&cfg_path, paths, home, scope)?;
        ensure_no_duplicate_json_keys(&disk_raw, &cfg_path).map_err(|msg| {
            InstallError::new(
                "AMBIGUOUS_HOST_CONFIG",
                format!("Malformed JSON in '{}': {msg}", cfg_path.display()),
            )
        })?;
        let pre_bytes = disk_raw.as_bytes().to_vec();
        let mode = disk_mode_opt.unwrap_or(0o644);
        let (input_text, from_native) =
            resolve_input_with_native_override(disk_raw, &cfg_path, &native_overrides)?;
        let parsed: Value = serde_json::from_str(&input_text).map_err(|e| {
            InstallError::new(
                "AMBIGUOUS_HOST_CONFIG",
                format!("Failed parsing '{}': {e}", cfg_path.display()),
            )
        })?;
        if let Some((cleaned, mut file_actions)) =
            clean_graphify_json_value(parsed, &mut retired_mcp_keys)
        {
            let mut out_bytes = serde_json::to_vec_pretty(&cleaned).map_err(|e| {
                InstallError::new(
                    "INTERNAL_ERROR",
                    format!("Failed serializing '{}': {e}", cfg_path.display()),
                )
            })?;
            out_bytes.push(b'\n');
            plan.copy_edits.push(CopyEditPlan {
                orig_path: cfg_path,
                backup_rel: tag_for_rel(rel),
                pre_retire_sha256: sha256_hex(&pre_bytes),
                pre_retire_bytes: pre_bytes,
                post_retire_sha256: sha256_hex(&out_bytes),
                post_retire_bytes: out_bytes,
                mode,
                comes_from_native_write: from_native,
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
            ensure_safe_directory_target(&mcp_parent)?;
            check_not_protected_path(&mcp_parent, paths, home, scope)?;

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
                let cname = child
                    .file_name()
                    .to_str()
                    .ok_or_else(|| {
                        InstallError::new(
                            "UNSAFE_TARGET_PATH",
                            format!("Non-UTF-8 MCP cache dir under '{}'", mcp_parent.display()),
                        )
                    })?
                    .to_string();
                let schema_match = mcp_cache_dir_has_schema_markers(&p);
                if retired_mcp_keys.contains(&cname) || schema_match {
                    check_not_protected_path(&p, paths, home, scope)?;
                    let rel = format!("{parent_rel}/{cname}");
                    let tree = collect_dir_tree_checked(&p)?;
                    plan.dir_archives.push(DirArchivePlan {
                        orig_path: p.clone(),
                        backup_rel: tag_for_rel(&rel),
                        root_mode: tree.root_mode,
                        dirs: tree.dirs,
                        files: tree.files,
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
            .map_err(|msg| InstallError::new("UNSAFE_TARGET_PATH", msg))?
        else {
            continue;
        };
        check_not_protected_path(&cfg_path, paths, home, scope)?;
        match strip_graphify_toml_mcp(&raw, &mut retired_mcp_keys) {
            Ok(Some(cleaned)) if cleaned != raw => {
                let pre_bytes = raw.as_bytes().to_vec();
                let out_bytes = cleaned.into_bytes();
                plan.copy_edits.push(CopyEditPlan {
                    orig_path: cfg_path,
                    backup_rel: tag_for_rel(rel),
                    pre_retire_sha256: sha256_hex(&pre_bytes),
                    pre_retire_bytes: pre_bytes,
                    post_retire_sha256: sha256_hex(&out_bytes),
                    post_retire_bytes: out_bytes,
                    mode: mode_opt.unwrap_or(0o644),
                    comes_from_native_write: false,
                });
                plan.actions.push(format!("cleaned_toml_mcp:{rel}"));
            }
            Ok(_) => {}
            Err(reason) => {
                plan.skipped.push(RetireSkipped {
                    path: cfg_path.to_string_lossy().into_owned(),
                    reason: format!("ambiguous_toml_preserved:{reason}"),
                });
            }
        }
    }

    // 4. Shared Markdown rules / agent prompts
    let md_rels = match scope {
        InstallScope::Global => global_md_rel_targets(),
        InstallScope::Project(_) => project_md_rel_targets(),
    };
    for rel in md_rels {
        let cfg_path = target_root.join(rel);
        ensure_safe_file_target(&cfg_path)?;
        let Some((disk_raw, disk_mode_opt)) = read_existing_regular_text(&cfg_path)
            .map_err(|msg| InstallError::new("UNSAFE_TARGET_PATH", msg))?
        else {
            continue;
        };
        check_not_protected_path(&cfg_path, paths, home, scope)?;
        let pre_bytes = disk_raw.as_bytes().to_vec();
        let mode = disk_mode_opt.unwrap_or(0o644);
        let (input_text, from_native) =
            resolve_input_with_native_override(disk_raw, &cfg_path, &native_overrides)?;
        match strip_graphify_md_section_safe(&input_text) {
            Ok(Some(cleaned)) if cleaned != input_text => {
                let out_bytes = cleaned.into_bytes();
                plan.copy_edits.push(CopyEditPlan {
                    orig_path: cfg_path,
                    backup_rel: tag_for_rel(rel),
                    pre_retire_sha256: sha256_hex(&pre_bytes),
                    pre_retire_bytes: pre_bytes,
                    post_retire_sha256: sha256_hex(&out_bytes),
                    post_retire_bytes: out_bytes,
                    mode,
                    comes_from_native_write: from_native,
                });
                plan.actions.push(format!("cleaned_md_section:{rel}"));
            }
            Ok(_) => {}
            Err(reason) => {
                plan.skipped.push(RetireSkipped {
                    path: cfg_path.to_string_lossy().into_owned(),
                    reason: format!("ambiguous_markdown_preserved:{reason}"),
                });
            }
        }
    }

    validate_backup_plan_safety(
        &plan,
        is_override,
        home,
        paths,
        extra_install_targets,
        rule_mutations,
        hook_mutations,
    )?;

    Ok(plan)
}

fn resolve_input_with_native_override(
    disk_raw: String,
    cfg_path: &Path,
    native_overrides: &HashMap<PathBuf, Vec<u8>>,
) -> Result<(String, bool), InstallError> {
    if let Some((_, nb)) = native_overrides
        .iter()
        .find(|(np, _)| same_logical_path(np, cfg_path))
    {
        let s = String::from_utf8(nb.clone()).map_err(|_| {
            InstallError::new(
                "INTERNAL_ERROR",
                format!("Non-UTF-8 native write buffer for '{}'", cfg_path.display()),
            )
        })?;
        return Ok((s, true));
    }
    Ok((disk_raw, false))
}

fn mcp_cache_dir_has_schema_markers(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        let name = ent.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if p.is_file() && name_str.ends_with(".json") {
            if let Ok(Some((raw, _))) = read_existing_regular_text(&p) {
                if raw.contains("graphify.serve") || raw.contains("query_graph") {
                    return true;
                }
            }
        }
    }
    false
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
        let md = fs::symlink_metadata(&fa.orig_path).map_err(|e| {
            InstallError::new(
                "UNSAFE_TARGET_PATH",
                format!("Failed revalidating '{}': {e}", fa.orig_path.display()),
            )
        })?;
        validate_move_file_security(&fa.orig_path, &md)?;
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
        let target = fs::read_link(&sa.orig_path).map_err(|e| {
            InstallError::new(
                "UNSAFE_TARGET_PATH",
                format!("Failed re-reading symlink '{}': {e}", sa.orig_path.display()),
            )
        })?;
        let s = target.to_str().ok_or_else(|| {
            InstallError::new(
                "UNSAFE_TARGET_PATH",
                format!("Non-UTF-8 symlink target '{}'", sa.orig_path.display()),
            )
        })?;
        if sha256_hex(s.as_bytes()) != sa.sha256 {
            return Err(InstallError::new(
                "UNSAFE_TARGET_PATH",
                format!("Symlink '{}' changed on disk before mutation.", sa.orig_path.display()),
            ));
        }
    }
    for da in &plan.dir_archives {
        let live = collect_dir_tree_checked(&da.orig_path)?;
        let expected_dirs: Vec<(&str, u32)> =
            da.dirs.iter().map(|d| (d.rel_path.as_str(), d.mode)).collect();
        let actual_dirs: Vec<(&str, u32)> =
            live.dirs.iter().map(|d| (d.rel_path.as_str(), d.mode)).collect();
        let expected_files: Vec<(&str, &str, u32)> = da
            .files
            .iter()
            .map(|f| (f.rel_path.as_str(), f.sha256.as_str(), f.mode))
            .collect();
        let actual_files: Vec<(&str, &str, u32)> = live
            .files
            .iter()
            .map(|f| (f.rel_path.as_str(), f.sha256.as_str(), f.mode))
            .collect();
        if live.root_mode != da.root_mode
            || expected_dirs != actual_dirs
            || expected_files != actual_files
        {
            return Err(InstallError::new(
                "UNSAFE_TARGET_PATH",
                format!("Directory '{}' changed on disk before mutation.", da.orig_path.display()),
            ));
        }
    }
    Ok(())
}

// ---------- Phase B Exclusive Backup & Restore Manifest Staging (I2-R01, I2-R02) ----------

struct OwnedStaging {
    created_files: Vec<PathBuf>,
    created_dirs: Vec<PathBuf>,
}

impl OwnedStaging {
    fn new() -> Self {
        Self {
            created_files: Vec::new(),
            created_dirs: Vec::new(),
        }
    }

    fn cleanup_owned_only(self) {
        for f in self.created_files.iter().rev() {
            let _ = fs::remove_file(f);
        }
        for d in self.created_dirs.iter().rev() {
            let _ = fs::remove_dir(d);
        }
    }

    fn create_exclusive_dir(&mut self, dir: &Path, mode: u32) -> Result<(), InstallError> {
        let mut missing = Vec::new();
        let mut cur = dir.to_path_buf();
        loop {
            match fs::symlink_metadata(&cur) {
                Ok(md) => {
                    if md.file_type().is_symlink() || !md.is_dir() {
                        return Err(InstallError::new(
                            "BACKUP_FAILED",
                            format!(
                                "Ancestor '{}' is not a regular directory.",
                                cur.display()
                            ),
                        ));
                    }
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    missing.push(cur.clone());
                    let Some(parent) = cur.parent() else {
                        return Err(InstallError::new(
                            "BACKUP_FAILED",
                            format!("Invalid backup directory path '{}'", dir.display()),
                        ));
                    };
                    cur = parent.to_path_buf();
                }
                Err(e) => {
                    return Err(InstallError::new(
                        "BACKUP_FAILED",
                        format!("Failed inspecting '{}': {e}", cur.display()),
                    ));
                }
            }
        }
        for (idx, d) in missing.iter().rev().enumerate() {
            fs::create_dir(d).map_err(|e| {
                InstallError::new(
                    "BACKUP_FAILED",
                    format!("Failed exclusively creating backup dir '{}': {e}", d.display()),
                )
            })?;
            self.created_dirs.push(d.clone());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let applied = if idx + 1 == missing.len() { mode } else { 0o700 };
                let _ = fs::set_permissions(d, fs::Permissions::from_mode(applied));
            }
            #[cfg(not(unix))]
            let _ = idx;
        }
        Ok(())
    }

    fn write_verified_file(
        &mut self,
        path: &Path,
        bytes: &[u8],
        mode: u32,
        expected_sha: Option<&str>,
    ) -> Result<(), InstallError> {
        write_atomic_mode(path, bytes, Some(mode)).map_err(|e| {
            InstallError::new(
                "BACKUP_FAILED",
                format!("Failed writing backup payload '{}': {e}", path.display()),
            )
        })?;
        self.created_files.push(path.to_path_buf());
        if let Some(exp) = expected_sha {
            let disk = fs::read(path).map_err(|e| {
                InstallError::new(
                    "BACKUP_FAILED",
                    format!("Failed verifying backup payload '{}': {e}", path.display()),
                )
            })?;
            if sha256_hex(&disk) != exp {
                return Err(InstallError::new(
                    "BACKUP_FAILED",
                    format!("Backup payload SHA-256 verification failed at '{}'", path.display()),
                ));
            }
        }
        Ok(())
    }
}

fn build_restore_manifest_bytes(plan: &RetireGraphifyPlan) -> Result<Vec<u8>, InstallError> {
    let mut entries = Vec::new();
    for ce in &plan.copy_edits {
        entries.push(json!({
            "kind": "copy",
            "backup": ce.backup_rel,
            "original": ce.orig_path.to_string_lossy(),
            "original_sha256": ce.pre_retire_sha256,
            "post_retire_sha256": ce.post_retire_sha256,
            "mode": ce.mode,
        }));
    }
    for sa in &plan.symlink_archives {
        entries.push(json!({
            "kind": "symlink",
            "backup": sa.backup_rel,
            "original": sa.orig_path.to_string_lossy(),
            "original_sha256": sa.sha256,
            "post_retire_sha256": Value::Null,
        }));
    }
    for fa in &plan.file_archives {
        entries.push(json!({
            "kind": "move",
            "backup": fa.backup_rel,
            "original": fa.orig_path.to_string_lossy(),
            "original_sha256": fa.sha256,
            "post_retire_sha256": Value::Null,
            "mode": fa.mode,
        }));
    }
    for da in &plan.dir_archives {
        let dir_entries: Vec<Value> = da
            .dirs
            .iter()
            .map(|d| json!({ "rel_path": d.rel_path, "mode": d.mode }))
            .collect();
        let file_entries: Vec<Value> = da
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
        entries.push(json!({
            "kind": "move",
            "backup": da.backup_rel,
            "original": da.orig_path.to_string_lossy(),
            "mode": da.root_mode,
            "original_dirs": dir_entries,
            "original_files": file_entries,
            "post_retire_sha256": Value::Null,
        }));
    }

    let manifest_val = json!({
        "version": RESTORE_MANIFEST_VERSION,
        "scope": plan.scope.kind_str(),
        "target_root": plan.target_root.to_string_lossy(),
        "created_at": now_unix_secs(),
        "restores": entries,
    });
    let mut bytes = serde_json::to_vec_pretty(&manifest_val).map_err(|e| {
        InstallError::new(
            "BACKUP_FAILED",
            format!("Failed serializing {}: {e}", RESTORE_MANIFEST_FILENAME),
        )
    })?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn default_persist_manifest(mf_path: &Path, bytes: &[u8]) -> Result<(), InstallError> {
    write_private_atomic(mf_path, bytes).map_err(|e| {
        InstallError::new(
            "BACKUP_FAILED",
            format!("Failed writing '{}': {e}", mf_path.display()),
        )
    })
}

pub fn stage_retire_backups(plan: &RetireGraphifyPlan) -> Result<Vec<PathBuf>, InstallError> {
    stage_retire_backups_with(plan, default_persist_manifest)
}

fn stage_retire_backups_with<F>(
    plan: &RetireGraphifyPlan,
    persist_manifest: F,
) -> Result<Vec<PathBuf>, InstallError>
where
    F: FnOnce(&Path, &[u8]) -> Result<(), InstallError>,
{
    if !plan.has_mutations() {
        return Ok(Vec::new());
    }

    match fs::symlink_metadata(&plan.backup_dir) {
        Ok(_) => {
            return Err(InstallError::new(
                "BACKUP_FAILED",
                format!(
                    "Backup directory '{}' already exists before Phase B staging.",
                    plan.backup_dir.display()
                ),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(InstallError::new(
                "BACKUP_FAILED",
                format!("Failed checking backup directory '{}': {e}", plan.backup_dir.display()),
            ));
        }
    }

    let mut owned = OwnedStaging::new();
    let stage_res = (|| -> Result<Vec<PathBuf>, InstallError> {
        owned.create_exclusive_dir(&plan.backup_dir, 0o700)?;

        for sa in &plan.symlink_archives {
            let dst = plan.backup_dir.join(&sa.backup_rel);
            let content = format!("{}\n", sa.link_target);
            owned.write_verified_file(&dst, content.as_bytes(), 0o600, None)?;
        }

        for fa in &plan.file_archives {
            let dst = plan.backup_dir.join(&fa.backup_rel);
            owned.write_verified_file(&dst, &fa.bytes, fa.mode, Some(&fa.sha256))?;
        }

        for da in &plan.dir_archives {
            let dir_dst = plan.backup_dir.join(&da.backup_rel);
            owned.create_exclusive_dir(&dir_dst, 0o700)?;
            for d in &da.dirs {
                let sub_dst = dir_dst.join(&d.rel_path);
                owned.create_exclusive_dir(&sub_dst, 0o700)?;
            }
            for f in &da.files {
                let file_dst = dir_dst.join(&f.rel_path);
                if let Some(par) = file_dst.parent() {
                    if par != dir_dst && !par.exists() {
                        owned.create_exclusive_dir(par, 0o700)?;
                    }
                }
                owned.write_verified_file(&file_dst, &f.bytes, f.mode, Some(&f.sha256))?;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                for d in da.dirs.iter().rev() {
                    let _ = fs::set_permissions(
                        dir_dst.join(&d.rel_path),
                        fs::Permissions::from_mode(d.mode),
                    );
                }
                let _ = fs::set_permissions(&dir_dst, fs::Permissions::from_mode(da.root_mode));
            }
        }

        for ce in &plan.copy_edits {
            let dst = plan.backup_dir.join(&ce.backup_rel);
            owned.write_verified_file(
                &dst,
                &ce.pre_retire_bytes,
                ce.mode,
                Some(&ce.pre_retire_sha256),
            )?;
        }

        let mf_bytes = build_restore_manifest_bytes(plan)?;
        let mf_sha = sha256_hex(&mf_bytes);
        let mf_path = plan.backup_dir.join(RESTORE_MANIFEST_FILENAME);
        persist_manifest(&mf_path, &mf_bytes)?;
        owned.created_files.push(mf_path.clone());

        let disk_mf = fs::read(&mf_path).map_err(|e| {
            InstallError::new(
                "BACKUP_FAILED",
                format!("Failed reading persisted restore manifest '{}': {e}", mf_path.display()),
            )
        })?;
        if sha256_hex(&disk_mf) != mf_sha {
            return Err(InstallError::new(
                "BACKUP_FAILED",
                format!("Persisted restore manifest '{}' checksum mismatch.", mf_path.display()),
            ));
        }
        serde_json::from_slice::<Value>(&disk_mf).map_err(|e| {
            InstallError::new(
                "BACKUP_FAILED",
                format!("Persisted restore manifest '{}' is invalid JSON: {e}", mf_path.display()),
            )
        })?;

        Ok(owned.created_files.clone())
    })();

    match stage_res {
        Ok(files) => Ok(files),
        Err(err) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                for d in &owned.created_dirs {
                    let _ = fs::set_permissions(d, fs::Permissions::from_mode(0o700));
                }
            }
            owned.cleanup_owned_only();
            Err(err)
        }
    }
}

pub fn apply_retire_mutations(
    plan: &RetireGraphifyPlan,
    completed: &mut Vec<String>,
) -> Result<Option<PathBuf>, String> {
    apply_retire_mutations_with(
        plan,
        completed,
        |p, bytes, mode| {
            write_atomic_mode(p, bytes, Some(mode)).map_err(|e| std::io::Error::other(e.to_string()))
        },
        |p| fs::remove_file(p),
        |p| fs::remove_dir_all(p),
    )
}

fn apply_retire_mutations_with<FW, FF, FD>(
    plan: &RetireGraphifyPlan,
    completed: &mut Vec<String>,
    mut write_fn: FW,
    mut rm_file_fn: FF,
    mut rm_dir_fn: FD,
) -> Result<Option<PathBuf>, String>
where
    FW: FnMut(&Path, &[u8], u32) -> std::io::Result<()>,
    FF: FnMut(&Path) -> std::io::Result<()>,
    FD: FnMut(&Path) -> std::io::Result<()>,
{
    if !plan.has_mutations() {
        return Ok(None);
    }
    let mf_path = plan.backup_dir.join(RESTORE_MANIFEST_FILENAME);
    if !mf_path.is_file() {
        return Err(format!(
            "Restore manifest '{}' missing before Phase C mutation.",
            mf_path.display()
        ));
    }

    for ce in &plan.copy_edits {
        write_fn(&ce.orig_path, &ce.post_retire_bytes, ce.mode).map_err(|e| {
            format!(
                "Failed updating '{}': {e} (verified backups preserved at '{}')",
                ce.orig_path.display(),
                plan.backup_dir.display()
            )
        })?;
        completed.push(ce.orig_path.to_string_lossy().into_owned());
    }

    for sa in &plan.symlink_archives {
        rm_file_fn(&sa.orig_path).map_err(|e| {
            format!(
                "Failed removing symlink '{}': {e} (verified backups preserved at '{}')",
                sa.orig_path.display(),
                plan.backup_dir.display()
            )
        })?;
        completed.push(sa.orig_path.to_string_lossy().into_owned());
    }

    for fa in &plan.file_archives {
        rm_file_fn(&fa.orig_path).map_err(|e| {
            format!(
                "Failed removing '{}': {e} (verified backups preserved at '{}')",
                fa.orig_path.display(),
                plan.backup_dir.display()
            )
        })?;
        completed.push(fa.orig_path.to_string_lossy().into_owned());
    }

    for da in &plan.dir_archives {
        rm_dir_fn(&da.orig_path).map_err(|e| {
            format!(
                "Failed removing '{}': {e} (verified backups preserved at '{}')",
                da.orig_path.display(),
                plan.backup_dir.display()
            )
        })?;
        completed.push(da.orig_path.to_string_lossy().into_owned());
    }

    Ok(Some(mf_path))
}

// ---------- Standalone Restore Verification & Application (I2-R03, I2-R04) ----------

#[derive(Debug, Clone)]
enum RestorePayload {
    Copy {
        backup_bytes: Vec<u8>,
        expected_post_sha: Option<String>,
        legacy_missing_post_sha: bool,
        mode: u32,
        overwrite_backup_orig_bytes: Option<Vec<u8>>,
    },
    MoveFile {
        backup_bytes: Vec<u8>,
        mode: u32,
    },
    MoveDir {
        root_mode: u32,
        dirs: Vec<StagedDirEntry>,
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
        expected_sha: String,
        new_bytes: Vec<u8>,
        mode: u32,
        new_block_sha256: String,
    },
    ProjectRule {
        path: PathBuf,
        original_bytes: Vec<u8>,
        expected_sha: String,
        new_bytes: Vec<u8>,
        mode: u32,
        new_file_sha256: String,
    },
}

#[derive(Debug)]
pub struct RestoreOutcome {
    pub restored_paths: Vec<String>,
    pub rule_paths_updated: Vec<String>,
    pub backup_records: Vec<String>,
}

fn ensure_no_symlink_under_root(root: &Path, rel: &Path) -> Result<fs::Metadata, InstallError> {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        let md = fs::symlink_metadata(&cur).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                InstallError::new("MISSING_BACKUP_FILE", format!("MISSING_BACKUP_FILE: '{}'", cur.display()))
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
            js.iter()
                .chain(tm.iter())
                .chain(mds.iter())
                .map(|r| root.join(r))
                .collect()
        }
        "move" | "symlink" => match scope {
            InstallScope::Global => global_artifact_rel_targets(),
            InstallScope::Project(_) => project_artifact_rel_targets(),
        }
        .iter()
        .map(|r| root.join(r))
        .collect(),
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

fn ensure_restore_target_absent(path: &Path) -> Result<(), InstallError> {
    if let Some(par) = path.parent() {
        ensure_safe_directory_target(par)?;
    }
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(md) if md.file_type().is_symlink() => Err(InstallError::new(
            "UNSAFE_TARGET_PATH",
            format!("Refusing symlink at restore destination '{}'.", path.display()),
        )),
        Ok(_) => Err(InstallError::new(
            "RESTORE_CONFLICT",
            format!(
                "Restore target '{}' already exists on disk; refusing overwrite.",
                path.display()
            ),
        )),
        Err(e) => Err(InstallError::new(
            "UNSAFE_TARGET_PATH",
            format!("Failed checking restore target '{}': {e}", path.display()),
        )),
    }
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
            validate_sha256_hex(expected, field)?;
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

pub fn handle_restore_graphify(
    bak_dir: &Path,
    force: bool,
    dry_run: bool,
    as_json: bool,
) -> ExitCode {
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

fn build_restore_plan(bak_dir: &Path, force: bool) -> Result<RestorePlan, InstallError> {
    let bak_md = fs::symlink_metadata(bak_dir).map_err(|e| {
        InstallError::new(
            "INVALID_BACKUP_MANIFEST",
            format!("Backup directory '{}' unavailable: {e}", bak_dir.display()),
        )
    })?;
    if bak_md.file_type().is_symlink() || !bak_md.is_dir() {
        return Err(InstallError::new(
            "UNSAFE_TARGET_PATH",
            format!("Backup path '{}' must be a regular directory.", bak_dir.display()),
        ));
    }

    let home = resolve_home_dir();
    let mf_path = bak_dir.join(RESTORE_MANIFEST_FILENAME);
    let mf_md = fs::symlink_metadata(&mf_path).map_err(|e| {
        InstallError::new(
            "INVALID_BACKUP_MANIFEST",
            format!("Restore manifest '{}' missing or unreadable: {e}", mf_path.display()),
        )
    })?;
    if mf_md.file_type().is_symlink() || !mf_md.is_file() {
        return Err(InstallError::new(
            "UNSAFE_TARGET_PATH",
            format!("Restore manifest '{}' is a symlink or non-regular file.", mf_path.display()),
        ));
    }

    let raw_mf = fs::read_to_string(&mf_path).map_err(|e| {
        InstallError::new(
            "INVALID_BACKUP_MANIFEST",
            format!("Failed reading restore manifest '{}': {e}", mf_path.display()),
        )
    })?;
    ensure_no_duplicate_json_keys(&raw_mf, &mf_path).map_err(|msg| {
        InstallError::new(
            "INVALID_BACKUP_MANIFEST",
            format!("Duplicate JSON key in restore manifest: {msg}"),
        )
    })?;
    let mf_val: Value = serde_json::from_str(&raw_mf).map_err(|e| {
        InstallError::new(
            "INVALID_BACKUP_MANIFEST",
            format!("Invalid JSON in restore manifest '{}': {e}", mf_path.display()),
        )
    })?;

    let mf_obj = mf_val.as_object().ok_or_else(|| {
        InstallError::new("INVALID_BACKUP_MANIFEST", "Restore manifest root must be a JSON object.")
    })?;

    let is_versioned = match mf_obj.get("version") {
        None => false,
        Some(v) if v.as_u64() == Some(RESTORE_MANIFEST_VERSION) => true,
        Some(v) => {
            return Err(InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                format!("Unsupported restore manifest version: {v}"),
            ));
        }
    };

    let scope_str = mf_obj
        .get("scope")
        .and_then(Value::as_str)
        .ok_or_else(|| InstallError::new("INVALID_BACKUP_MANIFEST", "Restore manifest missing 'scope'."))?;
    let target_root = match mf_obj.get("target_root").and_then(Value::as_str) {
        Some(raw) => {
            if raw.is_empty() || raw.contains('\0') {
                return Err(InstallError::new(
                    "INVALID_BACKUP_MANIFEST",
                    "Restore manifest contains invalid 'target_root'.",
                ));
            }
            let p = PathBuf::from(raw);
            if !p.is_absolute() {
                return Err(InstallError::new(
                    "INVALID_BACKUP_MANIFEST",
                    format!("Restore 'target_root' must be absolute: '{}'", p.display()),
                ));
            }
            p
        }
        None if !is_versioned && scope_str == "global" => home.clone(),
        None => {
            return Err(InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                "Restore manifest missing 'target_root'.",
            ));
        }
    };

    let scope = match scope_str {
        "global" => {
            if !same_logical_path(&target_root, &home) {
                return Err(InstallError::new(
                    "INVALID_BACKUP_MANIFEST",
                    format!(
                        "Global restore manifest 'target_root' ({}) does not match current HOME ({}).",
                        target_root.display(),
                        home.display()
                    ),
                ));
            }
            InstallScope::Global
        }
        "project" => InstallScope::Project(target_root.clone()),
        other => {
            return Err(InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                format!("Invalid restore manifest scope '{other}'."),
            ));
        }
    };
    let paths = ResolvedPaths::resolve(scope.project_root());
    check_not_protected_path(bak_dir, &paths, &home, &scope)?;
    if matches!(scope, InstallScope::Project(_)) {
        ensure_safe_directory_target(&target_root)?;
    }

    let restores_arr = mf_obj
        .get("restores")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            InstallError::new("INVALID_BACKUP_MANIFEST", "Restore manifest missing 'restores' array.")
        })?;

    let mut items = Vec::with_capacity(restores_arr.len());
    let mut seen_originals: HashSet<String> = HashSet::new();

    for entry in restores_arr {
        let obj = entry.as_object().ok_or_else(|| {
            InstallError::new("INVALID_BACKUP_MANIFEST", "Restore entry must be a JSON object.")
        })?;
        let kind = obj
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| InstallError::new("INVALID_BACKUP_MANIFEST", "Restore entry missing 'kind'."))?;
        let backup_rel = obj
            .get("backup")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                InstallError::new("INVALID_BACKUP_MANIFEST", "Restore entry missing 'backup'.")
            })?;
        let original_raw = obj
            .get("original")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                InstallError::new("INVALID_BACKUP_MANIFEST", "Restore entry missing 'original'.")
            })?;
        if !seen_originals.insert(original_raw.to_string()) {
            return Err(InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                format!("Duplicate original target '{}' in restore manifest.", original_raw),
            ));
        }

        let bak_rel_path = validate_safe_rel_backup_path(backup_rel)?;
        let bak_item_md = ensure_no_symlink_under_root(bak_dir, &bak_rel_path)?;
        let bak_item_path = bak_dir.join(&bak_rel_path);

        if original_raw.contains('\0') {
            return Err(InstallError::new("INVALID_BACKUP_MANIFEST", "NUL byte in restore target path."));
        }
        let orig_path = PathBuf::from(original_raw);
        if !orig_path.is_absolute() {
            return Err(InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                format!("Restore target '{}' must be absolute.", orig_path.display()),
            ));
        }
        if !is_allowlisted_restore_target(&orig_path, &scope, &target_root, kind) {
            return Err(InstallError::new(
                "UNSAFE_TARGET_PATH",
                format!(
                    "Restore target '{}' (kind '{}') is not within allowlisted scope targets.",
                    orig_path.display(),
                    kind
                ),
            ));
        }
        check_not_protected_path(&orig_path, &paths, &home, &scope)?;
        if let Some(par) = orig_path.parent() {
            ensure_safe_directory_target(par)?;
        }

        match kind {
            "copy" => {
                if !bak_item_md.is_file() {
                    return Err(InstallError::new(
                        "MISSING_BACKUP_FILE",
                        format!("Backup payload '{}' is not a regular file.", bak_item_path.display()),
                    ));
                }
                let backup_bytes = fs::read(&bak_item_path).map_err(|e| {
                    InstallError::new(
                        "BACKUP_CORRUPTED",
                        format!("Failed reading backup '{}': {e}", bak_item_path.display()),
                    )
                })?;
                verify_sha_field_if_present(
                    obj,
                    "original_sha256",
                    &sha256_hex(&backup_bytes),
                    is_versioned,
                    &orig_path,
                )?;

                let mode = parse_manifest_mode(obj.get("mode"), false, &orig_path, 0o644)?;
                ensure_safe_file_target(&orig_path)?;

                let live_bytes = read_optional_regular_bytes(&orig_path)?;
                let mut overwrite_backup_orig_bytes = None;
                let mut expected_post_sha = None;
                let mut legacy_missing_post_sha = false;

                match obj.get("post_retire_sha256") {
                    Some(Value::String(post_sha)) => {
                        validate_sha256_hex(post_sha, "post_retire_sha256")?;
                        expected_post_sha = Some(post_sha.clone());
                        if let Some(ref live) = live_bytes {
                            let live_sha = sha256_hex(live);
                            if !live_sha.eq_ignore_ascii_case(post_sha) {
                                return Err(InstallError::new(
                                    "RESTORE_CONFLICT",
                                    format!(
                                        "Target '{}' was modified after retirement (expected {}, found {}).",
                                        orig_path.display(),
                                        post_sha,
                                        live_sha
                                    ),
                                ));
                            }
                        }
                    }
                    Some(Value::Null) | None => {
                        if is_versioned {
                            return Err(InstallError::new(
                                "INVALID_BACKUP_MANIFEST",
                                format!("Versioned copy item '{}' missing 'post_retire_sha256'.", orig_path.display()),
                            ));
                        }
                        if !force {
                            return Err(InstallError::new(
                                "LEGACY_BACKUP_UNVERIFIED",
                                format!(
                                    "LEGACY_BACKUP_UNVERIFIED: Legacy backup entry '{}' lacks 'post_retire_sha256'; pass --force to restore.",
                                    orig_path.display()
                                ),
                            ));
                        }
                        legacy_missing_post_sha = true;
                        overwrite_backup_orig_bytes = live_bytes;
                    }
                    Some(_) => {
                        return Err(InstallError::new(
                            "INVALID_BACKUP_MANIFEST",
                            "Field 'post_retire_sha256' must be a string or null.",
                        ));
                    }
                }

                items.push(RestoreItemPlan {
                    original: orig_path,
                    payload: RestorePayload::Copy {
                        backup_bytes,
                        expected_post_sha,
                        legacy_missing_post_sha,
                        mode,
                        overwrite_backup_orig_bytes,
                    },
                });
            }
            "symlink" => {
                if !bak_item_md.is_file() {
                    return Err(InstallError::new(
                        "MISSING_BACKUP_FILE",
                        format!("Symlink backup '{}' missing or not a file.", bak_item_path.display()),
                    ));
                }
                let raw = fs::read_to_string(&bak_item_path).map_err(|e| {
                    InstallError::new(
                        "BACKUP_CORRUPTED",
                        format!("Failed reading symlink backup '{}': {e}", bak_item_path.display()),
                    )
                })?;
                let target_str = raw.trim_end_matches(&['\n', '\r'][..]).to_string();
                if target_str.is_empty() || target_str.contains('\0') {
                    return Err(InstallError::new(
                        "BACKUP_CORRUPTED",
                        format!("Corrupted symlink target in '{}'.", bak_item_path.display()),
                    ));
                }
                verify_sha_field_if_present(
                    obj,
                    "original_sha256",
                    &sha256_hex(target_str.as_bytes()),
                    is_versioned,
                    &orig_path,
                )?;
                ensure_restore_target_absent(&orig_path)?;
                items.push(RestoreItemPlan {
                    original: orig_path,
                    payload: RestorePayload::Symlink { link_target: target_str },
                });
            }
            "move" => {
                ensure_restore_target_absent(&orig_path)?;
                if bak_item_md.is_file() {
                    let backup_bytes = fs::read(&bak_item_path).map_err(|e| {
                        InstallError::new(
                            "BACKUP_CORRUPTED",
                            format!("Failed reading backup '{}': {e}", bak_item_path.display()),
                        )
                    })?;
                    verify_sha_field_if_present(
                        obj,
                        "original_sha256",
                        &sha256_hex(&backup_bytes),
                        is_versioned,
                        &orig_path,
                    )?;
                    let mode = parse_manifest_mode(obj.get("mode"), false, &orig_path, 0o644)?;
                    items.push(RestoreItemPlan {
                        original: orig_path,
                        payload: RestorePayload::MoveFile { backup_bytes, mode },
                    });
                } else if bak_item_md.is_dir() {
                    let disk_tree = collect_dir_tree_checked(&bak_item_path)?;
                    let root_mode = parse_manifest_mode(
                        obj.get("mode"),
                        is_versioned,
                        &orig_path,
                        disk_tree.root_mode,
                    )?;
                    let expected_files = parse_dir_file_manifest(obj, &orig_path)?;
                    let expected_dirs = parse_dir_subdir_manifest(obj, is_versioned, &orig_path)?;

                    // Enforce 1-to-1 bijection between backup directory contents and manifest inventory.
                    let disk_file_map: HashMap<&str, &StagedDirFile> = disk_tree
                        .files
                        .iter()
                        .map(|f| (f.rel_path.as_str(), f))
                        .collect();
                    let mut staged_files = Vec::with_capacity(expected_files.len());
                    for (rel, exp_sha, exp_mode_opt) in &expected_files {
                        let Some(df) = disk_file_map.get(rel.as_str()) else {
                            return Err(InstallError::new(
                                "MISSING_BACKUP_FILE",
                                format!("MISSING_BACKUP_FILE: '{}/{}'", bak_item_path.display(), rel),
                            ));
                        };
                        if !exp_sha.eq_ignore_ascii_case(&df.sha256) {
                            return Err(InstallError::new(
                                "BACKUP_CORRUPTED",
                                format!(
                                    "Backup file SHA-256 mismatch at '{}/{}' (expected {}, actual {}).",
                                    bak_item_path.display(),
                                    rel,
                                    exp_sha,
                                    df.sha256
                                ),
                            ));
                        }
                        staged_files.push(StagedDirFile {
                            rel_path: rel.clone(),
                            bytes: df.bytes.clone(),
                            sha256: df.sha256.clone(),
                            mode: exp_mode_opt.unwrap_or(df.mode),
                        });
                    }
                    let exp_file_set: HashSet<&str> =
                        expected_files.iter().map(|(r, _, _)| r.as_str()).collect();
                    for df in &disk_tree.files {
                        if !exp_file_set.contains(df.rel_path.as_str()) {
                            return Err(InstallError::new(
                                "BACKUP_CORRUPTED",
                                format!(
                                    "Unmanifested extra file '{}/{}' found inside backup directory.",
                                    bak_item_path.display(),
                                    df.rel_path
                                ),
                            ));
                        }
                    }

                    let final_dirs = if let Some(edirs) = expected_dirs {
                        let disk_dir_set: HashSet<&str> =
                            disk_tree.dirs.iter().map(|d| d.rel_path.as_str()).collect();
                        let exp_dir_set: HashSet<&str> =
                            edirs.iter().map(|d| d.rel_path.as_str()).collect();
                        if disk_dir_set != exp_dir_set {
                            return Err(InstallError::new(
                                "BACKUP_CORRUPTED",
                                format!(
                                    "Directory structure mismatch between manifest and backup archive '{}'.",
                                    bak_item_path.display()
                                ),
                            ));
                        }
                        edirs
                    } else {
                        disk_tree.dirs
                    };

                    items.push(RestoreItemPlan {
                        original: orig_path,
                        payload: RestorePayload::MoveDir {
                            root_mode,
                            dirs: final_dirs,
                            files: staged_files,
                        },
                    });
                } else {
                    return Err(InstallError::new(
                        "UNSAFE_TARGET_PATH",
                        format!("Unsupported backup payload type at '{}'.", bak_item_path.display()),
                    ));
                }
            }
            other => {
                return Err(InstallError::new(
                    "INVALID_BACKUP_MANIFEST",
                    format!("Unknown restore entry kind '{other}'."),
                ));
            }
        }
    }

    let rule_syncs = plan_post_restore_rule_sync(&scope, &home, &paths, &items)?;
    let run_stamp = format!("{}", now_unix_secs() as u64);

    Ok(RestorePlan {
        backup_dir: bak_dir.to_path_buf(),
        scope,
        data_dir: paths.data_dir,
        run_stamp,
        items,
        rule_syncs,
    })
}

fn parse_manifest_mode(
    val: Option<&Value>,
    required: bool,
    context: &Path,
    default: u32,
) -> Result<u32, InstallError> {
    match val {
        Some(v) => {
            let m = v.as_u64().ok_or_else(|| {
                InstallError::new(
                    "INVALID_BACKUP_MANIFEST",
                    format!("Field 'mode' must be an integer for '{}'.", context.display()),
                )
            })?;
            if m > 0o777 {
                return Err(InstallError::new(
                    "INVALID_BACKUP_MANIFEST",
                    format!("Field 'mode' out of range (0..=0777) for '{}'.", context.display()),
                ));
            }
            Ok(m as u32)
        }
        None if required => Err(InstallError::new(
            "INVALID_BACKUP_MANIFEST",
            format!("Versioned restore item '{}' missing 'mode'.", context.display()),
        )),
        None => Ok(default),
    }
}

fn parse_dir_file_manifest(
    obj: &Map<String, Value>,
    orig_path: &Path,
) -> Result<Vec<(String, String, Option<u32>)>, InstallError> {
    let arr = obj
        .get("original_files")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                format!("Move directory '{}' missing valid 'original_files' array.", orig_path.display()),
            )
        })?;
    let mut out = Vec::with_capacity(arr.len());
    let mut seen = HashSet::new();
    for entry in arr {
        let eo = entry.as_object().ok_or_else(|| {
            InstallError::new("INVALID_BACKUP_MANIFEST", "Invalid entry in 'original_files'.")
        })?;
        let rel = eo
            .get("rel_path")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                InstallError::new("INVALID_BACKUP_MANIFEST", "Missing 'rel_path' in 'original_files'.")
            })?;
        let _ = validate_safe_rel_backup_path(rel)?;
        if !seen.insert(rel.to_string()) {
            return Err(InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                format!("Duplicate 'rel_path' entry '{rel}' in 'original_files'."),
            ));
        }
        let sha = eo
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                InstallError::new("INVALID_BACKUP_MANIFEST", "Missing 'sha256' in 'original_files'.")
            })?;
        validate_sha256_hex(sha, "original_files.sha256")?;
        let mode_opt = match eo.get("mode") {
            Some(v) => Some(parse_manifest_mode(Some(v), true, orig_path, 0o644)?),
            None => None,
        };
        out.push((rel.to_string(), sha.to_string(), mode_opt));
    }
    Ok(out)
}

fn parse_dir_subdir_manifest(
    obj: &Map<String, Value>,
    is_versioned: bool,
    orig_path: &Path,
) -> Result<Option<Vec<StagedDirEntry>>, InstallError> {
    let Some(val) = obj.get("original_dirs") else {
        if is_versioned {
            return Err(InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                format!("Versioned move directory '{}' missing 'original_dirs'.", orig_path.display()),
            ));
        }
        return Ok(None);
    };
    let arr = val.as_array().ok_or_else(|| {
        InstallError::new(
            "INVALID_BACKUP_MANIFEST",
            format!("Field 'original_dirs' must be an array for '{}'.", orig_path.display()),
        )
    })?;
    let mut out = Vec::with_capacity(arr.len());
    let mut seen = HashSet::new();
    for entry in arr {
        let eo = entry.as_object().ok_or_else(|| {
            InstallError::new("INVALID_BACKUP_MANIFEST", "Invalid entry in 'original_dirs'.")
        })?;
        let rel = eo
            .get("rel_path")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                InstallError::new("INVALID_BACKUP_MANIFEST", "Missing 'rel_path' in 'original_dirs'.")
            })?;
        let _ = validate_safe_rel_backup_path(rel)?;
        if !seen.insert(rel.to_string()) {
            return Err(InstallError::new(
                "INVALID_BACKUP_MANIFEST",
                format!("Duplicate 'rel_path' entry '{rel}' in 'original_dirs'."),
            ));
        }
        let mode = parse_manifest_mode(eo.get("mode"), is_versioned, orig_path, 0o755)?;
        out.push(StagedDirEntry {
            rel_path: rel.to_string(),
            mode,
        });
    }
    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(Some(out))
}

fn read_optional_regular_bytes(path: &Path) -> Result<Option<Vec<u8>>, InstallError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Ok(md) => {
            validate_existing_file_security(path, &md).map_err(|e| {
                InstallError::new(
                    "UNSAFE_TARGET_PATH",
                    format!("Refusing unsafe live file '{}': {e}", path.display()),
                )
            })?;
            fs::read(path).map(Some).map_err(|e| {
                InstallError::new(
                    "RESTORE_CONFLICT",
                    format!("Failed reading existing target '{}': {e}", path.display()),
                )
            })
        }
        Err(e) => Err(InstallError::new(
            "UNSAFE_TARGET_PATH",
            format!("Failed checking target '{}': {e}", path.display()),
        )),
    }
}

fn plan_post_restore_rule_sync(
    scope: &InstallScope,
    home: &Path,
    paths: &ResolvedPaths,
    items: &[RestoreItemPlan],
) -> Result<Vec<RuleSyncTarget>, InstallError> {
    let mf_path = manifest_path_for(&paths.data_dir, scope);
    let Some(manifest) = load_manifest(&mf_path)
        .map_err(|msg| InstallError::new("INVALID_MANIFEST", msg))?
    else {
        return Ok(Vec::new());
    };

    let identity = BinaryIdentity::current();
    validate_manifest_for_scope(&manifest, &mf_path, scope, identity, home, paths)?;
    let cli_arg = quote_cli_arg(Path::new(&manifest.binary.path))
        .map_err(|msg| InstallError::new("INVALID_MANIFEST", msg))?;
    let skill_root = format_skill_root(scope);

    let mut targets = Vec::new();
    match scope {
        InstallScope::Global => {
            let block = always_on_rule_block_variant(&cli_arg, &skill_root, false);
            let new_block_sha256 = sha256_hex(block.as_bytes());
            for rr in &manifest.owned_rule_blocks {
                let p = PathBuf::from(&rr.path);
                ensure_safe_file_target(&p)?;
                check_not_protected_path(&p, paths, home, scope)?;
                let Some((raw, mode_opt)) = read_existing_regular_text(&p)
                    .map_err(|msg| InstallError::new("UNSAFE_TARGET_PATH", msg))?
                else {
                    continue;
                };
                let Ok(Some((s, e))) = find_unique_rule_block(&raw, &p) else {
                    continue;
                };
                if sha256_hex(&raw.as_bytes()[s..e]) != rr.block_sha256 {
                    continue;
                }
                let base_text = match items.iter().find(|it| same_logical_path(&it.original, &p)) {
                    Some(RestoreItemPlan {
                        payload: RestorePayload::Copy { backup_bytes, .. },
                        ..
                    }) => String::from_utf8(backup_bytes.clone()).map_err(|_| {
                        InstallError::new(
                            "INVALID_BACKUP_MANIFEST",
                            format!("Restored rule file '{}' is non-UTF-8.", p.display()),
                        )
                    })?,
                    _ => raw.clone(),
                };
                let new_bytes = render_upserted_rule_block_text(&base_text, &block, &p)
                    .map_err(|msg| InstallError::new("AMBIGUOUS_HOST_CONFIG", msg))?;
                if new_bytes != base_text.as_bytes() {
                    let original_bytes = raw.into_bytes();
                    targets.push(RuleSyncTarget::GlobalRule {
                        path: p,
                        expected_sha: sha256_hex(&original_bytes),
                        original_bytes,
                        new_bytes,
                        mode: mode_opt.unwrap_or(0o644),
                        new_block_sha256: new_block_sha256.clone(),
                    });
                }
            }
        }
        InstallScope::Project(_) => {
            let rendered = render_project_locate_rule(&cli_arg, &skill_root, false);
            let new_bytes = rendered.into_bytes();
            let new_sha = sha256_hex(&new_bytes);
            for rec in &manifest.owned_files {
                if rec.kind != "rule" {
                    continue;
                }
                let p = PathBuf::from(&rec.path);
                ensure_safe_file_target(&p)?;
                check_not_protected_path(&p, paths, home, scope)?;
                let Some((raw, mode_opt)) = read_existing_regular_text(&p)
                    .map_err(|msg| InstallError::new("UNSAFE_TARGET_PATH", msg))?
                else {
                    continue;
                };
                let orig_bytes = raw.into_bytes();
                let orig_sha = sha256_hex(&orig_bytes);
                if orig_sha != rec.sha256 {
                    continue;
                }
                if new_bytes != orig_bytes {
                    targets.push(RuleSyncTarget::ProjectRule {
                        path: p,
                        original_bytes: orig_bytes,
                        expected_sha: orig_sha,
                        new_bytes: new_bytes.clone(),
                        mode: mode_opt.unwrap_or(0o644),
                        new_file_sha256: new_sha.clone(),
                    });
                }
            }
        }
    }
    Ok(targets)
}

fn apply_restore_plan(plan: &RestorePlan) -> Result<RestoreOutcome, InstallError> {
    apply_restore_plan_with(
        plan,
        |p, bytes, mode| {
            write_atomic_mode(p, bytes, Some(mode)).map_err(|e| std::io::Error::other(e.to_string()))
        },
        create_symlink,
    )
}

fn apply_restore_plan_with<FW, FS>(
    plan: &RestorePlan,
    mut write_fn: FW,
    mut symlink_fn: FS,
) -> Result<RestoreOutcome, InstallError>
where
    FW: FnMut(&Path, &[u8], u32) -> std::io::Result<()>,
    FS: FnMut(&str, &Path) -> std::io::Result<()>,
{
    // Phase A: Revalidate every target state right before staging backups and applying.
    let mut pending = Vec::new();
    for item in &plan.items {
        if let Some(par) = item.original.parent() {
            ensure_safe_directory_target(par)?;
        }
        match &item.payload {
            RestorePayload::Copy {
                expected_post_sha,
                legacy_missing_post_sha,
                overwrite_backup_orig_bytes,
                ..
            } => {
                ensure_safe_file_target(&item.original)?;
                match (expected_post_sha, *legacy_missing_post_sha) {
                    (Some(exp), _) => match read_optional_regular_bytes(&item.original)? {
                        Some(live) => {
                            let lsha = sha256_hex(&live);
                            if !lsha.eq_ignore_ascii_case(exp) {
                                match overwrite_backup_orig_bytes {
                                    Some(orig) if sha256_hex(orig) == lsha => {}
                                    _ => {
                                        return Err(InstallError::new(
                                            "RESTORE_CONFLICT",
                                            format!(
                                                "Target '{}' changed on disk before restore.",
                                                item.original.display()
                                            ),
                                        ));
                                    }
                                }
                            }
                        }
                        None if overwrite_backup_orig_bytes.is_some() => {
                            return Err(InstallError::new(
                                "RESTORE_CONFLICT",
                                format!(
                                    "Target '{}' vanished on disk before restore.",
                                    item.original.display()
                                ),
                            ));
                        }
                        None => {}
                    },
                    (None, true) => {
                        if let Some(orig) = overwrite_backup_orig_bytes {
                            let live = read_optional_regular_bytes(&item.original)?.ok_or_else(|| {
                                InstallError::new(
                                    "RESTORE_CONFLICT",
                                    format!(
                                        "Target '{}' vanished before legacy --force overwrite.",
                                        item.original.display()
                                    ),
                                )
                            })?;
                            if sha256_hex(&live) != sha256_hex(orig) {
                                return Err(InstallError::new(
                                    "RESTORE_CONFLICT",
                                    format!(
                                        "Target '{}' changed before legacy --force overwrite.",
                                        item.original.display()
                                    ),
                                ));
                            }
                        } else {
                            ensure_restore_target_absent(&item.original)?;
                        }
                    }
                    (None, false) => ensure_restore_target_absent(&item.original)?,
                }
                if let Some(ref orig_bytes) = overwrite_backup_orig_bytes {
                    pending.push(PendingBackup {
                        kind: PendingBackupKind::Adjacent {
                            orig_path: item.original.clone(),
                        },
                        orig_bytes: orig_bytes.clone(),
                    });
                }
            }
            RestorePayload::MoveFile { .. }
            | RestorePayload::MoveDir { .. }
            | RestorePayload::Symlink { .. } => {
                ensure_restore_target_absent(&item.original)?;
            }
        }
    }

    for rs in &plan.rule_syncs {
        match rs {
            RuleSyncTarget::GlobalRule {
                path,
                expected_sha,
                original_bytes,
                ..
            }
            | RuleSyncTarget::ProjectRule {
                path,
                expected_sha,
                original_bytes,
                ..
            } => {
                let _ = revalidate_existing_with_sha(path, expected_sha, "rule sync target")?;
                pending.push(PendingBackup {
                    kind: PendingBackupKind::Adjacent {
                        orig_path: path.clone(),
                    },
                    orig_bytes: original_bytes.clone(),
                });
            }
        }
    }

    // Phase B: Stage adjacent overwrite backups before the first Phase C mutation.
    let created_backups = write_pending_backups(&plan.data_dir, &plan.run_stamp, pending)?;
    let backup_records: Vec<String> = created_backups
        .iter()
        .map(|b| format!("{} -> {}", b.original_path, b.backup_path))
        .collect();

    let mf_path = manifest_path_for(&plan.data_dir, &plan.scope);
    let mut planned_targets: Vec<String> = plan
        .items
        .iter()
        .map(|i| i.original.to_string_lossy().into_owned())
        .collect();
    for rs in &plan.rule_syncs {
        let p = match rs {
            RuleSyncTarget::GlobalRule { path, .. } | RuleSyncTarget::ProjectRule { path, .. } => {
                path
            }
        };
        let ps = p.to_string_lossy().into_owned();
        if !planned_targets.contains(&ps) {
            planned_targets.push(ps);
        }
    }
    if !plan.rule_syncs.is_empty() {
        planned_targets.push(mf_path.to_string_lossy().into_owned());
    }

    let mut completed = Vec::new();
    let remaining_after = |done: &[String]| -> Vec<String> {
        planned_targets
            .iter()
            .filter(|t| !done.contains(t))
            .cloned()
            .collect()
    };

    // Phase C: Restore items sequentially with honest partial-apply reporting.
    let mut restored_paths = Vec::new();
    for item in &plan.items {
        let res: Result<(), String> = match &item.payload {
            RestorePayload::Copy {
                backup_bytes, mode, ..
            }
            | RestorePayload::MoveFile {
                backup_bytes, mode, ..
            } => write_fn(&item.original, backup_bytes, *mode)
                .map_err(|e| format!("Failed restoring '{}': {e}", item.original.display())),
            RestorePayload::MoveDir {
                root_mode,
                dirs,
                files,
            } => restore_dir_archive(&item.original, *root_mode, dirs, files, &mut write_fn),
            RestorePayload::Symlink { link_target } => symlink_fn(link_target, &item.original)
                .map_err(|e| format!("Failed restoring symlink '{}': {e}", item.original.display())),
        };
        if let Err(msg) = res {
            return Err(partial_apply_error(
                "WRITE_FAILED",
                msg,
                &completed,
                &created_backups,
                &remaining_after(&completed),
                Some(true),
            ));
        }
        let s = item.original.to_string_lossy().into_owned();
        completed.push(s.clone());
        restored_paths.push(s);
    }

    let mut rule_paths_updated = Vec::new();
    if !plan.rule_syncs.is_empty() {
        let loaded = load_manifest(&mf_path);
        let mut manifest_opt = match loaded {
            Ok(m) => m,
            Err(msg) => {
                return Err(partial_apply_error(
                    "INVALID_MANIFEST",
                    msg,
                    &completed,
                    &created_backups,
                    &remaining_after(&completed),
                    Some(true),
                ));
            }
        };
        for rs in &plan.rule_syncs {
            match rs {
                RuleSyncTarget::GlobalRule {
                    path,
                    new_bytes,
                    mode,
                    new_block_sha256,
                    ..
                } => {
                    if let Err(e) = write_fn(path, new_bytes, *mode) {
                        return Err(partial_apply_error(
                            "WRITE_FAILED",
                            format!("Failed syncing global rule '{}': {e}", path.display()),
                            &completed,
                            &created_backups,
                            &remaining_after(&completed),
                            Some(true),
                        ));
                    }
                    let ps = path.to_string_lossy().into_owned();
                    if let Some(ref mut mf) = manifest_opt {
                        if let Some(rec) = mf
                            .owned_rule_blocks
                            .iter_mut()
                            .find(|r| same_logical_path(Path::new(&r.path), path))
                        {
                            rec.block_sha256 = new_block_sha256.clone();
                        }
                    }
                    completed.push(ps.clone());
                    rule_paths_updated.push(ps);
                }
                RuleSyncTarget::ProjectRule {
                    path,
                    new_bytes,
                    mode,
                    new_file_sha256,
                    ..
                } => {
                    if let Err(e) = write_fn(path, new_bytes, *mode) {
                        return Err(partial_apply_error(
                            "WRITE_FAILED",
                            format!("Failed syncing project rule '{}': {e}", path.display()),
                            &completed,
                            &created_backups,
                            &remaining_after(&completed),
                            Some(true),
                        ));
                    }
                    let ps = path.to_string_lossy().into_owned();
                    if let Some(ref mut mf) = manifest_opt {
                        if let Some(rec) = mf
                            .owned_files
                            .iter_mut()
                            .find(|r| same_logical_path(Path::new(&r.path), path))
                        {
                            rec.sha256 = new_file_sha256.clone();
                        }
                    }
                    completed.push(ps.clone());
                    rule_paths_updated.push(ps);
                }
            }
        }
        if let Some(mut mf) = manifest_opt {
            mf.backups.extend(created_backups.clone());
            if let Err(msg) = save_manifest(&mf_path, &mf) {
                return Err(partial_apply_error(
                    "WRITE_FAILED",
                    msg,
                    &completed,
                    &created_backups,
                    &remaining_after(&completed),
                    Some(false),
                ));
            }
        }
    }

    Ok(RestoreOutcome {
        restored_paths,
        rule_paths_updated,
        backup_records,
    })
}

fn restore_dir_archive<FW>(
    dest: &Path,
    root_mode: u32,
    dirs: &[StagedDirEntry],
    files: &[StagedDirFile],
    write_fn: &mut FW,
) -> Result<(), String>
where
    FW: FnMut(&Path, &[u8], u32) -> std::io::Result<()>,
{
    if let Some(par) = dest.parent() {
        fs::create_dir_all(par)
            .map_err(|e| format!("Failed creating parent '{}': {e}", par.display()))?;
    }
    fs::create_dir(dest).map_err(|e| format!("Failed creating dir '{}': {e}", dest.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dest, fs::Permissions::from_mode(0o700));
    }

    for d in dirs {
        let p = dest.join(&d.rel_path);
        fs::create_dir_all(&p)
            .map_err(|e| format!("Failed creating subdir '{}': {e}", p.display()))?;
    }
    for f in files {
        let dst = dest.join(&f.rel_path);
        write_fn(&dst, &f.bytes, f.mode)
            .map_err(|e| format!("Failed restoring '{}': {e}", dst.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for d in dirs.iter().rev() {
            fs::set_permissions(dest.join(&d.rel_path), fs::Permissions::from_mode(d.mode))
                .map_err(|e| {
                    format!(
                        "Failed restoring directory mode on '{}/{}': {e}",
                        dest.display(),
                        d.rel_path
                    )
                })?;
        }
        fs::set_permissions(dest, fs::Permissions::from_mode(root_mode))
            .map_err(|e| format!("Failed restoring directory mode on '{}': {e}", dest.display()))?;
    }
    #[cfg(not(unix))]
    let _ = root_mode;
    Ok(())
}

fn create_symlink(target: &str, link: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(not(unix))]
    {
        let _ = (target, link);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Symlink restore requires Unix.",
        ))
    }
}

fn print_restore_report(
    plan: &RestorePlan,
    outcome: Option<&RestoreOutcome>,
    dry_run: bool,
    as_json: bool,
) {
    let items_list: Vec<String> = plan
        .items
        .iter()
        .map(|i| i.original.to_string_lossy().into_owned())
        .collect();
    let rule_syncs: Vec<String> = plan
        .rule_syncs
        .iter()
        .map(|r| match r {
            RuleSyncTarget::GlobalRule { path, .. } | RuleSyncTarget::ProjectRule { path, .. } => {
                path.to_string_lossy().into_owned()
            }
        })
        .collect();

    if as_json {
        let out = json!({
            "ok": true,
            "dry_run": dry_run,
            "scope": plan.scope.kind_str(),
            "backup_dir": plan.backup_dir.to_string_lossy(),
            "restored_count": items_list.len(),
            "restored_paths": outcome.map(|o| &o.restored_paths).unwrap_or(&items_list),
            "rule_syncs_updated": outcome.map(|o| &o.rule_paths_updated).unwrap_or(&rule_syncs),
            "backups": outcome.map(|o| &o.backup_records).cloned().unwrap_or_default(),
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        return;
    }

    let prefix = if dry_run { "[dry-run] " } else { "" };
    println!(
        "{prefix}RESTORE_GRAPHIFY_OK | scope={} | restored={} | rule_syncs={} | backup_dir={}",
        plan.scope.kind_str(),
        items_list.len(),
        rule_syncs.len(),
        plan.backup_dir.display()
    );
    for p in &items_list {
        println!("{prefix}[restored] {p}");
    }
    for r in &rule_syncs {
        println!("{prefix}[rule-synced] {r}");
    }
}

// ---------- Deterministic Unit Controls (I2-R01 .. I2-R04) ----------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install::manifest::{ManifestBinary, NativeInstallManifest, OwnedRuleBlockRecord};

    struct TestDir(PathBuf);
    impl TestDir {
        fn new(name: &str) -> Self {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let base = std::env::temp_dir().join(format!(
                "jev_graphify_ut_{}_{}_{}",
                name,
                std::process::id(),
                n
            ));
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(&base).unwrap();
            Self(base)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn test_paths(root: &Path) -> ResolvedPaths {
        ResolvedPaths {
            config_dir: root.join("cfg"),
            data_dir: root.join("data"),
            cache_dir: root.join("cache"),
            api_key_file: root.join("cfg/api_key"),
            policy_file: root.join("cfg/policy.toml"),
            state_db_file: root.join("data/state.db"),
            cache_db_file: root.join("cache/cache.db"),
            backups_dir: root.join("data/backups"),
            migrations_dir: root.join("data/migrations"),
            graphs_dir: root.join("data/graphs"),
        }
    }

    #[test]
    fn mcp_and_cmd_identification_distinguish_real_from_false_positives() {
        // Real invocations
        assert!(is_graphify_mcp_server(
            "graphify-cctg",
            &json!({"command": "uv", "args": ["run", "--with", "graphifyy", "-m", "graphify.serve", "/tmp/g.json"]})
        ));
        assert!(is_graphify_mcp_server(
            "graphify",
            &json!({"command": "uv", "args": ["run", "graphify.serve"]})
        ));
        assert!(is_graphify_mcp_server(
            "g",
            &json!({"command": "python3", "args": ["-m", "graphify.serve"]})
        ));
        assert!(is_graphify_mcp_server(
            "g2",
            &json!({"command": "/usr/local/bin/uvx", "args": ["graphifyy==1.0.2"]})
        ));
        assert!(is_standalone_graphify_cmd("graphify hook pre-tool"));
        assert!(is_standalone_graphify_cmd("bash -lc \"graphify hook\""));

        // False positives that MUST be preserved
        assert!(!is_graphify_mcp_server(
            "custom-graphify-note",
            &json!({"command": "echo", "args": ["--note", "graphify.serve"]})
        ));
        assert!(!is_graphify_mcp_server(
            "custom-graphify-comment",
            &json!({"command": "uv", "args": ["run", "--comment", "graphifyy", "mytool"]})
        ));
        assert!(!is_graphify_mcp_server(
            "custom-graphify-py",
            &json!({"command": "python3", "args": ["tool.py", "--note", "graphify.serve"]})
        ));
        assert!(!is_graphify_mcp_server(
            "custom-graphify-wrapper",
            &json!({"command": "/usr/local/bin/custom-graphify-analytics", "args": ["--serve"]})
        ));
        assert!(!is_standalone_graphify_cmd("/usr/local/bin/custom-graphify-hook.sh"));
        assert!(!is_standalone_graphify_cmd("grep graphify README.md"));
        assert!(!is_standalone_graphify_cmd("bash -lc \"echo graphify.serve\""));
    }

    #[test]
    fn toml_and_md_strippers_preserve_unrelated_and_refuse_ambiguous_syntax() {
        let mut keys = BTreeSet::new();
        let valid_toml = "\
model = \"gpt-5\"\n\n\
[mcp_servers.other]\n\
command = \"echo\"\n\
args = [\"--note\", \"graphify.serve\"]\n\n\
[mcp_servers.graphify-cctg]\n\
command = \"uv\"\n\
args = [\"run\", \"--with\", \"graphifyy\", \"-m\", \"graphify.serve\"]\n";
        let cleaned = strip_graphify_toml_mcp(valid_toml, &mut keys)
            .unwrap()
            .unwrap();
        assert!(keys.contains("graphify-cctg"));
        assert!(!cleaned.contains("[mcp_servers.graphify-cctg]"));
        assert!(cleaned.contains("[mcp_servers.other]"));

        // Multiline string mentioning [mcp_servers.graphify] must not be treated as header.
        let mut keys2 = BTreeSet::new();
        let multi_doc = "notes = \"\"\"\n[mcp_servers.graphify]\ncommand = \"uv\"\n\"\"\"\n";
        assert!(strip_graphify_toml_mcp(multi_doc, &mut keys2)
            .unwrap()
            .is_none());

        // Ambiguous TOML constructs return Err and preserve source.
        for bad in [
            "s = \"\"\"\nunclosed\n",
            "args = [\n  \"unclosed\"\n",
            "mcp_servers.graphify.command = \"graphify-mcp\"\n",
            "[mcp_servers.graphify]\ncommand = \"graphify-mcp\"\n[mcp_servers.graphify]\ncommand = \"graphify-mcp\"\n",
        ] {
            let mut k = BTreeSet::new();
            assert!(strip_graphify_toml_mcp(bad, &mut k).is_err(), "expected err for: {bad}");
        }

        // Unmodified Markdown must not rewrite trailing newlines.
        let untouched_md = "# Title\n\nSome prose with blank end\n\n";
        assert!(strip_graphify_md_section_safe(untouched_md)
            .unwrap()
            .is_none());

        // Ambiguous nested or unclosed markers return Err.
        assert!(strip_graphify_md_section_safe(
            "<!-- graphify -->\n<!-- graphify -->\n<!-- /graphify -->\n"
        )
        .is_err());
        assert!(strip_graphify_md_section_safe("<!-- graphify -->\n# open\n").is_err());

        // Nested fenced blocks & actual Graphify block removal still work.
        let mixed_md = "# Keep\n\n````markdown\n## graphify\n<!-- graphify -->\n````\n\n<!-- graphify -->\nRun `graphify query` on `graphify-out/`\n<!-- /graphify -->\n";
        let md_cleaned = strip_graphify_md_section_safe(mixed_md).unwrap().unwrap();
        assert!(md_cleaned.contains("````markdown"));
        assert!(!md_cleaned.contains("graphify-out/"));
    }

    #[test]
    fn i2_r01_backup_ownership_rejects_preexisting_or_overlapping_and_preserves_unrelated_files() {
        let td = TestDir::new("bak_owner");
        let home = td.0.join("home");
        let paths = test_paths(&td.0);
        let bak_dir = td.0.join("user_bak");
        fs::create_dir_all(&bak_dir).unwrap();
        fs::write(bak_dir.join("keep.txt"), b"user-data").unwrap();

        let skill = home.join(".claude/skills/graphify");
        fs::create_dir_all(&skill).unwrap();
        fs::write(skill.join(".graphify_version"), "1.0\n").unwrap();
        fs::write(skill.join("SKILL.md"), "# Graphify\n").unwrap();

        // Simulate explicit fresh vs pre-existing dir check directly.
        let mut owned = OwnedStaging::new();
        let err = owned.create_exclusive_dir(&bak_dir, 0o700);
        // Existing dir cannot pass resolve_fresh_backup_dir check:
        assert!(err.is_ok()); // missing list is empty for existing, so check stage_retire_backups rejects!
        let plan = RetireGraphifyPlan {
            scope: InstallScope::Global,
            target_root: home.clone(),
            backup_dir: bak_dir.clone(),
            actions: vec!["retired:skill".to_string()],
            dir_archives: vec![DirArchivePlan {
                orig_path: skill.clone(),
                backup_rel: ".claude__skills__graphify".to_string(),
                root_mode: 0o755,
                dirs: Vec::new(),
                files: vec![StagedDirFile {
                    rel_path: "SKILL.md".to_string(),
                    bytes: b"# Graphify\n".to_vec(),
                    sha256: sha256_hex(b"# Graphify\n"),
                    mode: 0o644,
                }],
            }],
            file_archives: Vec::new(),
            symlink_archives: Vec::new(),
            copy_edits: Vec::new(),
            skipped: Vec::new(),
        };
        let res = stage_retire_backups(&plan);
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().code, "BACKUP_FAILED");
        // User's pre-existing directory & file MUST remain intact!
        assert_eq!(fs::read(bak_dir.join("keep.txt")).unwrap(), b"user-data");
        // Live Graphify skill untouched.
        assert!(skill.join("SKILL.md").is_file());

        // Overlap validation rejects backup inside host dir or install target.
        let overlap_plan = RetireGraphifyPlan {
            backup_dir: home.join(".claude/bak"),
            ..plan
        };
        let ov_err = validate_backup_plan_safety(
            &overlap_plan,
            true,
            &home,
            &paths,
            &[],
            &[],
            &[],
        )
        .unwrap_err();
        assert_eq!(ov_err.code, "BACKUP_FAILED");
    }

    #[test]
    fn i2_r02_manifest_write_failure_cleans_phase_b_only_and_partial_phase_c_preserves_recovery() {
        let td = TestDir::new("phase_bc");
        let home = td.0.join("home");
        let parent_dir = td.0.join("parent_with_unrelated");
        fs::create_dir_all(&parent_dir).unwrap();
        fs::write(parent_dir.join("unrelated.txt"), b"must-survive").unwrap();

        let skill = home.join(".agents/skills/graphify");
        fs::create_dir_all(skill.join("empty_sub")).unwrap();
        fs::write(skill.join(".graphify_version"), "1.0\n").unwrap();
        fs::write(skill.join("SKILL.md"), "# Graphify\n").unwrap();
        let mcp_file = home.join(".mcp.json");
        let pre_mcp = br#"{"mcpServers":{"graphify":{"command":"uv","args":["run","-m","graphify.serve"]}}}"#;
        fs::write(&mcp_file, pre_mcp).unwrap();

        let bak_fail = parent_dir.join("fresh_bak_fail");
        let plan_fail = RetireGraphifyPlan {
            scope: InstallScope::Global,
            target_root: home.clone(),
            backup_dir: bak_fail.clone(),
            actions: vec!["a".into(), "b".into()],
            dir_archives: vec![DirArchivePlan {
                orig_path: skill.clone(),
                backup_rel: ".agents__skills__graphify".to_string(),
                root_mode: 0o755,
                dirs: vec![StagedDirEntry {
                    rel_path: "empty_sub".to_string(),
                    mode: 0o750,
                }],
                files: vec![StagedDirFile {
                    rel_path: "SKILL.md".to_string(),
                    bytes: b"# Graphify\n".to_vec(),
                    sha256: sha256_hex(b"# Graphify\n"),
                    mode: 0o644,
                }],
            }],
            file_archives: Vec::new(),
            symlink_archives: Vec::new(),
            copy_edits: vec![CopyEditPlan {
                orig_path: mcp_file.clone(),
                backup_rel: ".mcp.json".to_string(),
                pre_retire_bytes: pre_mcp.to_vec(),
                pre_retire_sha256: sha256_hex(pre_mcp),
                post_retire_bytes: b"{}\n".to_vec(),
                post_retire_sha256: sha256_hex(b"{}\n"),
                mode: 0o644,
                comes_from_native_write: false,
            }],
            skipped: Vec::new(),
        };

        // (a) Manifest write failure before Phase C removes ONLY Phase B files/dirs and preserves unrelated & live files.
        let mf_err = stage_retire_backups_with(&plan_fail, |_, _| {
            Err(InstallError::new("BACKUP_FAILED", "simulated manifest write error"))
        })
        .unwrap_err();
        assert_eq!(mf_err.code, "BACKUP_FAILED");
        assert!(!bak_fail.exists(), "Phase B owned dir must be cleaned up");
        assert_eq!(fs::read(parent_dir.join("unrelated.txt")).unwrap(), b"must-survive");
        assert!(skill.join("SKILL.md").is_file());
        assert_eq!(fs::read(&mcp_file).unwrap(), pre_mcp);

        // (b) Stage succeeds -> partial Phase C failure preserves backups + manifest!
        let bak_partial = td.0.join("partial_bak");
        let plan_partial = RetireGraphifyPlan {
            backup_dir: bak_partial.clone(),
            ..plan_fail
        };
        stage_retire_backups(&plan_partial).unwrap();
        assert!(bak_partial.join(RESTORE_MANIFEST_FILENAME).is_file());

        let mut completed = Vec::new();
        let err_msg = apply_retire_mutations_with(
            &plan_partial,
            &mut completed,
            |p, bytes, mode| {
            write_atomic_mode(p, bytes, Some(mode)).map_err(|e| std::io::Error::other(e.to_string()))
        },
            |p| fs::remove_file(p),
            |_| Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "injected dir remove fail")),
        )
        .unwrap_err();
        assert!(err_msg.contains(&bak_partial.to_string_lossy().into_owned()));
        assert_eq!(completed, vec![mcp_file.to_string_lossy().into_owned()]);
        // Staged payloads and manifest remain intact & usable after partial failure!
        assert!(bak_partial.join(RESTORE_MANIFEST_FILENAME).is_file());
        assert!(bak_partial.join(".mcp.json").is_file());
        assert!(bak_partial.join(".agents__skills__graphify/empty_sub").is_dir());
    }

    #[test]
    fn i2_r03_directory_integrity_backslash_empty_dirs_duplicates_and_xattr_refusal() {
        let td = TestDir::new("dir_int");
        let home = td.0.join("home");
        let skill = home.join(".claude/skills/graphify");
        fs::create_dir_all(skill.join("empty_sub")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(skill.join("empty_sub"), fs::Permissions::from_mode(0o750)).unwrap();
        }
        fs::write(skill.join(".graphify_version"), "1.0\n").unwrap();
        fs::write(skill.join("SKILL.md"), "# Graphify\n").unwrap();

        // Empty subdir & its mode recorded by collect_dir_tree_checked.
        let tree = collect_dir_tree_checked(&skill).unwrap();
        assert_eq!(tree.dirs, vec![StagedDirEntry { rel_path: "empty_sub".into(), mode: 0o750 }]);

        // Backslash filename rejected on Unix.
        let bad_skill = td.0.join("bad_backslash");
        fs::create_dir_all(&bad_skill).unwrap();
        fs::write(bad_skill.join("a\\b.txt"), b"x").unwrap();
        assert_eq!(collect_dir_tree_checked(&bad_skill).unwrap_err().code, "UNSAFE_TARGET_PATH");

        // Relative path validation rejects backslash and empty segment.
        assert!(validate_safe_rel_backup_path("a\\b.txt").is_err());
        assert!(validate_safe_rel_backup_path("a//b.txt").is_err());

        // Duplicate entries in original_files / original_dirs rejected in restore manifest parser.
        let dup_obj = serde_json::from_str::<Map<String, Value>>(
            r#"{"original_files":[{"rel_path":"a.txt","sha256":"0000000000000000000000000000000000000000000000000000000000000000"},{"rel_path":"a.txt","sha256":"0000000000000000000000000000000000000000000000000000000000000000"}]}"#,
        )
        .unwrap();
        assert_eq!(
            parse_dir_file_manifest(&dup_obj, Path::new("/tmp/x")).unwrap_err().code,
            "INVALID_BACKUP_MANIFEST"
        );

        let dup_dirs = serde_json::from_str::<Map<String, Value>>(
            r#"{"original_dirs":[{"rel_path":"d","mode":448},{"rel_path":"d","mode":448}]}"#,
        )
        .unwrap();
        assert_eq!(
            parse_dir_subdir_manifest(&dup_dirs, true, Path::new("/tmp/x")).unwrap_err().code,
            "INVALID_BACKUP_MANIFEST"
        );

        // macOS user extended attribute causes refusal before any archive deletion.
        #[cfg(target_os = "macos")]
        {
            use std::ffi::{c_char, c_int, c_void, CString};
            extern "C" {
                fn setxattr(
                    path: *const c_char,
                    name: *const c_char,
                    value: *const c_void,
                    size: usize,
                    position: u32,
                    options: c_int,
                ) -> c_int;
            }
            let xskill = td.0.join("xattr_skill");
            fs::create_dir_all(&xskill).unwrap();
            let xf = xskill.join("SKILL.md");
            fs::write(&xf, "# Graphify\n").unwrap();
            let cp = CString::new(xf.to_str().unwrap()).unwrap();
            let cn = CString::new("user.custom_meta").unwrap();
            let rc = unsafe {
                setxattr(cp.as_ptr(), cn.as_ptr(), b"val".as_ptr() as *const c_void, 3, 0, 0)
            };
            assert_eq!(rc, 0, "setxattr failed in test setup");
            let err = collect_dir_tree_checked(&xskill).unwrap_err();
            assert_eq!(err.code, "BACKUP_FAILED");
            assert!(xf.is_file());

            // macOS extended ACL on archived file or dir also causes fail-closed refusal.
            let acl_skill = td.0.join("acl_skill");
            fs::create_dir_all(&acl_skill).unwrap();
            let af = acl_skill.join("SKILL.md");
            fs::write(&af, "# Graphify\n").unwrap();
            let st = std::process::Command::new("/bin/chmod")
                .args(["+a", "everyone deny writeattr", af.to_str().unwrap()])
                .status()
                .unwrap();
            assert!(st.success(), "chmod +a setup failed");
            let acl_err = collect_dir_tree_checked(&acl_skill).unwrap_err();
            assert_eq!(acl_err.code, "BACKUP_FAILED");
            assert!(af.is_file());
            let _ = std::process::Command::new("/bin/chmod")
                .args(["-N", af.to_str().unwrap()])
                .status();
        }
    }

    #[test]
    fn i2_r04_rule_sync_requires_valid_manifest_and_restore_reports_partial_apply() {
        let td = TestDir::new("restore_r04");
        let home = td.0.join("home");
        let paths = test_paths(&td.0);
        let scope = InstallScope::Global;

        let claude_md = home.join(".claude/CLAUDE.md");
        fs::create_dir_all(claude_md.parent().unwrap()).unwrap();
        fs::write(&claude_md, "# User Modified\nNo valid jev block\n").unwrap();

        // Invalid binary path in manifest must be rejected by validate_manifest_for_scope.
        let bad_mf = NativeInstallManifest {
            manifest_version: crate::install::manifest::MANIFEST_VERSION,
            suite_version: "0.1.0".into(),
            install_id: "inst_1".into(),
            scope_kind: "global".into(),
            project_root: None,
            installed_at: 1.0,
            binary: ManifestBinary {
                identity: BinaryIdentity::current().as_str().into(),
                path: "/nonexistent/relative_or_bad/../jev".into(),
                sha256: "a".repeat(64),
                copied_by_installer: false,
            },
            owned_files: Vec::new(),
            owned_hooks: Vec::new(),
            owned_rule_blocks: vec![OwnedRuleBlockRecord {
                path: claude_md.to_string_lossy().into_owned(),
                block_sha256: "b".repeat(64),
            }],
            backups: Vec::new(),
        };
        let mf_path = manifest_path_for(&paths.data_dir, &scope);
        save_manifest(&mf_path, &bad_mf).unwrap();
        let err = plan_post_restore_rule_sync(&scope, &home, &paths, &[]).unwrap_err();
        assert_eq!(err.code, "INVALID_MANIFEST");

        // Partial restore failure reports structured completed & remaining targets.
        let t1 = home.join("t1.json");
        let t2 = home.join("t2.json");
        fs::create_dir_all(&home).unwrap();
        let rplan = RestorePlan {
            backup_dir: td.0.join("bak"),
            scope: InstallScope::Project(home.clone()),
            data_dir: paths.data_dir,
            run_stamp: "123".into(),
            items: vec![
                RestoreItemPlan {
                    original: t1.clone(),
                    payload: RestorePayload::MoveFile {
                        backup_bytes: b"one".to_vec(),
                        mode: 0o644,
                    },
                },
                RestoreItemPlan {
                    original: t2.clone(),
                    payload: RestorePayload::MoveFile {
                        backup_bytes: b"two".to_vec(),
                        mode: 0o644,
                    },
                },
            ],
            rule_syncs: Vec::new(),
        };
        let err = apply_restore_plan_with(
            &rplan,
            |p, b, m| {
                if p == t2 {
                    Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "inject fail"))
                } else {
                    write_atomic_mode(p, b, Some(m))
                        .map_err(|e| std::io::Error::other(e.to_string()))
                }
            },
            create_symlink,
        )
        .unwrap_err();
        assert_eq!(err.code, "WRITE_FAILED");
        let d = err.details.unwrap();
        assert_eq!(d["partial_execution"], true);
        assert_eq!(d["completed_mutations"], json!([t1.to_string_lossy()]));
        assert_eq!(d["remaining_targets"], json!([t2.to_string_lossy()]));
    }
}
