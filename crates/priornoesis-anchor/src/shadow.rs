use crate::{AUTO_EXPIRE_SECONDS, MAX_CAPSULE_CHARS};
use priornoesis_core::git::GitSnapshot;
use priornoesis_core::{now_unix_secs, AnchorScopeKind, AnchorScopeV2, Platform};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

static APPLY_PATCH_FILE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s+(.+?)\s*$").expect("valid regex")
});
static GIT_COMMIT_MERGE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bgit\b[^\n;|&]*\b(?:commit|merge)\b").expect("valid regex"));

static SKIP_SCAN_DIRS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        ".git", ".agents", ".gemini", ".devin", ".claude", ".codex", ".cursor", ".windsurf",
        "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "graphify-out", ".next",
        "coverage", ".pytest_cache", ".mypy_cache", "vendor", "target", ".tox",
    ]
    .into_iter()
    .collect()
});

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SubRepoBranch {
    pub subrepo: String,
    pub branch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TouchedSubRepo {
    pub branch: String,
    pub ts: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ShadowState {
    pub git_state_key: String,
    pub shadow_edited_files: Vec<String>,
    pub shadow_read_files: Vec<String>,
    pub shadow_file_scopes: BTreeMap<String, SubRepoBranch>,
    pub shadow_touched_subrepos: BTreeMap<String, TouchedSubRepo>,
    pub shadow_focus: String,
    pub shadow_goal: String,
    pub shadow_done_steps: Vec<String>,
    pub shadow_open_steps: Vec<String>,
    pub shadow_needs_reinject: bool,
    pub shadow_updated_at: f64,
    pub last_seen_head_sha: String,
    pub last_memory_gate_plan_sig: String,
    pub last_memory_gate_sha: String,
    pub memory_gate_shown: bool,
    #[serde(default)]
    pub scope_platform: Option<Platform>,
    #[serde(default)]
    pub scope_repo_root: Option<String>,
    #[serde(default)]
    pub scope_worktree_id: Option<String>,
    #[serde(default)]
    pub scope_branch: Option<String>,
    #[serde(default)]
    pub scope_session_id: Option<String>,
    #[serde(default)]
    pub scope_task_id: Option<String>,
    #[serde(default)]
    pub scope_role: Option<String>,
    #[serde(default)]
    pub task_completed: bool,
    #[serde(default)]
    pub shadow_gen: i64,
    #[serde(default)]
    pub reinject_epoch: i64,
}

impl ShadowState {
    pub fn bind_scope(&mut self, scope: &AnchorScopeV2) {
        self.scope_platform = Some(scope.platform);
        self.scope_repo_root = Some(scope.repo_root.clone());
        self.scope_worktree_id = Some(scope.worktree_id.clone());
        self.scope_branch = scope.branch.clone();
        self.scope_session_id = scope.session_id.clone();
        self.scope_task_id = scope.task_id.clone();
        self.scope_role = scope.role.clone();
    }

    pub fn matches_scope(&self, expected: &AnchorScopeV2) -> bool {
        if expected.scope_kind != AnchorScopeKind::SessionPrivate || expected.session_id.is_none() {
            return false;
        }
        let Some(p) = self.scope_platform else {
            return false;
        };
        let Some(ref rr) = self.scope_repo_root else {
            return false;
        };
        let Some(ref wt) = self.scope_worktree_id else {
            return false;
        };
        p == expected.platform
            && rr == &expected.repo_root
            && wt == &expected.worktree_id
            && self.scope_branch == expected.branch
            && self.scope_session_id == expected.session_id
            && self.scope_task_id == expected.task_id
            && self.scope_role == expected.role
    }
}

pub fn extract_tool_name_and_args(payload: &Value) -> (String, Value) {
    if let Some(tc) = payload.get("toolCall").and_then(|v| v.as_object()) {
        let name = tc.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let args = tc.get("args").cloned().unwrap_or(Value::Null);
        return (name, args);
    }
    let name = payload
        .get("tool_name")
        .or_else(|| payload.get("toolName"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let args = payload.get("tool_input").cloned().unwrap_or(Value::Null);
    (name, args)
}

pub fn extract_accessed_file_paths(payload: &Value, root: &Path) -> Vec<PathBuf> {
    let (tool_name, tool_args) = extract_tool_name_and_args(payload);
    if tool_name.is_empty() {
        return Vec::new();
    }
    let low = tool_name.to_ascii_lowercase();
    let mut raw_paths = Vec::new();

    if matches!(
        low.as_str(),
        "read_file"
            | "view_file"
            | "edit_file"
            | "write_file"
            | "multi_edit_file"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "read"
            | "edit"
            | "multiedit"
            | "write"
            | "notebookedit"
            | "str_replace_editor"
            | "open_file"
            | "create_file"
    ) {
        if let Some(obj) = tool_args.as_object() {
            for key in [
                "Path",
                "TargetFile",
                "FilePath",
                "file_path",
                "path",
                "target_file",
                "notebook_path",
                "filename",
            ] {
                if let Some(s) = obj.get(key).and_then(|v| v.as_str()).map(|s| s.trim()) {
                    if !s.is_empty() {
                        raw_paths.push(s.to_string());
                    }
                }
            }
        }
    } else if low == "apply_patch" {
        let patch_text = if let Some(s) = tool_args.as_str() {
            s.to_string()
        } else if let Some(obj) = tool_args.as_object() {
            obj.get("patch")
                .or_else(|| obj.get("input"))
                .or_else(|| obj.get("cmd"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        } else {
            String::new()
        };
        for cap in APPLY_PATCH_FILE_RE.captures_iter(&patch_text) {
            if let Some(m) = cap.get(1) {
                raw_paths.push(m.as_str().trim().to_string());
            }
        }
    }

    let mut resolved = Vec::new();
    let mut seen = HashSet::new();
    for rp in raw_paths {
        let expanded = priornoesis_core::paths::expand_tilde(&rp);
        let p = if expanded.is_absolute() {
            expanded
        } else {
            root.join(expanded)
        };
        let canon = fs::canonicalize(&p).unwrap_or(p);
        let key = canon.to_string_lossy().into_owned();
        if seen.insert(key) {
            resolved.push(canon);
        }
    }
    resolved
}

pub fn extract_tool_output_chars(payload: &Value) -> usize {
    let resp = payload
        .get("tool_response")
        .or_else(|| payload.get("tool_output"))
        .or_else(|| payload.get("output"))
        .or_else(|| payload.get("toolResult"));
    let Some(val) = resp else {
        return 0;
    };
    if let Some(s) = val.as_str() {
        return s.chars().count();
    }
    if let Some(obj) = val.as_object() {
        let mut total = 0usize;
        for k in ["output", "stdout", "stderr", "content", "result"] {
            if let Some(s) = obj.get(k).and_then(|v| v.as_str()) {
                total += s.chars().count();
            }
        }
        return if total > 0 {
            total
        } else {
            serde_json::to_string(val).map(|s| s.len()).unwrap_or(0)
        };
    }
    serde_json::to_string(val).map(|s| s.len()).unwrap_or(0)
}

fn active_shadow_files(raw: &[String], shadow: &ShadowState, snap: Option<&GitSnapshot>) -> Vec<String> {
    let Some(sn) = snap else {
        return raw.to_vec();
    };
    if sn.is_direct_git || sn.sub_repos.is_empty() {
        return raw.to_vec();
    }
    let live_branches: BTreeMap<&str, &str> = sn
        .sub_repos
        .iter()
        .map(|sr| (sr.name.as_str(), sr.branch.as_str()))
        .collect();
    raw.iter()
        .filter(|rel| {
            if let Some(sc) = shadow.shadow_file_scopes.get(*rel) {
                if let Some(&live_br) = live_branches.get(sc.subrepo.as_str()) {
                    if !sc.branch.is_empty() && live_br != sc.branch {
                        return false;
                    }
                }
            }
            true
        })
        .cloned()
        .collect()
}

pub fn has_shadow_state(shadow: &ShadowState, snap: Option<&GitSnapshot>) -> bool {
    if shadow.task_completed {
        return false;
    }
    if let Some(sn) = snap {
        if !shadow.git_state_key.is_empty() && shadow.git_state_key != sn.state_key {
            return false;
        }
    }
    if shadow.shadow_updated_at <= 0.0
        || (now_unix_secs() - shadow.shadow_updated_at) > (AUTO_EXPIRE_SECONDS as f64)
    {
        return false;
    }
    let active_edited = active_shadow_files(&shadow.shadow_edited_files, shadow, snap);
    let active_read = active_shadow_files(&shadow.shadow_read_files, shadow, snap);
    !active_edited.is_empty()
        || !active_read.is_empty()
        || !shadow.shadow_open_steps.is_empty()
        || !shadow.shadow_done_steps.is_empty()
        || !shadow.shadow_goal.is_empty()
}

pub fn has_shadow_state_for_scope(
    shadow: &ShadowState,
    snap: Option<&GitSnapshot>,
    expected: &AnchorScopeV2,
) -> bool {
    shadow.matches_scope(expected) && has_shadow_state(shadow, snap)
}

pub fn render_shadow_capsule(shadow: &ShadowState, git_snap: &GitSnapshot) -> String {
    render_shadow_capsule_checked(shadow, git_snap, true)
}

pub fn render_shadow_capsule_checked(
    shadow: &ShadowState,
    git_snap: &GitSnapshot,
    dirty_known: bool,
) -> String {
    let sha = if git_snap.head_sha.is_empty() {
        "uncommitted"
    } else {
        &git_snap.head_sha
    };
    let dirty_disp = if dirty_known {
        git_snap.dirty_count.to_string()
    } else {
        "unmeasured".to_string()
    };
    let mut lines = vec![
        "[AUTO_SHADOW_ANCHOR — Unverified Historical Fallback (Non-Authoritative)]".to_string(),
        format!("Git: `{}` @ `{sha}` (dirty={dirty_disp})", git_snap.branch),
    ];
    let goal = if !shadow.shadow_goal.trim().is_empty() {
        shadow.shadow_goal.trim()
    } else {
        shadow.shadow_focus.trim()
    };
    if !goal.is_empty() {
        let g: String = goal.chars().take(220).collect();
        lines.push(format!("Active Objective / Focus: {g}"));
    }
    if !shadow.shadow_done_steps.is_empty() {
        lines.push("Completed Steps (session trace):".to_string());
        for s in shadow.shadow_done_steps.iter().take(5) {
            let short: String = s.chars().take(140).collect();
            lines.push(format!("- {short}"));
        }
    }
    if !shadow.shadow_open_steps.is_empty() {
        lines.push("Active / Remaining Steps:".to_string());
        for s in shadow.shadow_open_steps.iter().take(5) {
            let short: String = s.chars().take(140).collect();
            lines.push(format!("- {short}"));
        }
    }
    let edited: Vec<String> = active_shadow_files(&shadow.shadow_edited_files, shadow, Some(git_snap))
        .into_iter()
        .take(8)
        .collect();
    if !edited.is_empty() {
        lines.push("Recently Modified Repo Files:".to_string());
        for p in &edited {
            lines.push(format!("- `{p}`"));
        }
    }
    let read_files: Vec<String> = active_shadow_files(&shadow.shadow_read_files, shadow, Some(git_snap))
        .into_iter()
        .filter(|p| !edited.contains(p))
        .take(5)
        .collect();
    if !read_files.is_empty() {
        lines.push("Recently Read Repo Files (investigation trace):".to_string());
        for p in &read_files {
            lines.push(format!("- `{p}`"));
        }
    }
    lines.push(
        "Notice: Auto-captured from tool activity because no manual `priornoesis anchor quick-save` / `save` was recorded before compaction. Re-read live files to verify exact line numbers and constraints."
            .to_string(),
    );
    lines.join("\n").chars().take(MAX_CAPSULE_CHARS).collect()
}

fn format_memory_gate_nudge(reason: &str, is_first: bool) -> String {
    if is_first {
        format!(
            "[Memory Gate] {reason}. If a non-obvious `HIDDEN_INVARIANT` or `COSTLY_DEAD_END` was uncovered, run `priornoesis memory remember --compact --repo . --kind ... --file ... --evidence ... --statement \"...\"` (skip if routine)."
        )
    } else {
        format!(
            "[Memory Gate] {reason}. Record verified non-obvious invariants via `priornoesis memory remember --compact` (skip if routine)."
        )
    }
}

pub fn update_shadow_and_check_milestone(
    payload: &Value,
    root: &Path,
    snap: &GitSnapshot,
    shadow: &mut ShadowState,
) -> Vec<String> {
    let mut gates = Vec::new();
    shadow.git_state_key = snap.state_key.clone();
    let (tool_name, raw_args) = extract_tool_name_and_args(payload);
    if tool_name.is_empty() {
        return gates;
    }

    let tool_args = if let Some(s) = raw_args.as_str() {
        if s.trim_start().starts_with('{') {
            serde_json::from_str::<Value>(s).unwrap_or(raw_args)
        } else {
            raw_args
        }
    } else {
        raw_args
    };

    let lower_tool = tool_name.to_ascii_lowercase();
    let prev_head = shadow.last_seen_head_sha.clone();
    let cur_head = snap.head_sha.clone();
    if !cur_head.is_empty() {
        shadow.last_seen_head_sha = cur_head.clone();
    }

    let sub_map: BTreeMap<&str, &str> = snap
        .sub_repos
        .iter()
        .map(|sr| (sr.name.as_str(), sr.branch.as_str()))
        .collect();
    let root_canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let now = now_unix_secs();

    if !snap.is_direct_git && !sub_map.is_empty() {
        for tp in extract_accessed_file_paths(payload, root) {
            if let Ok(rel) = tp.strip_prefix(&root_canon) {
                let trel = rel.to_string_lossy().replace('\\', "/");
                for (&sr_name, &sr_branch) in &sub_map {
                    if trel == sr_name || trel.starts_with(&format!("{sr_name}/")) {
                        shadow.shadow_touched_subrepos.insert(
                            sr_name.to_string(),
                            TouchedSubRepo {
                                branch: sr_branch.to_string(),
                                ts: now,
                            },
                        );
                        break;
                    }
                }
            }
        }
    }

    let is_mut = matches!(
        lower_tool.as_str(),
        "edit_file"
            | "write_file"
            | "multi_edit_file"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "edit"
            | "multiedit"
            | "write"
            | "notebookedit"
            | "str_replace_editor"
            | "create_file"
            | "apply_patch"
    );
    let is_read = matches!(
        lower_tool.as_str(),
        "read_file" | "view_file" | "read" | "open_file"
    );

    if is_mut || is_read {
        let cap = if is_mut { 8 } else { 5 };
        let accessed = extract_accessed_file_paths(payload, root);
        let list = if is_mut {
            &mut shadow.shadow_edited_files
        } else {
            &mut shadow.shadow_read_files
        };
        let mut changed = false;
        for mp in accessed {
            let Ok(rel_p) = mp.strip_prefix(&root_canon) else {
                continue;
            };
            let rel = rel_p.to_string_lossy().replace('\\', "/");
            let top_seg = rel.split('/').next().unwrap_or("");
            if SKIP_SCAN_DIRS.contains(top_seg) {
                continue;
            }
            list.retain(|x| x != &rel);
            list.insert(0, rel.clone());
            if !snap.is_direct_git && !sub_map.is_empty() {
                for (&sr_name, &sr_branch) in &sub_map {
                    if rel == sr_name || rel.starts_with(&format!("{sr_name}/")) {
                        shadow.shadow_file_scopes.insert(
                            rel.clone(),
                            SubRepoBranch {
                                subrepo: sr_name.to_string(),
                                branch: sr_branch.to_string(),
                            },
                        );
                        break;
                    }
                }
            }
            changed = true;
        }
        if changed {
            list.truncate(cap);
            shadow.task_completed = false;
            shadow.shadow_updated_at = now;
        }
    }

    if lower_tool == "update_focus" {
        if let Some(foc) = tool_args.get("focus").and_then(|v| v.as_str()) {
            let clean: String = foc.split_whitespace().collect::<Vec<_>>().join(" ");
            if !clean.is_empty() {
                shadow.shadow_focus = clean.chars().take(180).collect();
            }
        }
    } else if lower_tool == "exit_plan_mode" {
        if let Some(plan_txt) = tool_args.get("plan").and_then(|v| v.as_str()) {
            for line in plan_txt.lines() {
                let clean = line.trim_start_matches('#').trim();
                if clean.chars().count() >= 8 {
                    shadow.shadow_goal = clean.chars().take(200).collect();
                    shadow.task_completed = false;
                    shadow.shadow_updated_at = now;
                    break;
                }
            }
        }
    } else if matches!(
        lower_tool.as_str(),
        "update_steps" | "todowrite" | "todo_write" | "update_plan"
    ) {
        let raw_items = tool_args
            .get("steps")
            .or_else(|| tool_args.get("todos"))
            .or_else(|| tool_args.get("plan"));
        let parsed_arr = match raw_items {
            Some(Value::Array(a)) => Some(a.clone()),
            Some(Value::String(s)) if s.trim_start().starts_with('[') => {
                serde_json::from_str::<Vec<Value>>(s).ok()
            }
            _ => None,
        };
        if let Some(items) = parsed_arr {
            let mut done_list = Vec::new();
            let mut open_list = Vec::new();
            let mut all_titles = Vec::new();
            let mut pending_count = 0usize;
            for item in items {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let title: String = obj
                    .get("title")
                    .or_else(|| obj.get("content"))
                    .or_else(|| obj.get("step"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                let st = obj
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if title.is_empty() {
                    continue;
                }
                all_titles.push(title.clone());
                if st == "done" || st == "completed" {
                    done_list.push(title);
                } else if st == "in_progress" || st == "pending" {
                    if st == "pending" {
                        pending_count += 1;
                    }
                    open_list.push(format!("[{st}] {title}"));
                }
            }
            if !all_titles.is_empty() {
                let done_len = done_list.len();
                let open_len = open_list.len();
                if pending_count == 0 && open_len == 0 {
                    // 100% completed plan must not leak as an Active Objective across task boundaries.
                    shadow.task_completed = true;
                    shadow.shadow_goal.clear();
                    shadow.shadow_focus.clear();
                    shadow.shadow_done_steps.clear();
                    shadow.shadow_open_steps.clear();
                    shadow.shadow_needs_reinject = false;
                } else {
                    shadow.task_completed = false;
                    shadow.shadow_done_steps = done_list.into_iter().rev().take(5).rev().collect();
                    shadow.shadow_open_steps = open_list.into_iter().take(5).collect();
                }
                shadow.shadow_updated_at = now;
                if all_titles.len() >= 4 && done_len >= 3 && pending_count == 0 && open_len <= 1 {
                    let plan_sig = hex::encode(&Sha1::digest(all_titles.join("|").as_bytes())[..6]);
                    if shadow.last_memory_gate_plan_sig != plan_sig {
                        let is_first = !shadow.memory_gate_shown;
                        shadow.last_memory_gate_plan_sig = plan_sig;
                        shadow.memory_gate_shown = true;
                        gates.push(format_memory_gate_nudge(
                            "Multi-step plan reached final verification/completion",
                            is_first,
                        ));
                    }
                }
            }
        }
    } else if matches!(
        lower_tool.as_str(),
        "exec" | "bash" | "run_command" | "exec_command" | "shell"
    ) {
        let cmd_str = if let Some(s) = tool_args.as_str() {
            s
        } else {
            tool_args
                .get("CommandLine")
                .or_else(|| tool_args.get("command"))
                .or_else(|| tool_args.get("cmd"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
        };
        let non_mut = ["merge-base", "merge-tree", "--dry-run", "--abort", "--help"]
            .iter()
            .any(|m| cmd_str.contains(m));
        if !cmd_str.is_empty()
            && GIT_COMMIT_MERGE_RE.is_match(cmd_str)
            && !non_mut
            && !cur_head.is_empty()
            && cur_head != shadow.last_memory_gate_sha
            && (prev_head.is_empty() || cur_head != prev_head)
        {
            let is_first = !shadow.memory_gate_shown;
            shadow.last_memory_gate_sha = cur_head.clone();
            shadow.memory_gate_shown = true;
            gates.push(format_memory_gate_nudge(
                &format!("Git commit/merge recorded at `{cur_head}`"),
                is_first,
            ));
        }
    }

    gates
}
