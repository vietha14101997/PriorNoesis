use crate::install::assets::{RULE_BLOCK_END, RULE_BLOCK_START, SKILL_NAMES};
use crate::install::hosts::{global_hook_targets, project_hook_targets, HookFlavor};
use crate::install::manifest::InstallScope;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct LegacyConflict {
    pub kind: String,
    pub path: PathBuf,
    pub detail: String,
}

#[derive(Debug, Default)]
pub struct LegacyDetectionReport {
    pub conflicts: Vec<LegacyConflict>,
    pub v1_data_advisories: Vec<String>,
}

const LEGACY_PY_SCRIPTS: [&str; 4] = ["priornoesis_client.py", "locate.py", "anchor.py", "memory.py"];

fn is_legacy_jev_hook_command(cmd: &str) -> bool {
    let norm = cmd.trim().replace('\\', "/").to_ascii_lowercase();
    if norm.contains("jev/scripts/anchor.py") || norm.contains("scripts/anchor.py hook") {
        return true;
    }
    let toks: Vec<&str> = norm.split_whitespace().collect();
    for w in toks.windows(2) {
        let base = Path::new(w[0].trim_matches(['"', '\'']))
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        if base == "anchor.py" && w[1] == "hook" {
            return true;
        }
    }
    false
}

fn check_legacy_skill_dir(dir: &Path, out: &mut Vec<LegacyConflict>) {
    let Ok(md) = fs::symlink_metadata(dir) else {
        return;
    };
    let resolved_dir = if md.file_type().is_symlink() {
        match fs::canonicalize(dir) {
            Ok(p) if p.is_dir() => p,
            _ => return,
        }
    } else if md.is_dir() {
        dir.to_path_buf()
    } else {
        return;
    };

    let marker_file = resolved_dir.join(".jev_suite_managed");
    if marker_file.is_file() {
        if let Ok(txt) = fs::read_to_string(&marker_file) {
            if txt.trim_start().starts_with("jev-suite-v1") {
                out.push(LegacyConflict {
                    kind: "legacy_v1_skill_dir".to_string(),
                    path: dir.to_path_buf(),
                    detail: "Directory bears legacy Python v1 marker '.jev_suite_managed' (jev-suite-v1)."
                        .to_string(),
                });
                return;
            }
        }
    }

    let scripts_dir = resolved_dir.join("scripts");
    if scripts_dir.is_dir() {
        let found_py: Vec<&str> = LEGACY_PY_SCRIPTS
            .iter()
            .copied()
            .filter(|s| scripts_dir.join(s).is_file())
            .collect();
        if !found_py.is_empty() {
            out.push(LegacyConflict {
                kind: "legacy_v1_python_scripts".to_string(),
                path: dir.to_path_buf(),
                detail: format!(
                    "Found legacy Python JEV scripts ({}) inside skill directory.",
                    found_py.join(", ")
                ),
            });
        }
    }
}

fn scan_hook_json_for_legacy(path: &Path, flavor: HookFlavor, out: &mut Vec<LegacyConflict>) {
    if !path.is_file() {
        return;
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(&raw) else {
        return;
    };
    let hooks_obj = match flavor {
        HookFlavor::Antigravity => root.get("jev_anchor").and_then(Value::as_object),
        HookFlavor::DevinProjectV1 => Some(&root),
        HookFlavor::Claude | HookFlavor::Codex | HookFlavor::DevinGlobal => {
            root.get("hooks").and_then(Value::as_object)
        }
    };
    let Some(hmap) = hooks_obj else {
        return;
    };
    let mut legacy_cmds = Vec::new();
    for (_ev, val) in hmap {
        let Some(arr) = val.as_array() else {
            continue;
        };
        for item in arr {
            let Some(obj) = item.as_object() else {
                continue;
            };
            if let Some(cmd) = obj.get("command").and_then(Value::as_str) {
                if is_legacy_jev_hook_command(cmd) {
                    legacy_cmds.push(cmd.to_string());
                }
            }
            if let Some(inner) = obj.get("hooks").and_then(Value::as_array) {
                for h in inner {
                    if let Some(cmd) = h.get("command").and_then(Value::as_str) {
                        if is_legacy_jev_hook_command(cmd) {
                            legacy_cmds.push(cmd.to_string());
                        }
                    }
                }
            }
        }
    }
    if !legacy_cmds.is_empty() {
        out.push(LegacyConflict {
            kind: "legacy_v1_hook".to_string(),
            path: path.to_path_buf(),
            detail: format!("Active legacy Python hook command: {}", legacy_cmds[0]),
        });
    }
}

fn has_legacy_py_ref(txt: &str) -> bool {
    LEGACY_PY_SCRIPTS.iter().any(|s| txt.contains(s))
}

fn scan_rule_file_for_legacy_block(path: &Path, out: &mut Vec<LegacyConflict>) {
    let Ok(txt) = fs::read_to_string(path) else {
        return;
    };
    if let Some(s) = txt.find(RULE_BLOCK_START) {
        if let Some(rel_e) = txt[s..].find(RULE_BLOCK_END) {
            let block = &txt[s..s + rel_e + RULE_BLOCK_END.len()];
            if has_legacy_py_ref(block) {
                out.push(LegacyConflict {
                    kind: "legacy_v1_rule_block".to_string(),
                    path: path.to_path_buf(),
                    detail: "Existing JEV rule block invokes legacy Python scripts.".to_string(),
                });
            }
        }
    }
}

fn scan_managed_md_for_legacy(path: &Path, out: &mut Vec<LegacyConflict>) {
    let Ok(txt) = fs::read_to_string(path) else {
        return;
    };
    if txt.contains("<!-- jev-suite-managed -->") && has_legacy_py_ref(&txt) {
        out.push(LegacyConflict {
            kind: "legacy_v1_managed_markdown".to_string(),
            path: path.to_path_buf(),
            detail: "Managed workflow/rule invokes legacy Python scripts.".to_string(),
        });
    }
}

fn scan_legacy_manifest(path: &Path, out: &mut Vec<LegacyConflict>) {
    if !path.is_file() {
        return;
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return;
    };
    let ver = val.get("version").and_then(Value::as_str).unwrap_or("");
    let pkg = val.get("runtime_pkg").and_then(Value::as_str).unwrap_or("");
    if ver.starts_with("1.") && (pkg.is_empty() || Path::new(pkg).exists()) {
        out.push(LegacyConflict {
            kind: "legacy_v1_install_manifest".to_string(),
            path: path.to_path_buf(),
            detail: format!("Active legacy v{ver} install manifest found (runtime_pkg='{pkg}')."),
        });
    }
}

pub fn detect_legacy_conflicts(home: &Path, scope: &InstallScope) -> LegacyDetectionReport {
    let mut conflicts = Vec::new();

    match scope {
        InstallScope::Global => {
            let skill_bases = [
                home.join(".agents").join("skills"),
                home.join(".gemini").join("config").join("skills"),
                home.join(".gemini").join("skills"),
                home.join(".config").join("devin").join("skills"),
                home.join(".claude").join("skills"),
                home.join(".codex").join("skills"),
            ];
            for base in &skill_bases {
                for sk in SKILL_NAMES {
                    check_legacy_skill_dir(&base.join(sk), &mut conflicts);
                }
            }
            for (hp, flavor, _) in global_hook_targets(home) {
                scan_hook_json_for_legacy(&hp, flavor, &mut conflicts);
            }
            let rule_files = [
                home.join(".gemini").join("config").join("GEMINI.md"),
                home.join(".gemini").join("GEMINI.md"),
                home.join(".claude").join("CLAUDE.md"),
                home.join(".codex").join("AGENTS.md"),
                home.join(".config").join("devin").join("AGENTS.md"),
            ];
            for rf in &rule_files {
                scan_rule_file_for_legacy_block(rf, &mut conflicts);
            }
            scan_legacy_manifest(
                &home.join(".cache").join("jev-suite").join("install_manifest.json"),
                &mut conflicts,
            );
        }
        InstallScope::Project(proj) => {
            for agent in [".agents", ".devin", ".claude", ".codex"] {
                let base = proj.join(agent).join("skills");
                for sk in SKILL_NAMES {
                    check_legacy_skill_dir(&base.join(sk), &mut conflicts);
                }
            }
            for (hp, flavor, _) in project_hook_targets(proj) {
                scan_hook_json_for_legacy(&hp, flavor, &mut conflicts);
            }
            for wf in ["jev.md", "locate.md", "anchor.md", "memory.md"] {
                scan_managed_md_for_legacy(
                    &proj.join(".agents").join("workflows").join(wf),
                    &mut conflicts,
                );
            }
            for agent in [".agents", ".devin", ".claude"] {
                scan_managed_md_for_legacy(
                    &proj.join(agent).join("rules").join("locate.md"),
                    &mut conflicts,
                );
            }
            scan_legacy_manifest(
                &proj
                    .join(".agents")
                    .join("skills")
                    .join("jev")
                    .join(".install_manifest.json"),
                &mut conflicts,
            );
        }
    }

    let mut v1_data_advisories = Vec::new();
    let v1_mem = home.join(".cache").join("jev-memory");
    let v1_anc = home.join(".cache").join("jev-anchor");
    if v1_mem.is_dir() || v1_anc.is_dir() {
        v1_data_advisories.push(
            "Legacy v1 Anchor/Memory data detected under ~/.cache/jev-{memory,anchor}; existing data is preserved untouched. Run `priornoesis migrate --from-v1` separately if you want to import it into durable state.sqlite."
                .to_string(),
        );
    }

    LegacyDetectionReport {
        conflicts,
        v1_data_advisories,
    }
}
