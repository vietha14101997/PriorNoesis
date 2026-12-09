use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

fn jev_bin() -> &'static str {
    env!("CARGO_BIN_EXE_priornoesis")
}

fn expected_identity() -> &'static str {
    if cfg!(feature = "online") {
        "priornoesis"
    } else {
        "priornoesis-offline"
    }
}

fn expected_exe_name() -> &'static str {
    #[cfg(windows)]
    {
        if cfg!(feature = "online") {
            "priornoesis.exe"
        } else {
            "priornoesis-offline.exe"
        }
    }
    #[cfg(not(windows))]
    {
        expected_identity()
    }
}

struct TestEnv {
    _tmp: TempDir,
    home: PathBuf,
    cfg: PathBuf,
    data: PathBuf,
    cache: PathBuf,
    bin: PathBuf,
}

impl TestEnv {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let cfg = tmp.path().join("cfg");
        let data = tmp.path().join("data");
        let cache = tmp.path().join("cache");
        let bin = tmp.path().join("bin");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&cfg).unwrap();
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&cache).unwrap();
        fs::create_dir_all(&bin).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self {
            _tmp: tmp,
            home,
            cfg,
            data,
            cache,
            bin,
        }
    }

    fn path_without_python(&self) -> std::ffi::OsString {
        let mut kept = Vec::new();
        if let Some(p) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&p) {
                if !dir.join("python3").exists() && !dir.join("python").exists() {
                    kept.push(dir);
                }
            }
        }
        if kept.is_empty() {
            kept.push(PathBuf::from("/nonexistent_no_python"));
        }
        std::env::join_paths(kept).unwrap()
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(jev_bin())
            .args(args)
            .env("HOME", &self.home)
            .env("JEV_CONFIG_DIR", &self.cfg)
            .env("JEV_DATA_DIR", &self.data)
            .env("JEV_CACHE_DIR", &self.cache)
            .env("PATH", self.path_without_python())
            .env_remove("JEV_BIN_DIR")
            .env_remove("JEV_API_KEY_FILE")
            .env_remove("JEV_POLICY_FILE")
            .output()
            .unwrap()
    }

    fn run_with_stdin(&self, args: &[&str], stdin_bytes: &[u8]) -> Output {
        let mut child = Command::new(jev_bin())
            .args(args)
            .env("HOME", &self.home)
            .env("JEV_CONFIG_DIR", &self.cfg)
            .env("JEV_DATA_DIR", &self.data)
            .env("JEV_CACHE_DIR", &self.cache)
            .env("PATH", self.path_without_python())
            .env_remove("JEV_BIN_DIR")
            .env_remove("JEV_API_KEY_FILE")
            .env_remove("JEV_POLICY_FILE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(stdin_bytes).unwrap();
        child.wait_with_output().unwrap()
    }
}

fn dir_snapshot(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    fn walk(base: &Path, cur: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        if !cur.exists() {
            return;
        }
        let mut entries: Vec<_> = fs::read_dir(cur).unwrap().flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for ent in entries {
            let p = ent.path();
            let rel = p.strip_prefix(base).unwrap().to_string_lossy().into_owned();
            if p.is_dir() {
                walk(base, &p, out);
            } else {
                out.push((rel, fs::read(&p).unwrap()));
            }
        }
    }
    walk(root, root, &mut out);
    out
}

#[test]
fn p4_04_project_idempotency_spaces_four_hosts_and_native_only() {
    let env = TestEnv::new();
    let proj = env._tmp.path().join("proj with spaces");
    let bin_spaces = env._tmp.path().join("bin with spaces");
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(&bin_spaces).unwrap();

    // --no-copy-bin MUST fail closed when no valid binary exists at bin_dir
    let missing_nocopy = env.run(&[
        "install",
        "--project",
        &proj.to_string_lossy(),
        "--bin-dir",
        &bin_spaces.to_string_lossy(),
        "--no-copy-bin",
        "--json",
    ]);
    assert_eq!(missing_nocopy.status.code(), Some(12));
    assert!(!proj.join(".agents").exists());

    // --no-copy-bin without --bin-dir MUST also fail closed rather than referencing Cargo target/debug exe
    let cargo_nocopy = Command::new(jev_bin())
        .args([
            "install",
            "--project",
            &proj.to_string_lossy(),
            "--no-copy-bin",
            "--json",
        ])
        .env("HOME", &env.home)
        .env("JEV_CONFIG_DIR", &env.cfg)
        .env("JEV_DATA_DIR", &env.data)
        .env("JEV_CACHE_DIR", &env.cache)
        .env("PATH", "/nonexistent_empty_path")
        .env_remove("JEV_BIN_DIR")
        .output()
        .unwrap();
    assert_eq!(cargo_nocopy.status.code(), Some(12));

    // Real project install twice -> idempotent, zero python3 in PATH, zero repo binary copy
    for run_idx in 0..2 {
        let out = env.run(&[
            "install",
            "--project",
            &proj.to_string_lossy(),
            "--bin-dir",
            &bin_spaces.to_string_lossy(),
            "--json",
        ]);
        assert!(
            out.status.success(),
            "run {run_idx} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["binary_identity"], expected_identity());
        if run_idx == 1 {
            assert_eq!(parsed["installed_files"].as_array().unwrap().len(), 0);
            assert_eq!(parsed["updated_files"].as_array().unwrap().len(), 0);
            assert_eq!(parsed["hooks_updated"].as_array().unwrap().len(), 0);
        }
    }

    let stable_bin = bin_spaces.join(expected_exe_name());
    assert!(stable_bin.is_file());
    assert!(!proj.join(".agents/skills/jev").join(expected_exe_name()).exists());
    assert!(!proj.join(expected_exe_name()).exists());

    // Subsequent --no-copy-bin succeeds once stable binary is in bin_spaces
    let ok_nocopy = env.run(&[
        "install",
        "--project",
        &proj.to_string_lossy(),
        "--bin-dir",
        &bin_spaces.to_string_lossy(),
        "--no-copy-bin",
        "--json",
    ]);
    assert!(ok_nocopy.status.success());

    // Verify adaptive skill & rule content: no doubled quotes, no .py, no Graphify prohibition
    let rule_txt = fs::read_to_string(proj.join(".claude/rules/locate.md")).unwrap();
    assert!(!rule_txt.contains("\"\""));
    assert!(rule_txt.contains("<!-- jev-suite-managed -->"));
    assert!(rule_txt.contains("SKIP"));
    assert!(rule_txt.contains("DIRECT"));
    assert!(rule_txt.contains("LOCATE"));
    assert!(rule_txt.contains("EXPAND"));
    assert!(!rule_txt.contains("locate.py"));
    assert!(!rule_txt.contains("anchor.py"));
    assert!(!rule_txt.contains("NEVER invoke standalone"));
    assert!(!rule_txt.contains("15 source files"));

    // Verify Antigravity exact protojson schema
    let agy: Value =
        serde_json::from_str(&fs::read_to_string(proj.join(".agents/hooks.json")).unwrap()).unwrap();
    let grp = &agy["jev_anchor"];
    assert!(grp.get("_managed_by").is_none());
    assert!(grp.get("AfterTool").is_none());
    assert_eq!(grp["PostToolUse"][0]["matcher"], "*");
    assert!(grp["SessionStart"].is_array());
    assert!(grp["PreInvocation"].is_array());

    // Verify executable hook command invokes native binary cleanly via shell
    #[cfg(unix)]
    {
        let hook_cmd = grp["SessionStart"][0]["command"].as_str().unwrap();
        let sh_out = Command::new("/bin/sh")
            .args(["-c", hook_cmd])
            .env("HOME", &env.home)
            .env("JEV_CONFIG_DIR", &env.cfg)
            .env("JEV_DATA_DIR", &env.data)
            .env("JEV_CACHE_DIR", &env.cache)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .and_then(|mut c| {
                c.stdin.take().unwrap().write_all(b"{}").unwrap();
                c.wait_with_output()
            })
            .unwrap();
        assert!(sh_out.status.success());
        assert_eq!(String::from_utf8_lossy(&sh_out.stdout).trim(), "{}");
    }

    // Verify all 4 agent skill trees + Codex + Claude + Devin hooks
    for agent_dir in [".agents", ".claude", ".codex", ".devin"] {
        for sk in ["jev", "locate", "anchor", "memory"] {
            assert!(proj.join(agent_dir).join("skills").join(sk).join("SKILL.md").is_file());
            assert!(proj
                .join(agent_dir)
                .join("skills")
                .join(sk)
                .join(".jev_suite_managed")
                .is_file());
        }
    }
    let codex_raw = fs::read_to_string(proj.join(".codex/hooks.json")).unwrap();
    assert!(!codex_raw.contains("JEV_CODEX_HOOK=1"));
    let codex: Value = serde_json::from_str(&codex_raw).unwrap();
    assert!(codex["hooks"]["UserPromptSubmit"].is_array());
    assert!(codex["hooks"]["PostCompact"].is_array());

    let devin: Value =
        serde_json::from_str(&fs::read_to_string(proj.join(".devin/hooks.v1.json")).unwrap())
            .unwrap();
    assert!(devin.get("hooks").is_none());
    assert!(devin["PostCompaction"].is_array());
}

#[test]
fn p4_08_dry_run_unmanaged_skill_backup_and_unrelated_hook() {
    let env = TestEnv::new();
    let proj = env._tmp.path().join("safe_proj");
    fs::create_dir_all(&proj).unwrap();

    // Dry-run MUST perform zero filesystem writes across project, home, data, cache, and bin
    let dry = env.run(&[
        "install",
        "--project",
        &proj.to_string_lossy(),
        "--bin-dir",
        &env.bin.to_string_lossy(),
        "--dry-run",
        "--json",
    ]);
    assert!(dry.status.success(), "{}", String::from_utf8_lossy(&dry.stderr));
    let dry_val: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_val["dry_run"], true);
    assert!(!proj.join(".agents").exists());
    assert!(!env.bin.join(expected_exe_name()).exists());
    assert!(dir_snapshot(&env.data).is_empty());

    // Pre-existing unmanaged skill `memory` + unrelated `my_anchor.py` hook + custom JSON field
    let unmanaged_mem = proj.join(".claude/skills/memory");
    fs::create_dir_all(&unmanaged_mem).unwrap();
    fs::write(unmanaged_mem.join("custom_user_file.txt"), "do not delete").unwrap();

    let claude_local = proj.join(".claude/settings.local.json");
    fs::create_dir_all(claude_local.parent().unwrap()).unwrap();
    let orig_settings = json!({
        "permissions": {"allow": ["Read"]},
        "hooks": {
            "PostToolUse": [
                {"matcher": "", "hooks": [{"type": "command", "command": "python3 /tmp/my_anchor.py"}]}
            ]
        }
    });
    fs::write(
        &claude_local,
        serde_json::to_string_pretty(&orig_settings).unwrap(),
    )
    .unwrap();

    let out = env.run(&[
        "install",
        "--project",
        &proj.to_string_lossy(),
        "--bin-dir",
        &env.bin.to_string_lossy(),
        "--json",
    ]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();

    // Unmanaged skill preserved and explicitly reported in `skipped` (not in `installed_files`)
    assert_eq!(
        fs::read_to_string(unmanaged_mem.join("custom_user_file.txt")).unwrap(),
        "do not delete"
    );
    let skipped = report["skipped"].as_array().unwrap();
    assert!(skipped.iter().any(|s| {
        s["path"].as_str().unwrap().ends_with("skills/memory")
            && s["reason"] == "unmanaged_preserved"
    }));
    let installed = report["installed_files"].as_array().unwrap();
    assert!(!installed
        .iter()
        .any(|p| p.as_str().unwrap().contains(".claude/skills/memory")));

    // Timestamped backup created before modifying settings.local.json
    let baks: Vec<_> = fs::read_dir(proj.join(".claude"))
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("settings.local.json.jev-bak.")
        })
        .collect();
    assert_eq!(baks.len(), 1);

    // Unrelated hook & field preserved alongside native hook
    let merged: Value = serde_json::from_str(&fs::read_to_string(&claude_local).unwrap()).unwrap();
    assert_eq!(merged["permissions"]["allow"][0], "Read");
    let cmds: Vec<String> = merged["hooks"]["PostToolUse"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|item| item["hooks"].as_array().unwrap().iter())
        .filter_map(|h| h["command"].as_str().map(|s| s.to_string()))
        .collect();
    assert!(cmds.contains(&"python3 /tmp/my_anchor.py".to_string()));
    assert!(cmds.iter().any(|c| c.ends_with(" hook --platform claude")));
}

#[test]
fn p4_11_project_install_uninstall_preserve_unmanaged_workflows_and_rules() {
    let env = TestEnv::new();
    let proj = env._tmp.path().join("r08_proj");
    fs::create_dir_all(proj.join(".agents/workflows")).unwrap();
    fs::create_dir_all(proj.join(".agents/rules")).unwrap();
    let user_wf = proj.join(".agents/workflows/memory.md");
    let user_rule = proj.join(".agents/rules/locate.md");
    fs::write(&user_wf, "# User custom memory workflow\n").unwrap();
    fs::write(&user_rule, "# User custom locate rule\n").unwrap();

    let p_in = env.run(&[
        "install",
        "--project",
        &proj.to_string_lossy(),
        "--bin-dir",
        &env.bin.to_string_lossy(),
        "--json",
    ]);
    assert!(p_in.status.success(), "{}", String::from_utf8_lossy(&p_in.stderr));
    assert_eq!(
        fs::read_to_string(&user_wf).unwrap(),
        "# User custom memory workflow\n"
    );
    assert_eq!(
        fs::read_to_string(&user_rule).unwrap(),
        "# User custom locate rule\n"
    );
    let jev_wf = fs::read_to_string(proj.join(".agents/workflows/jev.md")).unwrap();
    assert!(jev_wf.contains("<!-- jev-suite-managed -->"));

    // Uninstall dry-run performs zero deletions
    let p_un_dry = env.run(&[
        "uninstall",
        "--project",
        &proj.to_string_lossy(),
        "--dry-run",
        "--json",
    ]);
    assert!(p_un_dry.status.success());
    assert!(proj.join(".agents/workflows/jev.md").is_file());

    // Real uninstall removes managed files/hooks and preserves unmanaged workflow & rule
    let p_un = env.run(&[
        "uninstall",
        "--project",
        &proj.to_string_lossy(),
        "--json",
    ]);
    assert!(p_un.status.success(), "{}", String::from_utf8_lossy(&p_un.stderr));
    assert_eq!(
        fs::read_to_string(&user_wf).unwrap(),
        "# User custom memory workflow\n"
    );
    assert_eq!(
        fs::read_to_string(&user_rule).unwrap(),
        "# User custom locate rule\n"
    );
    assert!(!proj.join(".agents/workflows/jev.md").exists());
    assert!(!proj.join(".agents/hooks.json").exists());
}

#[test]
fn p4_global_install_and_uninstall_preserve_data_creds_graphify_and_perms() {
    let env = TestEnv::new();

    // Seed protected credentials, policy, durable DB, cache, standalone Graphify, and user rules
    fs::write(env.cfg.join("api_key"), "sk-or-v1-protected-key-1234567890").unwrap();
    fs::write(
        env.cfg.join("policy.json"),
        json!({"version":1,"default_unconfigured_repo":"offline","network_ceiling":"online","allow_repo_exceptions":true}).to_string(),
    )
    .unwrap();
    fs::write(env.data.join("state.sqlite"), b"durable-db-sentinel").unwrap();
    fs::write(env.cache.join("cache.sqlite"), b"cache-db-sentinel").unwrap();

    let g_skill = env.home.join(".gemini/config/skills/graphify");
    fs::create_dir_all(&g_skill).unwrap();
    fs::write(g_skill.join("SKILL.md"), "# Standalone Graphify\n").unwrap();

    let claude_dir = env.home.join(".claude");
    fs::create_dir_all(&claude_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&claude_dir, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let claude_md = claude_dir.join("CLAUDE.md");
    fs::write(&claude_md, "# User Rules\nKeep my rule.\n").unwrap();

    let devin_cfg = env.home.join(".config/devin/config.json");
    fs::create_dir_all(devin_cfg.parent().unwrap()).unwrap();
    fs::write(
        &devin_cfg,
        json!({
            "version": 1,
            "permissions": {"allow": ["Exec(graphify)"], "deny": ["Exec(rm)"]}
        })
        .to_string(),
    )
    .unwrap();

    // Global install defaults binary to $HOME/.local/bin when --bin-dir / JEV_BIN_DIR unset
    let out = env.run(&["install", "--global", "--json"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let expected_bin = env.home.join(".local/bin").join(expected_exe_name());
    assert!(expected_bin.is_file());

    // Parent dir permissions preserved (`0755` not forced to `0700`)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&claude_dir).unwrap().permissions().mode() & 0o777, 0o755);
    }

    // Standalone Graphify, Devin permissions, credentials, policy, and data untouched
    assert!(g_skill.join("SKILL.md").is_file());
    let d_val: Value = serde_json::from_str(&fs::read_to_string(&devin_cfg).unwrap()).unwrap();
    assert_eq!(d_val["permissions"]["allow"][0], "Exec(graphify)");
    assert_eq!(d_val["permissions"]["deny"][0], "Exec(rm)");

    // Rule file preserved user text + inserted adaptive block
    let c_txt = fs::read_to_string(&claude_md).unwrap();
    assert!(c_txt.contains("# User Rules\nKeep my rule."));
    assert!(c_txt.contains("<!-- jev-locate-routing:start -->"));
    assert!(!c_txt.contains("NEVER invoke standalone"));

    // Global uninstall cleans JEV blocks & hooks while preserving user content, creds, data, and binary
    let un = env.run(&["uninstall", "--global", "--json"]);
    assert!(un.status.success(), "{}", String::from_utf8_lossy(&un.stderr));
    let c_after = fs::read_to_string(&claude_md).unwrap();
    assert_eq!(c_after, "# User Rules\nKeep my rule.\n");
    assert_eq!(
        fs::read_to_string(env.cfg.join("api_key")).unwrap(),
        "sk-or-v1-protected-key-1234567890"
    );
    assert_eq!(fs::read(env.data.join("state.sqlite")).unwrap(), b"durable-db-sentinel");
    assert_eq!(fs::read(env.cache.join("cache.sqlite")).unwrap(), b"cache-db-sentinel");
    assert!(g_skill.join("SKILL.md").is_file());
    assert!(expected_bin.is_file());
}

#[test]
fn p4_legacy_python_conflict_refusal_and_v1_data_advisory() {
    let env = TestEnv::new();
    let leg_pkg = env.home.join(".agents/skills/jev");
    fs::create_dir_all(leg_pkg.join("scripts")).unwrap();
    for s in ["jev_client.py", "locate.py", "anchor.py"] {
        fs::write(leg_pkg.join("scripts").join(s), "# legacy v1\n").unwrap();
    }
    fs::write(leg_pkg.join("SKILL.md"), "# JEV Legacy\n").unwrap();

    // Active legacy Python conflict MUST fail closed with CONFLICTING_LEGACY_INSTALL and 0 mutations
    let blk = env.run(&["install", "--global", "--json"]);
    assert_eq!(blk.status.code(), Some(12));
    let stderr_json: Value = serde_json::from_slice(&blk.stderr).unwrap();
    assert_eq!(stderr_json["error_code"], "CONFLICTING_LEGACY_INSTALL");
    assert!(leg_pkg.join("scripts/locate.py").is_file());
    assert!(!env.home.join(".local/bin").join(expected_exe_name()).exists());
    assert!(!env.data.join("install_manifests/global.json").exists());

    // Remove legacy Python skills, leave only historical v1 memory/anchor data -> install succeeds + emits advisory
    fs::remove_dir_all(&leg_pkg).unwrap();
    let v1_mem = env.home.join(".cache/jev-memory/repo_abc");
    fs::create_dir_all(&v1_mem).unwrap();
    fs::write(v1_mem.join("shards.jsonl"), "{\"id\":\"s1\"}\n").unwrap();

    let ok = env.run(&["install", "--global", "--json"]);
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    let ok_val: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert!(ok_val["advisories"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a.as_str().unwrap().contains("priornoesis migrate --from-v1")));
    assert!(v1_mem.join("shards.jsonl").is_file());
}

#[test]
fn p4_malformed_config_and_unrelated_binary_refusal() {
    let env = TestEnv::new();
    let proj = env._tmp.path().join("bad_proj");
    fs::create_dir_all(proj.join(".claude")).unwrap();
    fs::write(proj.join(".claude/settings.local.json"), "{ invalid json").unwrap();

    let bad_json = env.run(&[
        "install",
        "--project",
        &proj.to_string_lossy(),
        "--bin-dir",
        &env.bin.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(bad_json.status.code(), Some(12));
    let err_v: Value = serde_json::from_slice(&bad_json.stderr).unwrap();
    assert_eq!(err_v["error_code"], "MALFORMED_HOST_CONFIG");
    assert!(!proj.join(".agents").exists());

    // Unrelated binary at target bin path MUST NOT be overwritten
    let foreign = env.bin.join(expected_exe_name());
    fs::write(&foreign, b"#!/bin/sh\necho unrelated\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&foreign, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let bin_conflict = env.run(&[
        "install",
        "--global",
        "--bin-dir",
        &env.bin.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(bin_conflict.status.code(), Some(12));
    let err_b: Value = serde_json::from_slice(&bin_conflict.stderr).unwrap();
    assert_eq!(err_b["error_code"], "UNMANAGED_BINARY_CONFLICT");
    assert_eq!(
        fs::read(&foreign).unwrap(),
        b"#!/bin/sh\necho unrelated\n"
    );
}

#[test]
fn p4_modified_managed_file_and_rule_block_preserved_across_install_and_uninstall() {
    let env = TestEnv::new();
    let proj = env._tmp.path().join("mod_proj");
    fs::create_dir_all(&proj).unwrap();

    assert!(env
        .run(&[
            "install",
            "--project",
            &proj.to_string_lossy(),
            "--bin-dir",
            &env.bin.to_string_lossy(),
        ])
        .status
        .success());

    // User edits managed skill file & adds a custom file inside skill dir
    let skill_md = proj.join(".claude/skills/jev/SKILL.md");
    fs::write(&skill_md, "# Custom edited JEV skill\n").unwrap();
    let custom_note = proj.join(".claude/skills/jev/user_note.txt");
    fs::write(&custom_note, "keep me").unwrap();

    // Re-install preserves modified managed file
    let re_in = env.run(&[
        "install",
        "--project",
        &proj.to_string_lossy(),
        "--bin-dir",
        &env.bin.to_string_lossy(),
        "--json",
    ]);
    assert!(re_in.status.success());
    let re_v: Value = serde_json::from_slice(&re_in.stdout).unwrap();
    assert!(re_v["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["reason"] == "modified_managed_preserved"));
    assert_eq!(
        fs::read_to_string(&skill_md).unwrap(),
        "# Custom edited JEV skill\n"
    );

    // Uninstall deletes unmodified managed files but preserves modified file & user_note.txt (no rm -rf!)
    let un = env.run(&["uninstall", "--project", &proj.to_string_lossy(), "--json"]);
    assert!(un.status.success());
    assert_eq!(
        fs::read_to_string(&skill_md).unwrap(),
        "# Custom edited JEV skill\n"
    );
    assert_eq!(fs::read_to_string(&custom_note).unwrap(), "keep me");
}

#[test]
fn p4_key_status_and_set_stdin_never_expose_secret_or_modify_policy() {
    let env = TestEnv::new();
    let st_missing = env.run(&["key", "status", "--json"]);
    assert_eq!(st_missing.status.code(), Some(2));

    let secret = "sk-or-v1-never-print-this-secret-99887766";
    let set_out = env.run_with_stdin(&["key", "set", "--stdin", "--json"], secret.as_bytes());
    assert!(set_out.status.success(), "{}", String::from_utf8_lossy(&set_out.stderr));
    assert!(!String::from_utf8_lossy(&set_out.stdout).contains(secret));
    assert!(!String::from_utf8_lossy(&set_out.stderr).contains(secret));
    assert!(!env.cfg.join("policy.json").exists());
    assert_eq!(fs::read_to_string(env.cfg.join("api_key")).unwrap(), secret);
    assert_eq!(fs::read_to_string(env.cfg.join("provider")).unwrap().trim(), "openrouter");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(env.cfg.join("api_key")).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let st_ok = env.run(&["key", "status", "--json"]);
    assert!(st_ok.status.success());
    let st_txt = String::from_utf8_lossy(&st_ok.stdout);
    assert!(!st_txt.contains(secret));
    let st_val: Value = serde_json::from_str(&st_txt).unwrap();
    assert_eq!(st_val["status"], "PRESENT");
    assert_eq!(st_val["provider"], "openrouter");
    assert_eq!(st_val["policy_status"], "missing");

    let doc = env.run(&["doctor"]);
    assert!(doc.status.success());
    let doc_txt = String::from_utf8_lossy(&doc.stdout);
    assert!(!doc_txt.contains(secret));
    let doc_v: Value = serde_json::from_str(&doc_txt).unwrap();
    assert_eq!(doc_v["binary_identity"], expected_identity());
    assert_eq!(doc_v["key_status"]["present"], true);
}

#[test]
fn p4_bin_dir_precedence_modified_rule_block_and_ambiguous_marker_guard() {
    let env = TestEnv::new();
    let env_bin = env._tmp.path().join("env_bin");
    let flag_bin = env._tmp.path().join("flag_bin");
    fs::create_dir_all(&env_bin).unwrap();
    fs::create_dir_all(&flag_bin).unwrap();

    // 1. JEV_BIN_DIR takes precedence over ~/.local/bin
    let out_env = Command::new(jev_bin())
        .args(["install", "--global", "--json"])
        .env("HOME", &env.home)
        .env("JEV_CONFIG_DIR", &env.cfg)
        .env("JEV_DATA_DIR", &env.data)
        .env("JEV_CACHE_DIR", &env.cache)
        .env("JEV_BIN_DIR", &env_bin)
        .env("PATH", env.path_without_python())
        .output()
        .unwrap();
    assert!(out_env.status.success(), "{}", String::from_utf8_lossy(&out_env.stderr));
    assert!(env_bin.join(expected_exe_name()).is_file());
    assert!(!env.home.join(".local/bin").join(expected_exe_name()).exists());

    // 2. User edits inside managed global rule block -> preserved across reinstall and uninstall
    let claude_md = env.home.join(".claude/CLAUDE.md");
    let orig_md = fs::read_to_string(&claude_md).unwrap();
    let edited_md = orig_md.replace("Choose the right tool", "Custom user-edited rule");
    fs::write(&claude_md, &edited_md).unwrap();

    // Also test explicit --bin-dir beats JEV_BIN_DIR on global install after uninstall or fresh project
    let proj = env._tmp.path().join("prec_proj");
    fs::create_dir_all(&proj).unwrap();
    let out_flag = Command::new(jev_bin())
        .args([
            "install",
            "--project",
            &proj.to_string_lossy(),
            "--bin-dir",
            &flag_bin.to_string_lossy(),
            "--json",
        ])
        .env("HOME", &env.home)
        .env("JEV_CONFIG_DIR", &env.cfg)
        .env("JEV_DATA_DIR", &env.data)
        .env("JEV_CACHE_DIR", &env.cache)
        .env("JEV_BIN_DIR", &env_bin)
        .env("PATH", env.path_without_python())
        .output()
        .unwrap();
    assert!(out_flag.status.success());
    let flag_v: Value = serde_json::from_slice(&out_flag.stdout).unwrap();
    assert!(flag_v["binary_path"]
        .as_str()
        .unwrap()
        .starts_with(&*flag_bin.to_string_lossy()));

    // Re-install global preserves modified rule block; uninstall global also preserves modified block
    let re_g = Command::new(jev_bin())
        .args(["install", "--global", "--json"])
        .env("HOME", &env.home)
        .env("JEV_CONFIG_DIR", &env.cfg)
        .env("JEV_DATA_DIR", &env.data)
        .env("JEV_CACHE_DIR", &env.cache)
        .env("JEV_BIN_DIR", &env_bin)
        .output()
        .unwrap();
    assert!(re_g.status.success());
    assert_eq!(fs::read_to_string(&claude_md).unwrap(), edited_md);

    let un_g = Command::new(jev_bin())
        .args(["uninstall", "--global", "--json"])
        .env("HOME", &env.home)
        .env("JEV_CONFIG_DIR", &env.cfg)
        .env("JEV_DATA_DIR", &env.data)
        .env("JEV_CACHE_DIR", &env.cache)
        .output()
        .unwrap();
    assert!(un_g.status.success());
    assert_eq!(fs::read_to_string(&claude_md).unwrap(), edited_md);

    // 3. Unclosed rule marker fails closed with AMBIGUOUS_HOST_CONFIG
    fs::write(&claude_md, "<!-- jev-locate-routing:start -->\nbroken\n").unwrap();
    let bad_rule = env.run(&["install", "--global", "--json"]);
    assert_eq!(bad_rule.status.code(), Some(12));
    let err_v: Value = serde_json::from_slice(&bad_rule.stderr).unwrap();
    assert_eq!(err_v["error_code"], "AMBIGUOUS_HOST_CONFIG");
}

#[test]
fn p4_offline_identity_distinct_and_non_clobbering() {
    let env = TestEnv::new();
    // Pre-place an empty/foreign file under the OTHER binary name to verify jev and jev-offline never collide
    let other_name = if cfg!(feature = "online") {
        "priornoesis-offline"
    } else {
        "priornoesis"
    };
    let other_path = env.bin.join(other_name);
    fs::write(&other_path, b"other-identity-binary-sentinel").unwrap();

    let out = env.run(&[
        "install",
        "--global",
        "--bin-dir",
        &env.bin.to_string_lossy(),
        "--json",
    ]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(env.bin.join(expected_exe_name()).is_file());
    assert_eq!(
        fs::read(&other_path).unwrap(),
        b"other-identity-binary-sentinel"
    );

    #[cfg(not(feature = "online"))]
    {
        let ver_out = env.run(&["verify"]);
        assert_eq!(ver_out.status.code(), Some(14));
    }
}

#[test]
fn p4_path_validation_targets_and_symlink_guards() {
    let env = TestEnv::new();

    // 1. Non-directory parent rejected fail-closed with zero writes
    let nondir_proj = env._tmp.path().join("nondir_proj");
    fs::create_dir_all(nondir_proj.join(".claude")).unwrap();
    fs::write(nondir_proj.join(".claude/rules"), "not a directory").unwrap();
    let nd_out = env.run(&[
        "install",
        "--project",
        &nondir_proj.to_string_lossy(),
        "--bin-dir",
        &env.bin.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(nd_out.status.code(), Some(12));
    let nd_err: Value = serde_json::from_slice(&nd_out.stderr).unwrap();
    assert_eq!(nd_err["error_code"], "UNSAFE_TARGET_PATH");
    assert_eq!(
        fs::read_to_string(nondir_proj.join(".claude/rules")).unwrap(),
        "not a directory"
    );
    assert!(!nondir_proj.join(".agents").exists());

    // 2. Parent symlink and leaf symlink rejected fail-closed with outside files untouched
    #[cfg(unix)]
    {
        let outside = env._tmp.path().join("outside_target");
        fs::create_dir_all(&outside).unwrap();
        let outside_file = outside.join("secret.json");
        fs::write(&outside_file, "{\"keep\":true}").unwrap();

        let p_link_proj = env._tmp.path().join("parent_symlink_proj");
        fs::create_dir_all(&p_link_proj).unwrap();
        std::os::unix::fs::symlink(&outside, p_link_proj.join(".claude")).unwrap();
        let pl_out = env.run(&[
            "install",
            "--project",
            &p_link_proj.to_string_lossy(),
            "--bin-dir",
            &env.bin.to_string_lossy(),
            "--json",
        ]);
        assert_eq!(pl_out.status.code(), Some(12));
        let pl_err: Value = serde_json::from_slice(&pl_out.stderr).unwrap();
        assert_eq!(pl_err["error_code"], "UNSAFE_TARGET_PATH");
        assert!(!outside.join("settings.local.json").exists());

        let l_link_proj = env._tmp.path().join("leaf_symlink_proj");
        fs::create_dir_all(l_link_proj.join(".claude")).unwrap();
        std::os::unix::fs::symlink(
            &outside_file,
            l_link_proj.join(".claude/settings.local.json"),
        )
        .unwrap();
        let ll_out = env.run(&[
            "install",
            "--project",
            &l_link_proj.to_string_lossy(),
            "--bin-dir",
            &env.bin.to_string_lossy(),
            "--json",
        ]);
        assert_eq!(ll_out.status.code(), Some(12));
        let ll_err: Value = serde_json::from_slice(&ll_out.stderr).unwrap();
        assert_eq!(ll_err["error_code"], "UNSAFE_TARGET_PATH");
        assert_eq!(fs::read_to_string(&outside_file).unwrap(), "{\"keep\":true}");
    }

    // 3. Existing regular files and missing file targets accepted when ancestry is safe
    let ok_proj = env._tmp.path().join("safe_existing_and_missing");
    fs::create_dir_all(ok_proj.join(".claude")).unwrap();
    fs::write(ok_proj.join(".claude/settings.local.json"), "{}\n").unwrap();
    let ok_out = env.run(&[
        "install",
        "--project",
        &ok_proj.to_string_lossy(),
        "--bin-dir",
        &env.bin.to_string_lossy(),
        "--json",
    ]);
    assert!(ok_out.status.success(), "{}", String::from_utf8_lossy(&ok_out.stderr));
    assert!(ok_proj.join(".agents/workflows/jev.md").is_file());
    assert!(ok_proj.join(".claude/rules/locate.md").is_file());
}

fn make_executable_if_unix(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let _ = path;
}

#[test]
fn p4_binary_identity_hash_and_manifest_trust_controls() {
    // 1. Unrelated & forged-marker executable rejected without executing or overwriting
    let env = TestEnv::new();
    let target_bin = env.bin.join(expected_exe_name());
    let mut forged = b"#!/bin/sh\necho SHOULD_NOT_EXECUTE >&2\nexit 99\n".to_vec();
    forged.extend_from_slice(b"\0JEV_SUITE_BIN_IDENTITY=jev\0\0JEV_SUITE_BIN_IDENTITY=jev-offline\0");
    fs::write(&target_bin, &forged).unwrap();
    make_executable_if_unix(&target_bin);

    let proj = env._tmp.path().join("bin_proj");
    fs::create_dir_all(&proj).unwrap();

    for args in [
        vec![
            "install".to_string(),
            "--project".to_string(),
            proj.to_string_lossy().into_owned(),
            "--bin-dir".to_string(),
            env.bin.to_string_lossy().into_owned(),
            "--no-copy-bin".to_string(),
            "--json".to_string(),
        ],
        vec![
            "install".to_string(),
            "--global".to_string(),
            "--bin-dir".to_string(),
            env.bin.to_string_lossy().into_owned(),
            "--json".to_string(),
        ],
    ] {
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = env.run(&arg_refs);
        assert_eq!(out.status.code(), Some(12), "args={args:?}");
        let err_s = String::from_utf8_lossy(&out.stderr);
        assert!(
            !err_s.contains("SHOULD_NOT_EXECUTE"),
            "must never execute unknown binary"
        );
        let err_v: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(err_v["error_code"], "UNMANAGED_BINARY_CONFLICT");
        assert_eq!(fs::read(&target_bin).unwrap(), forged);
    }

    // 2. Non-executable matching-SHA target rejected on unix without modifying bytes
    let self_bytes = fs::read(jev_bin()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::write(&target_bin, &self_bytes).unwrap();
        fs::set_permissions(&target_bin, fs::Permissions::from_mode(0o644)).unwrap();
        for args in [
            vec![
                "install".to_string(),
                "--project".to_string(),
                proj.to_string_lossy().into_owned(),
                "--bin-dir".to_string(),
                env.bin.to_string_lossy().into_owned(),
                "--no-copy-bin".to_string(),
                "--json".to_string(),
            ],
            vec![
                "install".to_string(),
                "--global".to_string(),
                "--bin-dir".to_string(),
                env.bin.to_string_lossy().into_owned(),
                "--json".to_string(),
            ],
        ] {
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let out = env.run(&arg_refs);
            assert_eq!(out.status.code(), Some(12));
            let err_v: Value = serde_json::from_slice(&out.stderr).unwrap();
            assert_eq!(err_v["error_code"], "INVALID_BINARY_TARGET");
            assert_eq!(fs::metadata(&target_bin).unwrap().permissions().mode() & 0o777, 0o644);
        }
    }

    // 3. Exact verified native executable accepted by --no-copy-bin without modifying bytes
    fs::write(&target_bin, &self_bytes).unwrap();
    make_executable_if_unix(&target_bin);
    let ok_nocopy = env.run(&[
        "install",
        "--project",
        &proj.to_string_lossy(),
        "--bin-dir",
        &env.bin.to_string_lossy(),
        "--no-copy-bin",
        "--json",
    ]);
    assert!(
        ok_nocopy.status.success(),
        "{}",
        String::from_utf8_lossy(&ok_nocopy.stderr)
    );
    let ok_v: Value = serde_json::from_slice(&ok_nocopy.stdout).unwrap();
    assert_eq!(ok_v["binary_identity"], expected_identity());
    assert_eq!(fs::read(&target_bin).unwrap(), self_bytes);

    // 4. Modified managed binary rejected without overwriting; verified same-flavor upgrade succeeds
    let env2 = TestEnv::new();
    let g_bin = env2.bin.join(expected_exe_name());
    let g_install = env2.run(&[
        "install",
        "--global",
        "--bin-dir",
        &env2.bin.to_string_lossy(),
        "--json",
    ]);
    assert!(
        g_install.status.success(),
        "{}",
        String::from_utf8_lossy(&g_install.stderr)
    );
    let manifest_path = env2.data.join("install_manifests/global.json");
    let orig_manifest_bytes = fs::read(&manifest_path).unwrap();

    // Tamper binary on disk -> manifest hash mismatch must reject reinstall and --no-copy-bin
    let tampered = b"#!/bin/sh\necho tampered\n".to_vec();
    fs::write(&g_bin, &tampered).unwrap();
    make_executable_if_unix(&g_bin);
    let mod_reinstall = env2.run(&[
        "install",
        "--global",
        "--bin-dir",
        &env2.bin.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(mod_reinstall.status.code(), Some(12));
    let mod_err: Value = serde_json::from_slice(&mod_reinstall.stderr).unwrap();
    assert_eq!(mod_err["error_code"], "UNMANAGED_BINARY_CONFLICT");
    assert_eq!(fs::read(&g_bin).unwrap(), tampered);

    // Simulate genuine prior-version managed binary matching manifest's recorded previous sha256
    let old_bin = b"#!/bin/sh\necho jev-prior-release\n".to_vec();
    fs::write(&g_bin, &old_bin).unwrap();
    make_executable_if_unix(&g_bin);
    let old_sha = priornoesis_core::paths::sha256_hex(&old_bin);
    let mut m_val: Value = serde_json::from_slice(&orig_manifest_bytes).unwrap();
    m_val["binary"]["sha256"] = json!(old_sha);
    fs::write(&manifest_path, serde_json::to_vec_pretty(&m_val).unwrap()).unwrap();

    // --no-copy-bin requires exact source SHA-256 match and never overwrites old binary
    let nocopy_diff = env2.run(&[
        "install",
        "--global",
        "--bin-dir",
        &env2.bin.to_string_lossy(),
        "--no-copy-bin",
        "--json",
    ]);
    assert_eq!(nocopy_diff.status.code(), Some(12));
    let nc_err: Value = serde_json::from_slice(&nocopy_diff.stderr).unwrap();
    assert_eq!(nc_err["error_code"], "UNMANAGED_BINARY_CONFLICT");
    assert_eq!(fs::read(&g_bin).unwrap(), old_bin);

    // Verified same-flavor copy upgrade succeeds with backup + updated hash
    let upg = env2.run(&[
        "install",
        "--global",
        "--bin-dir",
        &env2.bin.to_string_lossy(),
        "--json",
    ]);
    assert!(upg.status.success(), "{}", String::from_utf8_lossy(&upg.stderr));
    let upg_v: Value = serde_json::from_slice(&upg.stdout).unwrap();
    assert_eq!(fs::read(&g_bin).unwrap(), self_bytes);
    let backups = upg_v["backups"].as_array().unwrap();
    assert!(!backups.is_empty());
    assert!(backups
        .iter()
        .any(|b| b["sha256"].as_str() == Some(old_sha.as_str())));

    // 5. Cross-flavor manifest binding rejected on both global and new project --no-copy-bin
    let env3 = TestEnv::new();
    assert!(env3
        .run(&[
            "install",
            "--global",
            "--bin-dir",
            &env3.bin.to_string_lossy(),
            "--json",
        ])
        .status
        .success());
    let m3_path = env3.data.join("install_manifests/global.json");
    let mut m3_val: Value = serde_json::from_slice(&fs::read(&m3_path).unwrap()).unwrap();
    let other_flavor = if cfg!(feature = "online") {
        "priornoesis-offline"
    } else {
        "priornoesis"
    };
    let bin3 = env3.bin.join(expected_exe_name());
    let cross_bytes = b"#!/bin/sh\necho cross-flavor\n".to_vec();
    fs::write(&bin3, &cross_bytes).unwrap();
    make_executable_if_unix(&bin3);
    m3_val["binary"]["identity"] = json!(other_flavor);
    m3_val["binary"]["sha256"] = json!(priornoesis_core::paths::sha256_hex(&cross_bytes));
    fs::write(&m3_path, serde_json::to_vec_pretty(&m3_val).unwrap()).unwrap();

    let cf_global = env3.run(&[
        "install",
        "--global",
        "--bin-dir",
        &env3.bin.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(cf_global.status.code(), Some(12));
    let cf_g_err: Value = serde_json::from_slice(&cf_global.stderr).unwrap();
    assert_eq!(cf_g_err["error_code"], "BINARY_IDENTITY_MISMATCH");
    assert_eq!(fs::read(&bin3).unwrap(), cross_bytes);

    let proj3 = env3._tmp.path().join("proj_cross");
    fs::create_dir_all(&proj3).unwrap();
    let cf_proj = env3.run(&[
        "install",
        "--project",
        &proj3.to_string_lossy(),
        "--bin-dir",
        &env3.bin.to_string_lossy(),
        "--no-copy-bin",
        "--json",
    ]);
    assert_eq!(cf_proj.status.code(), Some(12));
    let cf_p_err: Value = serde_json::from_slice(&cf_proj.stderr).unwrap();
    assert_eq!(cf_p_err["error_code"], "BINARY_IDENTITY_MISMATCH");
    assert_eq!(fs::read(&bin3).unwrap(), cross_bytes);
}

#[test]
fn p4_safety_manifest_scope_authority_and_binary_continuity() {
    // 1. Out-of-scope, protected-path, traversal, and wrong-scope manifest records refused with 0 mutations
    let env = TestEnv::new();
    let proj_a = env._tmp.path().join("proj_auth_a");
    let proj_b = env._tmp.path().join("proj_auth_b");
    fs::create_dir_all(&proj_a).unwrap();
    fs::create_dir_all(&proj_b).unwrap();

    assert!(env
        .run(&[
            "install",
            "--project",
            &proj_a.to_string_lossy(),
            "--bin-dir",
            &env.bin.to_string_lossy(),
            "--json",
        ])
        .status
        .success());

    let mf_dir = env.data.join("install_manifests");
    let mf_a_path = fs::read_dir(&mf_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.file_name().unwrap().to_string_lossy().starts_with("project_"))
        .unwrap();
    let orig_mf = fs::read(&mf_a_path).unwrap();

    let victim = env._tmp.path().join("outside_victim.txt");
    fs::write(&victim, b"victim-bytes").unwrap();
    let victim_sha = priornoesis_core::paths::sha256_hex(b"victim-bytes");

    let protected_secret = env.cfg.join("api_key");
    fs::write(&protected_secret, b"sk-protected-secret").unwrap();
    let secret_sha = priornoesis_core::paths::sha256_hex(b"sk-protected-secret");

    for bad_path in [
        victim.to_string_lossy().into_owned(),
        protected_secret.to_string_lossy().into_owned(),
        proj_a.join("../escape.txt").to_string_lossy().into_owned(),
        "relative/file.md".to_string(),
    ] {
        let mut mv: Value = serde_json::from_slice(&orig_mf).unwrap();
        mv["owned_files"].as_array_mut().unwrap().push(json!({
            "path": bad_path,
            "sha256": if bad_path.contains("api_key") { secret_sha.clone() } else { victim_sha.clone() },
            "kind": "skill_file"
        }));
        fs::write(&mf_a_path, serde_json::to_vec_pretty(&mv).unwrap()).unwrap();

        let bad_un = env.run(&["uninstall", "--project", &proj_a.to_string_lossy(), "--json"]);
        assert_eq!(bad_un.status.code(), Some(12), "path={bad_path}");
        let err_v: Value = serde_json::from_slice(&bad_un.stderr).unwrap();
        assert_eq!(err_v["error_code"], "INVALID_MANIFEST");
        assert_eq!(fs::read(&victim).unwrap(), b"victim-bytes");
        assert_eq!(fs::read(&protected_secret).unwrap(), b"sk-protected-secret");
        assert!(proj_a.join(".agents/workflows/jev.md").is_file());
    }

    // Wrong-scope manifest (`global` or different `project_root`) refused cleanly
    {
        let mut wrong_scope: Value = serde_json::from_slice(&orig_mf).unwrap();
        wrong_scope["scope_kind"] = json!("global");
        wrong_scope["project_root"] = Value::Null;
        fs::write(&mf_a_path, serde_json::to_vec_pretty(&wrong_scope).unwrap()).unwrap();
        let ws_un = env.run(&["uninstall", "--project", &proj_a.to_string_lossy(), "--json"]);
        assert_eq!(ws_un.status.code(), Some(12));
        let err_v: Value = serde_json::from_slice(&ws_un.stderr).unwrap();
        assert_eq!(err_v["error_code"], "INVALID_MANIFEST");
        assert!(proj_a.join(".agents/workflows/jev.md").is_file());
    }
    {
        let mut wrong_root: Value = serde_json::from_slice(&orig_mf).unwrap();
        wrong_root["project_root"] = json!(proj_b.to_string_lossy().into_owned());
        fs::write(&mf_a_path, serde_json::to_vec_pretty(&wrong_root).unwrap()).unwrap();
        let wr_in = env.run(&[
            "install",
            "--project",
            &proj_a.to_string_lossy(),
            "--bin-dir",
            &env.bin.to_string_lossy(),
            "--json",
        ]);
        assert_eq!(wr_in.status.code(), Some(12));
        let err_v: Value = serde_json::from_slice(&wr_in.stderr).unwrap();
        assert_eq!(err_v["error_code"], "INVALID_MANIFEST");
    }

    // 2. Binary ownership continuity across --no-copy-bin & non-transfer across different destinations (I1-R05)
    let env2 = TestEnv::new();
    let bin_a = env2._tmp.path().join("bin_a");
    let bin_b = env2._tmp.path().join("bin_b");
    fs::create_dir_all(&bin_a).unwrap();
    fs::create_dir_all(&bin_b).unwrap();

    assert!(env2
        .run(&[
            "install",
            "--global",
            "--bin-dir",
            &bin_a.to_string_lossy(),
            "--json",
        ])
        .status
        .success());
    let gm_path = env2.data.join("install_manifests/global.json");
    let gm1: Value = serde_json::from_slice(&fs::read(&gm_path).unwrap()).unwrap();
    assert_eq!(gm1["binary"]["copied_by_installer"], true);

    // Re-running with --no-copy-bin at same owned bin_a MUST retain copied_by_installer=true
    assert!(env2
        .run(&[
            "install",
            "--global",
            "--bin-dir",
            &bin_a.to_string_lossy(),
            "--no-copy-bin",
            "--json",
        ])
        .status
        .success());
    let gm2: Value = serde_json::from_slice(&fs::read(&gm_path).unwrap()).unwrap();
    assert_eq!(gm2["binary"]["copied_by_installer"], true);

    // Identical bytes placed independently in bin_b must NOT inherit copied_by_installer=true
    let bin_b_exe = bin_b.join(expected_exe_name());
    fs::write(&bin_b_exe, fs::read(jev_bin()).unwrap()).unwrap();
    make_executable_if_unix(&bin_b_exe);
    assert!(env2
        .run(&[
            "install",
            "--global",
            "--bin-dir",
            &bin_b.to_string_lossy(),
            "--json",
        ])
        .status
        .success());
    let gm3: Value = serde_json::from_slice(&fs::read(&gm_path).unwrap()).unwrap();
    assert_eq!(gm3["binary"]["copied_by_installer"], false);
}

#[test]
fn p4_safety_exact_hook_ownership_and_duplicate_json_guards() {
    let env = TestEnv::new();
    let proj = env._tmp.path().join("hook_proj");
    fs::create_dir_all(proj.join(".claude")).unwrap();
    fs::create_dir_all(proj.join(".codex")).unwrap();

    // Seed: (1) unrelated same-basename hook with custom matcher & (2) pre-existing identical command on PreCompact
    let bin_exe = env.bin.join(expected_exe_name());
    fs::write(&bin_exe, fs::read(jev_bin()).unwrap()).unwrap();
    make_executable_if_unix(&bin_exe);
    let quoted_exe = format!("'{}' hook --platform claude", bin_exe.display());
    let unquoted_exe = format!("{} hook --platform claude", bin_exe.display());
    let identical_cmd = if bin_exe.to_string_lossy().contains(' ') {
        quoted_exe
    } else {
        unquoted_exe
    };

    let custom_basename_cmd = "/custom/user/bin/jev hook";
    let custom_offline_cmd = "/custom/user/bin/jev-offline hook";
    let claude_cfg = proj.join(".claude/settings.local.json");
    fs::write(
        &claude_cfg,
        serde_json::to_string_pretty(&json!({
            "hooks": {
                "PostToolUse": [
                    {"matcher": "*.rs", "hooks": [{"type": "command", "command": custom_basename_cmd, "timeout": 12}]}
                ],
                "PreCompact": [
                    {"matcher": "", "hooks": [{"type": "command", "command": identical_cmd, "timeout": 5}]}
                ],
                "SessionStart": [
                    {"matcher": "", "hooks": [{"type": "command", "command": custom_offline_cmd, "timeout": 5}]}
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // Duplicate-key JSON fails closed with zero mutations
    let codex_cfg = proj.join(".codex/hooks.json");
    let dup_raw = "{\"hooks\":{\"PostToolUse\":[],\"PostToolUse\":[]}}\n";
    fs::write(&codex_cfg, dup_raw).unwrap();
    let dup_res = env.run(&[
        "install",
        "--project",
        &proj.to_string_lossy(),
        "--bin-dir",
        &env.bin.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(dup_res.status.code(), Some(12));
    let dup_err: Value = serde_json::from_slice(&dup_res.stderr).unwrap();
    assert_eq!(dup_err["error_code"], "AMBIGUOUS_HOST_CONFIG");
    assert_eq!(fs::read_to_string(&codex_cfg).unwrap(), dup_raw);
    assert!(!proj.join(".agents").exists());

    // Remove malformed codex file & verify install preserves custom same-basename + skips PreCompact identical user hook
    fs::remove_file(&codex_cfg).unwrap();
    let ok = env.run(&[
        "install",
        "--project",
        &proj.to_string_lossy(),
        "--bin-dir",
        &env.bin.to_string_lossy(),
        "--json",
    ]);
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    let ok_v: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert!(ok_v["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["reason"] == "unverified_hook_preserved"));

    // Modify our installed Claude PostToolUse entry timeout 5 -> 30, then uninstall:
    // modified PostToolUse preserved, custom same-basename preserved, PreCompact unverified hook preserved,
    // manifest preserved (`manifest_preserved=true`) with backup reference!
    let mut cv: Value = serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
    let post_arr = cv["hooks"]["PostToolUse"].as_array_mut().unwrap();
    assert_eq!(post_arr.len(), 2);
    post_arr[1]["hooks"][0]["timeout"] = json!(30);
    fs::write(&claude_cfg, serde_json::to_string_pretty(&cv).unwrap()).unwrap();

    let un = env.run(&["uninstall", "--project", &proj.to_string_lossy(), "--json"]);
    assert!(un.status.success(), "{}", String::from_utf8_lossy(&un.stderr));
    let un_v: Value = serde_json::from_slice(&un.stdout).unwrap();
    assert_eq!(un_v["manifest_preserved"], true);
    assert!(un_v["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["reason"] == "modified_managed_preserved"));

    let after_cv: Value = serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
    // Custom same-basename preserved with matcher *.rs
    assert_eq!(after_cv["hooks"]["PostToolUse"][0]["matcher"], "*.rs");
    assert_eq!(
        after_cv["hooks"]["PostToolUse"][0]["hooks"][0]["command"],
        custom_basename_cmd
    );
    // Modified managed hook preserved with timeout 30
    assert_eq!(after_cv["hooks"]["PostToolUse"][1]["hooks"][0]["timeout"], 30);
    // Unowned pre-existing identical PreCompact hook was NOT adopted or deleted
    assert_eq!(
        after_cv["hooks"]["PreCompact"][0]["hooks"][0]["command"],
        identical_cmd
    );
    // Custom same-basename jev-offline command in SessionStart preserved while our SessionStart removed
    assert_eq!(
        after_cv["hooks"]["SessionStart"][0]["hooks"][0]["command"],
        custom_offline_cmd
    );
}

#[test]
fn p4_safety_backup_before_mutation_and_safe_replacement() {
    let env = TestEnv::new();

    // 1. Pre-existing hardlink rejected cleanly before any writes (I1-R04)
    #[cfg(unix)]
    {
        let hard_proj = env._tmp.path().join("hard_proj");
        fs::create_dir_all(hard_proj.join(".claude")).unwrap();
        let cfg = hard_proj.join(".claude/settings.local.json");
        let extra_link = env._tmp.path().join("extra_hardlink.json");
        fs::write(&cfg, "{}\n").unwrap();
        fs::hard_link(&cfg, &extra_link).unwrap();

        let h_out = env.run(&[
            "install",
            "--project",
            &hard_proj.to_string_lossy(),
            "--bin-dir",
            &env.bin.to_string_lossy(),
            "--json",
        ]);
        assert_eq!(h_out.status.code(), Some(12));
        let h_err: Value = serde_json::from_slice(&h_out.stderr).unwrap();
        assert_eq!(h_err["error_code"], "UNSAFE_TARGET_PATH");
        assert!(!hard_proj.join(".agents").exists());
        assert_eq!(fs::read(&extra_link).unwrap(), b"{}\n");
    }

    // 2. macOS xattr preserved on host config replacement (I1-R04)
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        extern "C" {
            fn setxattr(
                path: *const std::ffi::c_char,
                name: *const std::ffi::c_char,
                value: *const std::ffi::c_void,
                size: usize,
                position: u32,
                options: i32,
            ) -> i32;
            fn getxattr(
                path: *const std::ffi::c_char,
                name: *const std::ffi::c_char,
                value: *mut std::ffi::c_void,
                size: usize,
                position: u32,
                options: i32,
            ) -> isize;
        }
        let mac_proj = env._tmp.path().join("mac_xattr_proj");
        fs::create_dir_all(mac_proj.join(".claude")).unwrap();
        let cfg = mac_proj.join(".claude/settings.local.json");
        fs::write(&cfg, "{}\n").unwrap();

        let c_p = CString::new(cfg.to_string_lossy().as_bytes()).unwrap();
        let c_k = CString::new("user.jev_host_cfg").unwrap();
        let val = b"keep-host-xattr";
        assert_eq!(
            unsafe { setxattr(c_p.as_ptr(), c_k.as_ptr(), val.as_ptr().cast(), val.len(), 0, 0) },
            0
        );

        assert!(env
            .run(&[
                "install",
                "--project",
                &mac_proj.to_string_lossy(),
                "--bin-dir",
                &env.bin.to_string_lossy(),
                "--json",
            ])
            .status
            .success());

        let mut buf = [0u8; 64];
        let got = unsafe {
            getxattr(
                c_p.as_ptr(),
                c_k.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                0,
            )
        };
        assert_eq!(got, val.len() as isize);
        assert_eq!(&buf[..val.len()], val);
    }

    // 3. Backup failure on install/uninstall halts BEFORE ANY mutation (I1-R03)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let env_bak = TestEnv::new();
        let bak_proj = env_bak._tmp.path().join("bak_fail_proj");
        let claude_dir = bak_proj.join(".claude");
        fs::create_dir_all(&claude_dir).unwrap();
        let cfg = claude_dir.join("settings.local.json");
        fs::write(&cfg, "{\"orig\":1}\n").unwrap();
        assert!(!env_bak.bin.join(expected_exe_name()).exists());

        // Make .claude read-only 0o555 so settings.local.json is readable for preflight
        // but backup creation fails EACCES before .agents/.codex/.devin/bin/manifest are touched
        fs::set_permissions(&claude_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let bf_in = env_bak.run(&[
            "install",
            "--project",
            &bak_proj.to_string_lossy(),
            "--bin-dir",
            &env_bak.bin.to_string_lossy(),
            "--json",
        ]);
        fs::set_permissions(&claude_dir, fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(bf_in.status.code(), Some(12));
        let bf_err: Value = serde_json::from_slice(&bf_in.stderr).unwrap();
        assert_eq!(bf_err["error_code"], "BACKUP_FAILED");
        assert!(!bak_proj.join(".agents").exists());
        assert!(!bak_proj.join(".codex").exists());
        assert!(!env_bak.bin.join(expected_exe_name()).exists());
        assert_eq!(fs::read_to_string(&cfg).unwrap(), "{\"orig\":1}\n");

        // Now install cleanly, then block uninstall private backup dir with a regular file ->
        // uninstall fails BACKUP_FAILED BEFORE deleting any managed file!
        assert!(env_bak
            .run(&[
                "install",
                "--project",
                &bak_proj.to_string_lossy(),
                "--bin-dir",
                &env_bak.bin.to_string_lossy(),
                "--json",
            ])
            .status
            .success());
        let backups_blocker = env_bak.data.join("backups");
        if backups_blocker.is_dir() {
            fs::remove_dir_all(&backups_blocker).unwrap();
        }
        fs::write(&backups_blocker, b"not-a-dir").unwrap();
        let bf_un = env_bak.run(&["uninstall", "--project", &bak_proj.to_string_lossy(), "--json"]);
        assert_eq!(bf_un.status.code(), Some(12));
        let u_err: Value = serde_json::from_slice(&bf_un.stderr).unwrap();
        assert_eq!(u_err["error_code"], "BACKUP_FAILED");
        assert!(bak_proj.join(".agents/workflows/jev.md").is_file());
        assert!(bak_proj.join(".claude/rules/locate.md").is_file());
        fs::remove_file(&backups_blocker).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn p4_safety_partial_uninstall_retains_full_prior_ownership() {
    use std::os::unix::fs::PermissionsExt;

    let env = TestEnv::new();
    let proj = env._tmp.path().join("partial_uninstall_proj");
    fs::create_dir_all(&proj).unwrap();

    // Seed an existing host config so uninstall cleans rather than deletes the file,
    // ensuring backup records are generated before Phase C removals execute.
    fs::create_dir_all(proj.join(".claude")).unwrap();
    fs::write(proj.join(".claude/settings.local.json"), "{\"keep\":true}\n").unwrap();

    assert!(env
        .run(&[
            "install",
            "--project",
            &proj.to_string_lossy(),
            "--bin-dir",
            &env.bin.to_string_lossy(),
            "--json",
        ])
        .status
        .success());

    let mf_dir = env.data.join("install_manifests");
    let mf_path = fs::read_dir(&mf_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.file_name().unwrap().to_string_lossy().starts_with("project_"))
        .unwrap();
    let prior_mf: Value = serde_json::from_slice(&fs::read(&mf_path).unwrap()).unwrap();
    let prior_hooks = prior_mf["owned_hooks"].as_array().unwrap().clone();
    let prior_files = prior_mf["owned_files"].as_array().unwrap().clone();
    assert_eq!(prior_hooks.len(), 4);

    // Block deletion of `.codex/skills/memory/*` during Phase C remove_files AFTER Phase B backups succeed.
    let mem_skill_dir = proj.join(".codex/skills/memory");
    fs::set_permissions(&mem_skill_dir, fs::Permissions::from_mode(0o555)).unwrap();

    let part_un = env.run(&["uninstall", "--project", &proj.to_string_lossy(), "--json"]);
    assert_eq!(part_un.status.code(), Some(12));
    let part_err: Value = serde_json::from_slice(&part_un.stderr).unwrap();
    assert_eq!(part_err["error_code"], "UNINSTALL_FAILED");
    assert_eq!(part_err["details"]["partial_execution"], true);
    assert_eq!(part_err["details"]["manifest_preserved"], true);
    assert!(!part_err["details"]["created_backups"].as_array().unwrap().is_empty());

    let remaining = part_err["details"]["remaining_targets"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect::<Vec<_>>();
    assert!(remaining.iter().any(|t| t.ends_with(".claude/settings.local.json")));
    assert!(remaining.iter().any(|t| t.ends_with(".codex/hooks.json")));

    // Verify complete prior ownership inventory + newly created backups remain persisted in manifest.
    let retained_mf: Value = serde_json::from_slice(&fs::read(&mf_path).unwrap()).unwrap();
    assert_eq!(retained_mf["owned_hooks"].as_array().unwrap(), &prior_hooks);
    assert_eq!(retained_mf["owned_files"].as_array().unwrap(), &prior_files);
    assert!(!retained_mf["backups"].as_array().unwrap().is_empty());

    // Note: deterministic manifest save failure reporting (`manifest_preserved=false` +
    // `manifest_save_error` without overwriting/destroying the prior on-disk manifest) is tested
    // directly at the production persistence boundary in
    // `install::tests::partial_uninstall_manifest_save_failure_reports_honestly_and_retains_prior_inventory`.
    fs::set_permissions(&mem_skill_dir, fs::Permissions::from_mode(0o755)).unwrap();

    // With permissions restored, retained ownership lets subsequent clean uninstall finish removing pending hooks!
    let final_un = env.run(&["uninstall", "--project", &proj.to_string_lossy(), "--json"]);
    assert!(
        final_un.status.success(),
        "{}",
        String::from_utf8_lossy(&final_un.stderr)
    );
    assert!(!mf_path.exists());
    assert!(!proj.join(".codex/hooks.json").exists());
    let claude_after: Value =
        serde_json::from_str(&fs::read_to_string(proj.join(".claude/settings.local.json")).unwrap())
            .unwrap();
    assert_eq!(claude_after["keep"], true);
    assert!(claude_after.get("hooks").is_none());
}

#[cfg(unix)]
#[test]
fn p4_first_install_creates_private_data_root_0700_and_preserves_parent() {
    use std::os::unix::fs::PermissionsExt;

    let env = TestEnv::new();
    let shared_parent = env._tmp.path().join("shared_app_support");
    fs::create_dir_all(&shared_parent).unwrap();
    fs::set_permissions(&shared_parent, fs::Permissions::from_mode(0o755)).unwrap();
    let data_root = shared_parent.join("ai.typesafe.jev-suite");
    assert!(!data_root.exists());

    let run_with_umask_022 = |home_override: &Path, data_override: &Path, args: &[&str]| -> Output {
        let mut sh_args = vec!["-c", "umask 022 && exec \"$@\"", "sh", jev_bin()];
        sh_args.extend_from_slice(args);
        Command::new("/bin/sh")
            .args(&sh_args)
            .env("HOME", home_override)
            .env("JEV_CONFIG_DIR", &env.cfg)
            .env("JEV_DATA_DIR", data_override)
            .env("JEV_CACHE_DIR", &env.cache)
            .env("PATH", env.path_without_python())
            .env_remove("JEV_BIN_DIR")
            .env_remove("JEV_API_KEY_FILE")
            .env_remove("JEV_POLICY_FILE")
            .output()
            .unwrap()
    };

    // Dry-run must remain strictly read-only and create no state directories.
    let bin_str = env.bin.to_string_lossy().into_owned();
    let dry = run_with_umask_022(
        &env.home,
        &data_root,
        &["install", "--global", "--bin-dir", &bin_str, "--dry-run", "--json"],
    );
    assert!(dry.status.success(), "{}", String::from_utf8_lossy(&dry.stderr));
    let dry_v: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_v["dry_run"], true);
    assert!(!data_root.exists());
    assert_eq!(
        fs::metadata(&shared_parent).unwrap().permissions().mode() & 0o777,
        0o755
    );

    // First real install under ordinary non-restrictive umask 022 creates 0700 root & 0600 manifest
    // without modifying unrelated parent permissions.
    let apply = run_with_umask_022(
        &env.home,
        &data_root,
        &["install", "--global", "--bin-dir", &bin_str, "--json"],
    );
    assert!(apply.status.success(), "{}", String::from_utf8_lossy(&apply.stderr));
    let apply_v: Value = serde_json::from_slice(&apply.stdout).unwrap();
    assert_eq!(apply_v["ok"], true);

    let root_meta = fs::symlink_metadata(&data_root).unwrap();
    assert!(!root_meta.file_type().is_symlink() && root_meta.is_dir());
    assert_eq!(root_meta.permissions().mode() & 0o777, 0o700);
    assert_eq!(
        fs::metadata(data_root.join("install_manifests"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(data_root.join("install_manifests/global.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&shared_parent).unwrap().permissions().mode() & 0o777,
        0o755
    );

    // Unsafe pre-existing private roots (0755, 0750, 0777) are refused without silent chmod/adoption.
    let bad_home = env._tmp.path().join("bad_home");
    let bad_bin = env._tmp.path().join("bad_bin");
    fs::create_dir_all(&bad_home).unwrap();
    fs::create_dir_all(&bad_bin).unwrap();
    let bad_bin_str = bad_bin.to_string_lossy().into_owned();
    for bad_mode in [0o755u32, 0o750u32, 0o777u32] {
        let unsafe_root = shared_parent.join(format!("unsafe_data_{bad_mode:03o}"));
        fs::create_dir_all(&unsafe_root).unwrap();
        fs::set_permissions(&unsafe_root, fs::Permissions::from_mode(bad_mode)).unwrap();
        let bad = run_with_umask_022(
            &bad_home,
            &unsafe_root,
            &["install", "--global", "--bin-dir", &bad_bin_str, "--json"],
        );
        assert_eq!(bad.status.code(), Some(12), "mode={bad_mode:03o}");
        let bad_err: Value = serde_json::from_slice(&bad.stderr).unwrap();
        assert_eq!(bad_err["error_code"], "UNSAFE_TARGET_PATH");
        assert_eq!(
            fs::metadata(&unsafe_root).unwrap().permissions().mode() & 0o777,
            bad_mode
        );
        assert!(!unsafe_root.join("install_manifests").exists());
    }
}

/// Identity-migration control: a legacy skill whose only indicator is the historical
/// `jev_client.py` script (no marker, no other scripts, no hooks) is still detected, and
/// installation refuses with zero mutations.
#[test]
fn p4_legacy_jev_client_py_only_is_detected_and_install_refuses() {
    let env = TestEnv::new();
    let leg_pkg = env.home.join(".agents/skills/jev");
    fs::create_dir_all(leg_pkg.join("scripts")).unwrap();
    fs::write(leg_pkg.join("scripts").join("jev_client.py"), "# legacy v1 client\n").unwrap();
    let blk = env.run(&["install", "--global", "--json"]);
    assert_eq!(blk.status.code(), Some(12), "{}", String::from_utf8_lossy(&blk.stderr));
    let err: Value = serde_json::from_slice(&blk.stderr).unwrap();
    assert_eq!(err["error_code"], "CONFLICTING_LEGACY_INSTALL");
    assert!(err.to_string().contains("jev_client.py"), "{err}");
    assert!(leg_pkg.join("scripts/jev_client.py").is_file());
    assert!(!env.home.join(".local/bin").join(expected_exe_name()).exists());
    assert!(!env.data.join("install_manifests/global.json").exists());
}
