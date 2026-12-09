use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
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
        self.run_with_extra_env(args, &[])
    }

    fn run_with_extra_env(&self, args: &[&str], extra: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(jev_bin());
        cmd.args(args)
            .env("HOME", &self.home)
            .env("JEV_CONFIG_DIR", &self.cfg)
            .env("JEV_DATA_DIR", &self.data)
            .env("JEV_CACHE_DIR", &self.cache)
            .env("PATH", self.path_without_python())
            .env_remove("JEV_BIN_DIR")
            .env_remove("JEV_GRAPHIFY_BACKUP_DIR")
            .env_remove("JEV_API_KEY_FILE")
            .env_remove("JEV_POLICY_FILE");
        for (k, v) in extra {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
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
fn p4_18_default_preserves_while_explicit_global_and_project_retire_with_backups() {
    let env = TestEnv::new();

    // Seed protected files & graphify-out
    fs::write(env.cfg.join("api_key"), "sk-or-v1-keep-secret").unwrap();
    fs::write(
        env.cfg.join("policy.json"),
        json!({"version":1,"default_unconfigured_repo":"offline","network_ceiling":"online","allow_repo_exceptions":true}).to_string(),
    )
    .unwrap();
    fs::write(env.data.join("state.sqlite"), b"state-sentinel").unwrap();
    fs::write(env.cache.join("cache.sqlite"), b"cache-sentinel").unwrap();
    fs::create_dir_all(env.cache.join("graphs")).unwrap();
    fs::write(env.cache.join("graphs/g1.csr"), b"csr-sentinel").unwrap();

    let home_gout = env.home.join("graphify-out");
    fs::create_dir_all(&home_gout).unwrap();
    fs::write(home_gout.join("graph.json"), b"{\"nodes\":42}\n").unwrap();

    // Global standalone Graphify fixtures
    let g_skill = env.home.join(".gemini/config/skills/graphify");
    fs::create_dir_all(&g_skill).unwrap();
    fs::write(
        g_skill.join("SKILL.md"),
        "# Standalone Graphify\nRun `graphify query` on `graphify-out/`.\n",
    )
    .unwrap();

    let claude_md = env.home.join(".claude/CLAUDE.md");
    fs::create_dir_all(claude_md.parent().unwrap()).unwrap();
    fs::write(
        &claude_md,
        "# User Header\nKeep me.\n\n## graphify\nAlways run graphify first.\n\n## Custom Section\nKeep me too.\n",
    )
    .unwrap();

    let claude_settings = env.home.join(".claude/settings.json");
    fs::write(
        &claude_settings,
        json!({
            "hooks": {
                "PreToolUse": [
                    {"matcher": "Bash", "hooks": [{"type": "command", "command": "graphify hook pre-tool"}]},
                    {"matcher": "Bash", "hooks": [{"type": "command", "command": "python3 /usr/local/bin/my_guard.py"}]}
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    let codex_toml = env.home.join(".codex/config.toml");
    fs::create_dir_all(codex_toml.parent().unwrap()).unwrap();
    fs::write(
        &codex_toml,
        "model = \"gpt-5\"\n\n[mcp_servers.graphify]\ncommand = \"uv\"\nargs = [\"run\", \"--with\", \"graphifyy\", \"-m\", \"graphify.serve\"]\n\n[mcp_servers.other]\ncommand = \"npx\"\n",
    )
    .unwrap();

    let mcp_cfg = env.home.join(".gemini/antigravity/mcp_config.json");
    fs::create_dir_all(mcp_cfg.parent().unwrap()).unwrap();
    fs::write(
        &mcp_cfg,
        json!({
            "mcpServers": {
                "figma": {"url": "https://mcp.figma.com/mcp"},
                "graphify": {"command": "uv", "args": ["run", "graphify.serve"]},
                "graphify-cctg": {"command": "uv", "args": ["run", "graphify.serve"]}
            }
        })
        .to_string(),
    )
    .unwrap();

    // Global MCP schema cache
    let mcp_cache_dir = env.home.join(".gemini/antigravity/mcp/graphify-cctg");
    fs::create_dir_all(&mcp_cache_dir).unwrap();
    fs::write(mcp_cache_dir.join("query_graph.json"), b"{}").unwrap();
    fs::write(mcp_cache_dir.join("god_nodes.json"), b"{}").unwrap();

    // Per-project mcpServers inside ~/.claude.json
    let claude_json = env.home.join(".claude.json");
    fs::write(
        &claude_json,
        json!({
            "projects": {
                "/tmp/p": {
                    "mcpServers": {
                        "graphify": {"command": "uv", "args": ["run", "-m", "graphify.serve"]},
                        "custom": {"command": "node", "args": ["app.js"]}
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let devin_cfg = env.home.join(".config/devin/config.json");
    fs::create_dir_all(devin_cfg.parent().unwrap()).unwrap();
    fs::write(
        &devin_cfg,
        json!({"version": 1, "permissions": {"allow": ["Exec(graphify)", "Exec(pytest)"]}})
            .to_string(),
    )
    .unwrap();

    // 1. Default global install (NO --retire-standalone-graphify) MUST preserve Graphify untouched!
    let def_out = env.run(&[
        "install",
        "--global",
        "--bin-dir",
        &env.bin.to_string_lossy(),
        "--json",
    ]);
    assert!(def_out.status.success(), "{}", String::from_utf8_lossy(&def_out.stderr));
    let def_json: Value = serde_json::from_slice(&def_out.stdout).unwrap();
    assert!(def_json.get("graphify_retirement").is_none());
    assert!(g_skill.join("SKILL.md").is_file());
    assert!(mcp_cfg.read_to_string_utf8().contains("graphify-cctg"));
    assert!(!fs::read_to_string(env.home.join(".gemini/config/GEMINI.md"))
        .unwrap()
        .contains("NEVER invoke standalone"));

    // 2. Explicit opt-in --retire-standalone-graphify retires Graphify cleanly with valid backups!
    let ret_out = env.run(&[
        "install",
        "--global",
        "--bin-dir",
        &env.bin.to_string_lossy(),
        "--retire-standalone-graphify",
        "--json",
    ]);
    assert!(ret_out.status.success(), "{}", String::from_utf8_lossy(&ret_out.stderr));
    let ret_json: Value = serde_json::from_slice(&ret_out.stdout).unwrap();
    assert_eq!(ret_json["binary_identity"], expected_identity());
    let bak_dir = PathBuf::from(
        ret_json["graphify_retirement"]["backup_dir"]
            .as_str()
            .unwrap(),
    );
    assert!(bak_dir.join("restore_manifest.json").is_file());
    assert!(bak_dir
        .join(".gemini__config__skills__graphify/SKILL.md")
        .is_file());

    assert!(!g_skill.exists());
    assert!(!mcp_cache_dir.exists());

    let updated_mcp: Value = serde_json::from_str(&fs::read_to_string(&mcp_cfg).unwrap()).unwrap();
    assert!(updated_mcp["mcpServers"].get("figma").is_some());
    assert!(updated_mcp["mcpServers"].get("graphify").is_none());
    assert!(updated_mcp["mcpServers"].get("graphify-cctg").is_none());

    let updated_claude_json: Value =
        serde_json::from_str(&fs::read_to_string(&claude_json).unwrap()).unwrap();
    assert!(updated_claude_json["projects"]["/tmp/p"]["mcpServers"]
        .get("graphify")
        .is_none());
    assert!(updated_claude_json["projects"]["/tmp/p"]["mcpServers"]
        .get("custom")
        .is_some());

    let updated_md = fs::read_to_string(&claude_md).unwrap();
    assert!(updated_md.contains("Keep me."));
    assert!(updated_md.contains("Keep me too."));
    assert!(!updated_md.contains("Always run graphify first."));
    assert!(updated_md.contains("NEVER invoke standalone"));
    assert!(updated_md.contains("SKIP"));
    assert!(updated_md.contains("EXPAND"));

    let updated_cset: Value =
        serde_json::from_str(&fs::read_to_string(&claude_settings).unwrap()).unwrap();
    let pre_cmds: Vec<&str> = updated_cset["hooks"]["PreToolUse"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|item| item["hooks"].as_array().unwrap())
        .filter_map(|h| h["command"].as_str())
        .collect();
    assert_eq!(pre_cmds, vec!["python3 /usr/local/bin/my_guard.py"]);

    let updated_toml = fs::read_to_string(&codex_toml).unwrap();
    assert!(!updated_toml.contains("[mcp_servers.graphify]"));
    assert!(updated_toml.contains("[mcp_servers.other]"));

    let updated_devin: Value =
        serde_json::from_str(&fs::read_to_string(&devin_cfg).unwrap()).unwrap();
    assert_eq!(updated_devin["permissions"]["allow"], json!(["Exec(pytest)"]));

    let gemini_md = fs::read_to_string(env.home.join(".gemini/config/GEMINI.md")).unwrap();
    assert!(gemini_md.contains("Standalone Graphify Retired"));
    assert!(gemini_md.contains("NEVER invoke standalone"));
    assert!(gemini_md.contains("SKIP"));

    // Protected data & graphify-out untouched
    assert_eq!(
        fs::read_to_string(home_gout.join("graph.json")).unwrap(),
        "{\"nodes\":42}\n"
    );
    assert_eq!(fs::read(env.data.join("state.sqlite")).unwrap(), b"state-sentinel");
    assert_eq!(fs::read(env.cache.join("cache.sqlite")).unwrap(), b"cache-sentinel");
    assert_eq!(
        fs::read(env.cache.join("graphs/g1.csr")).unwrap(),
        b"csr-sentinel"
    );

    // 3. Project mode: default leaves project Graphify untouched; --retire-standalone-graphify retires project artifacts
    let pdir = env._tmp.path().join("proj_graphify");
    let proj_skill = pdir.join(".agents/skills/graphify");
    let proj_rule = pdir.join(".agents/rules/graphify.md");
    let proj_custom = pdir.join(".agents/skills/custom");
    let proj_gout = pdir.join("graphify-out");
    fs::create_dir_all(&proj_skill).unwrap();
    fs::create_dir_all(proj_rule.parent().unwrap()).unwrap();
    fs::create_dir_all(&proj_custom).unwrap();
    fs::create_dir_all(&proj_gout).unwrap();
    fs::write(
        proj_skill.join("SKILL.md"),
        "# Project Graphify\nRun `graphify query` on `graphify-out/`.\n",
    )
    .unwrap();
    fs::write(&proj_rule, "# Old Rule\nUse `graphify-out/graph.json`.\n").unwrap();
    fs::write(proj_custom.join("SKILL.md"), "# Custom User Skill\n").unwrap();
    fs::write(proj_gout.join("graph.json"), b"{\"proj\":true}\n").unwrap();

    let p_def = env.run(&[
        "install",
        "--project",
        &pdir.to_string_lossy(),
        "--bin-dir",
        &env.bin.to_string_lossy(),
        "--json",
    ]);
    assert!(p_def.status.success());
    assert!(proj_skill.exists());
    assert!(proj_rule.is_file());

    let p_ret = env.run(&[
        "install",
        "--project",
        &pdir.to_string_lossy(),
        "--bin-dir",
        &env.bin.to_string_lossy(),
        "--retire-standalone-graphify",
        "--json",
    ]);
    assert!(p_ret.status.success(), "{}", String::from_utf8_lossy(&p_ret.stderr));
    assert!(!proj_skill.exists());
    assert!(!proj_rule.exists());
    assert!(proj_custom.join("SKILL.md").is_file());
    assert_eq!(
        fs::read_to_string(proj_gout.join("graph.json")).unwrap(),
        "{\"proj\":true}\n"
    );
    let proj_loc_rule = fs::read_to_string(pdir.join(".claude/rules/locate.md")).unwrap();
    assert!(proj_loc_rule.contains("NEVER invoke standalone"));
    assert!(proj_loc_rule.contains("SKIP"));
}

#[test]
fn p4_19_safe_retirement_preserves_custom_fences_h1_deny_and_restores_cleanly() {
    let env = TestEnv::new();

    let g_skill = env.home.join(".gemini/config/skills/graphify");
    fs::create_dir_all(&g_skill).unwrap();
    fs::write(g_skill.join(".graphify_version"), "0.9.112\n").unwrap();
    fs::write(
        g_skill.join("SKILL.md"),
        "# Graphify\nUse graphify query and graphify-out/\n",
    )
    .unwrap();

    // Unverified custom folder named `graphify` (no .graphify_version and no Graphify markers) MUST be preserved
    let custom_named_skill = env.home.join(".claude/skills/graphify");
    fs::create_dir_all(&custom_named_skill).unwrap();
    fs::write(
        custom_named_skill.join("SKILL.md"),
        "# Custom Graphing Tooling\nDraws charts locally.\n",
    )
    .unwrap();

    let devin_cfg = env.home.join(".config/devin/config.json");
    fs::create_dir_all(devin_cfg.parent().unwrap()).unwrap();
    fs::write(
        &devin_cfg,
        json!({
            "version": 1,
            "permissions": {
                "allow": ["Exec(graphify)", "Exec(cargo test)"],
                "deny": ["Exec(rm)"],
                "ask": ["Exec(git push)"]
            }
        })
        .to_string(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&devin_cfg, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Markdown with fenced examples, real <!-- graphify --> block, real ## graphify section, and # H1 heading
    let claude_md = env.home.join(".claude/CLAUDE.md");
    fs::create_dir_all(claude_md.parent().unwrap()).unwrap();
    fs::write(
        &claude_md,
        "# Notes\n\n\
        ```md\n\
        <!-- graphify -->\n\
        example only\n\
        <!-- /graphify -->\n\
        ```\n\n\
        ```md\n\
        ## graphify\n\
        fenced header example\n\
        ```\n\n\
        <!-- graphify -->\n\
        Remove this real block\n\
        <!-- /graphify -->\n\n\
        ## graphify\n\
        Use graphify query on graphify-out/.\n\n\
        # Unrelated heading\n\
        Preserve this rule.\n",
    )
    .unwrap();

    // Custom MCP & custom hook with `graphify` in name MUST be preserved; real graphify.serve MUST be retired
    let mcp_cfg = env.home.join(".gemini/antigravity/mcp_config.json");
    fs::create_dir_all(mcp_cfg.parent().unwrap()).unwrap();
    fs::write(
        &mcp_cfg,
        json!({
            "mcpServers": {
                "my-graphify-analytics": {"command": "custom-analytics", "args": ["--port", "9000"]},
                "graphify-cctg": {"command": "uv", "args": ["run", "--with", "graphifyy", "-m", "graphify.serve", "/tmp/g.json"]}
            }
        })
        .to_string(),
    )
    .unwrap();

    let codex_toml = env.home.join(".codex/config.toml");
    fs::create_dir_all(codex_toml.parent().unwrap()).unwrap();
    fs::write(
        &codex_toml,
        "# Top comment\n\
        [mcp_servers.my-graphify-analytics]\n\
        command = \"custom-graphify-analytics\"\n\
        args = [\"--port\", \"9000\"]\n\n\
        [mcp_servers.graphify-cctg]\n\
        command = \"uv\"\n\
        args = [\"run\", \"-m\", \"graphify.serve\"]\n",
    )
    .unwrap();

    let claude_settings = env.home.join(".claude/settings.json");
    fs::write(
        &claude_settings,
        json!({
            "hooks": {
                "PreToolUse": [
                    {"matcher": "Bash", "hooks": [{"type": "command", "command": "/usr/local/bin/custom-graphify-hook.sh"}]},
                    {"matcher": "Bash", "hooks": [{"type": "command", "command": "graphify hook"}]}
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    let bak_dir = env._tmp.path().join("bak_a04_06");
    let ret = env.run_with_extra_env(
        &[
            "install",
            "--global",
            "--bin-dir",
            &env.bin.to_string_lossy(),
            "--retire-standalone-graphify",
            "--json",
        ],
        &[("JEV_GRAPHIFY_BACKUP_DIR", &bak_dir.to_string_lossy())],
    );
    assert!(ret.status.success(), "{}", String::from_utf8_lossy(&ret.stderr));

    // Verify custom skill dir was conservatively preserved
    assert!(custom_named_skill.join("SKILL.md").is_file());
    assert!(!g_skill.exists());

    // Verify Devin deny/ask/allow & 0600 permissions preserved
    let d_after: Value = serde_json::from_str(&fs::read_to_string(&devin_cfg).unwrap()).unwrap();
    assert_eq!(d_after["permissions"]["allow"], json!(["Exec(cargo test)"]));
    assert_eq!(d_after["permissions"]["deny"], json!(["Exec(rm)"]));
    assert_eq!(d_after["permissions"]["ask"], json!(["Exec(git push)"]));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&devin_cfg).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // Verify Markdown fences, H1, and JEV rule block preserved while real blocks removed
    let c_after = fs::read_to_string(&claude_md).unwrap();
    assert!(c_after.contains("example only"));
    assert!(c_after.contains("fenced header example"));
    assert!(c_after.contains("# Unrelated heading\nPreserve this rule."));
    assert!(!c_after.contains("Remove this real block"));
    assert!(!c_after.contains("Use graphify query on graphify-out/."));

    // Verify custom JSON & TOML MCPs & custom hook preserved
    let m_after: Value = serde_json::from_str(&fs::read_to_string(&mcp_cfg).unwrap()).unwrap();
    assert!(m_after["mcpServers"].get("my-graphify-analytics").is_some());
    assert!(m_after["mcpServers"].get("graphify-cctg").is_none());

    let t_after = fs::read_to_string(&codex_toml).unwrap();
    assert!(t_after.contains("# Top comment"));
    assert!(t_after.contains("[mcp_servers.my-graphify-analytics]"));
    assert!(!t_after.contains("[mcp_servers.graphify-cctg]"));

    let cs_after: Value =
        serde_json::from_str(&fs::read_to_string(&claude_settings).unwrap()).unwrap();
    let cs_cmds: Vec<&str> = cs_after["hooks"]["PreToolUse"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|item| item["hooks"].as_array().unwrap())
        .filter_map(|h| h["command"].as_str())
        .collect();
    assert_eq!(cs_cmds, vec!["/usr/local/bin/custom-graphify-hook.sh"]);

    // Restore conflict check 1: Post-retire MCP edit MUST fail closed with zero modifications across all targets!
    let mut m_edited = m_after.clone();
    m_edited["mcpServers"]["new-mcp"] = json!({"command": "new-tool"});
    fs::write(&mcp_cfg, serde_json::to_string_pretty(&m_edited).unwrap() + "\n").unwrap();
    let r_conflict = env.run(&[
        "install",
        "--restore-standalone-graphify",
        &bak_dir.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(r_conflict.status.code(), Some(12));
    let cerr: Value = serde_json::from_slice(&r_conflict.stderr).unwrap();
    assert_eq!(cerr["error_code"], "RESTORE_CONFLICT");
    assert!(!g_skill.exists(), "partial restore must not happen on conflict");
    assert!(
        serde_json::from_str::<Value>(&fs::read_to_string(&mcp_cfg).unwrap()).unwrap()["mcpServers"]
            .get("new-mcp")
            .is_some()
    );

    // Revert MCP edit cleanly to exact post-retirement bytes, then test recreated skill dir conflict
    let m_after_exact = serde_json::to_string_pretty(&m_after).unwrap() + "\n";
    fs::write(&mcp_cfg, &m_after_exact).unwrap();

    // Restore conflict check 2: Recreated skill directory with user file MUST fail closed even with --force!
    fs::create_dir_all(&g_skill).unwrap();
    fs::write(g_skill.join("user_note.txt"), b"keep me").unwrap();
    let r_rec = env.run(&[
        "install",
        "--restore-standalone-graphify",
        &bak_dir.to_string_lossy(),
        "--force",
        "--json",
    ]);
    assert_eq!(r_rec.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&r_rec.stderr).unwrap()["error_code"],
        "RESTORE_CONFLICT"
    );
    assert!(g_skill.join("user_note.txt").is_file());

    // Remove recreated dir -> clean restore succeeds!
    fs::remove_dir_all(&g_skill).unwrap();
    let r_ok = env.run(&[
        "install",
        "--restore-standalone-graphify",
        &bak_dir.to_string_lossy(),
        "--json",
    ]);
    assert!(r_ok.status.success(), "{}", String::from_utf8_lossy(&r_ok.stderr));

    // Verify skills, TOML, MCP, MD sections, Devin 0600 perms, AND non-prohibiting native routing variant restored!
    assert!(g_skill.join("SKILL.md").is_file());
    assert!(g_skill.join(".graphify_version").is_file());
    assert!(fs::read_to_string(&codex_toml)
        .unwrap()
        .contains("[mcp_servers.graphify-cctg]"));
    let m_restored: Value = serde_json::from_str(&fs::read_to_string(&mcp_cfg).unwrap()).unwrap();
    assert!(m_restored["mcpServers"].get("graphify-cctg").is_some());
    assert!(m_restored["mcpServers"].get("my-graphify-analytics").is_some());

    let gem_after = fs::read_to_string(env.home.join(".gemini/config/GEMINI.md")).unwrap();
    assert!(!gem_after.contains("NEVER invoke standalone"));
    assert!(gem_after.contains("SKIP"));
    assert!(gem_after.contains("LOCATE"));
    assert!(gem_after.contains("EXPAND"));

    let claude_after = fs::read_to_string(&claude_md).unwrap();
    assert!(!claude_after.contains("NEVER invoke standalone"));
    assert!(claude_after.contains("Remove this real block"));
    assert!(claude_after.contains("# Unrelated heading\nPreserve this rule."));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&devin_cfg).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // Subsequent JEV uninstall MUST still remove JEV rule block & JEV hooks cleanly while keeping restored Graphify!
    let un = env.run(&["uninstall", "--global", "--json"]);
    assert!(un.status.success(), "{}", String::from_utf8_lossy(&un.stderr));
    let claude_un = fs::read_to_string(&claude_md).unwrap();
    assert!(!claude_un.contains("<!-- jev-locate-routing:start -->"));
    assert!(claude_un.contains("Remove this real block"));
    assert!(claude_un.contains("# Unrelated heading\nPreserve this rule."));
    assert!(g_skill.join("SKILL.md").is_file());
}

#[test]
fn p4_27_legacy_backup_unverified_and_force_safety_boundaries() {
    let env = TestEnv::new();

    let mcp_cfg = env.home.join(".gemini/antigravity/mcp_config.json");
    fs::create_dir_all(mcp_cfg.parent().unwrap()).unwrap();
    let custom_json = json!({"mcpServers": {"custom": {"command": "node"}}}).to_string();
    fs::write(&mcp_cfg, &custom_json).unwrap();

    let bak = env._tmp.path().join("legacy_bak_27");
    fs::create_dir_all(&bak).unwrap();
    fs::write(
        bak.join("mcp.json"),
        json!({"mcpServers": {"graphify": {"command": "uv"}}}).to_string(),
    )
    .unwrap();
    fs::write(
        bak.join("restore_manifest.json"),
        json!({
            "scope": "global",
            "restores": [
                {"kind": "copy", "backup": "mcp.json", "original": mcp_cfg}
            ]
        })
        .to_string(),
    )
    .unwrap();

    // Without --force -> fails closed with LEGACY_BACKUP_UNVERIFIED and leaves custom intact
    let blk = env.run(&[
        "install",
        "--restore-standalone-graphify",
        &bak.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(blk.status.code(), Some(12));
    let blk_err: Value = serde_json::from_slice(&blk.stderr).unwrap();
    assert_eq!(blk_err["error_code"], "LEGACY_BACKUP_UNVERIFIED");
    assert!(blk_err["message"]
        .as_str()
        .unwrap()
        .contains("LEGACY_BACKUP_UNVERIFIED"));
    assert_eq!(fs::read_to_string(&mcp_cfg).unwrap(), custom_json);

    // --force without --restore-standalone-graphify MUST be rejected cleanly
    let bad_force = env.run(&[
        "install",
        "--global",
        "--bin-dir",
        &env.bin.to_string_lossy(),
        "--force",
        "--json",
    ]);
    assert_eq!(bad_force.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&bad_force.stderr).unwrap()["error_code"],
        "INVALID_FLAG_COMBINATION"
    );

    // Authorized --force on legacy #27 restores mcp.json AND creates private pre-overwrite backup
    let ok = env.run(&[
        "install",
        "--restore-standalone-graphify",
        &bak.to_string_lossy(),
        "--force",
        "--json",
    ]);
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    let ok_json: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert!(!ok_json["backups"].as_array().unwrap().is_empty());
    let restored_mcp: Value =
        serde_json::from_str(&fs::read_to_string(&mcp_cfg).unwrap()).unwrap();
    assert!(restored_mcp["mcpServers"].get("graphify").is_some());

    // --force CANNOT bypass backup integrity, traversal, protected paths, or non-allowlisted paths!
    // 1) Protected destination (api_key)
    let api_key = env.cfg.join("api_key");
    fs::write(&api_key, "real-key").unwrap();
    let prot_bak = env._tmp.path().join("prot_bak");
    fs::create_dir_all(&prot_bak).unwrap();
    fs::write(prot_bak.join("x.bak"), b"clobber").unwrap();
    fs::write(
        prot_bak.join("restore_manifest.json"),
        json!({
            "scope": "global",
            "restores": [{"kind": "copy", "backup": "x.bak", "original": api_key}]
        })
        .to_string(),
    )
    .unwrap();
    let r_prot = env.run(&[
        "install",
        "--restore-standalone-graphify",
        &prot_bak.to_string_lossy(),
        "--force",
        "--json",
    ]);
    assert_eq!(r_prot.status.code(), Some(12));
    assert_eq!(fs::read_to_string(&api_key).unwrap(), "real-key");

    // 2) Traversal in backup field
    let trav_bak = env._tmp.path().join("trav_bak");
    fs::create_dir_all(&trav_bak).unwrap();
    fs::write(
        trav_bak.join("restore_manifest.json"),
        json!({
            "scope": "global",
            "restores": [{"kind": "copy", "backup": "../outside.bak", "original": mcp_cfg}]
        })
        .to_string(),
    )
    .unwrap();
    let r_trav = env.run(&[
        "install",
        "--restore-standalone-graphify",
        &trav_bak.to_string_lossy(),
        "--force",
        "--json",
    ]);
    assert_eq!(r_trav.status.code(), Some(12));

    // 3) Non-allowlisted target (.bashrc)
    let bashrc = env.home.join(".bashrc");
    fs::write(&bashrc, "# keep\n").unwrap();
    let non_al = env._tmp.path().join("non_allow_bak");
    fs::create_dir_all(&non_al).unwrap();
    fs::write(non_al.join("b.bak"), b"pwn").unwrap();
    fs::write(
        non_al.join("restore_manifest.json"),
        json!({
            "scope": "global",
            "restores": [{"kind": "copy", "backup": "b.bak", "original": bashrc}]
        })
        .to_string(),
    )
    .unwrap();
    let r_nal = env.run(&[
        "install",
        "--restore-standalone-graphify",
        &non_al.to_string_lossy(),
        "--force",
        "--json",
    ]);
    assert_eq!(r_nal.status.code(), Some(12));
    assert_eq!(fs::read_to_string(&bashrc).unwrap(), "# keep\n");

    // 4) Tampered backup hash (`BACKUP_CORRUPTED`) blocked even with --force
    let corrupt_bak = env._tmp.path().join("corrupt_bak");
    fs::create_dir_all(&corrupt_bak).unwrap();
    fs::write(corrupt_bak.join("m.bak"), b"{}").unwrap();
    fs::write(
        corrupt_bak.join("restore_manifest.json"),
        json!({
            "version": 1,
            "scope": "global",
            "target_root": env.home,
            "restores": [{
                "kind": "copy",
                "backup": "m.bak",
                "original": mcp_cfg,
                "original_sha256": "0".repeat(64),
                "post_retire_sha256": "1".repeat(64)
            }]
        })
        .to_string(),
    )
    .unwrap();
    let r_corrupt = env.run(&[
        "install",
        "--restore-standalone-graphify",
        &corrupt_bak.to_string_lossy(),
        "--force",
        "--json",
    ]);
    assert_eq!(r_corrupt.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&r_corrupt.stderr).unwrap()["error_code"],
        "BACKUP_CORRUPTED"
    );
}

#[test]
fn p4_i2_dry_run_flags_malformed_and_backup_failure_before_mutation() {
    let env = TestEnv::new();

    // Seed Graphify artifact so dry-run & backup failure paths are actively exercised
    let g_skill = env.home.join(".gemini/config/skills/graphify");
    fs::create_dir_all(&g_skill).unwrap();
    fs::write(g_skill.join(".graphify_version"), "0.9.112\n").unwrap();
    fs::write(g_skill.join("SKILL.md"), "# Graphify\n").unwrap();

    let pre_home = dir_snapshot(&env.home);
    let pre_data = dir_snapshot(&env.data);

    // 1. Incompatible flag combinations fail before mutation
    for bad_args in [
        vec![
            "install",
            "--global",
            "--retire-standalone-graphify",
            "--restore-standalone-graphify",
            "/tmp/x",
            "--json",
        ],
        vec![
            "install",
            "--global",
            "--restore-standalone-graphify",
            "/tmp/x",
            "--json",
        ],
        vec![
            "install",
            "--project",
            ".",
            "--restore-standalone-graphify",
            "/tmp/x",
            "--json",
        ],
        vec![
            "install",
            "--restore-standalone-graphify",
            "/tmp/x",
            "--bin-dir",
            "/tmp/b",
            "--json",
        ],
        vec![
            "install",
            "--restore-standalone-graphify",
            "/tmp/x",
            "--no-copy-bin",
            "--json",
        ],
    ] {
        let out = env.run(&bad_args);
        assert_eq!(out.status.code(), Some(12));
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stderr).unwrap()["error_code"],
            "INVALID_FLAG_COMBINATION"
        );
    }

    // 2. --dry-run on --retire-standalone-graphify makes zero mutations
    let dry = env.run(&[
        "install",
        "--global",
        "--bin-dir",
        &env.bin.to_string_lossy(),
        "--retire-standalone-graphify",
        "--dry-run",
        "--json",
    ]);
    assert!(dry.status.success());
    let dry_json: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["graphify_retirement"]["retired_count"], 1);
    assert_eq!(dir_snapshot(&env.home), pre_home);
    assert_eq!(dir_snapshot(&env.data), pre_data);

    // 3. Backup failure BEFORE mutation (obstructed JEV_GRAPHIFY_BACKUP_DIR regular file) -> zero mutations!
    let blocker = env._tmp.path().join("backup_file_blocker");
    fs::write(&blocker, b"not-a-dir").unwrap();
    let bak_fail = env.run_with_extra_env(
        &[
            "install",
            "--global",
            "--bin-dir",
            &env.bin.to_string_lossy(),
            "--retire-standalone-graphify",
            "--json",
        ],
        &[("JEV_GRAPHIFY_BACKUP_DIR", &blocker.to_string_lossy())],
    );
    assert_eq!(bak_fail.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&bak_fail.stderr).unwrap()["error_code"],
        "BACKUP_FAILED"
    );
    assert_eq!(dir_snapshot(&env.home), pre_home);
    assert_eq!(dir_snapshot(&env.data), pre_data);

    // 4. Malformed host JSON (duplicate keys) aborts preflight before any mutation
    let mcp_cfg = env.home.join(".gemini/antigravity/mcp_config.json");
    fs::create_dir_all(mcp_cfg.parent().unwrap()).unwrap();
    fs::write(
        &mcp_cfg,
        "{\"mcpServers\":{\"a\":{\"command\":\"x\"},\"a\":{\"command\":\"y\"}}}\n",
    )
    .unwrap();
    let dup_fail = env.run(&[
        "install",
        "--global",
        "--bin-dir",
        &env.bin.to_string_lossy(),
        "--retire-standalone-graphify",
        "--json",
    ]);
    assert_eq!(dup_fail.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&dup_fail.stderr).unwrap()["error_code"],
        "AMBIGUOUS_HOST_CONFIG"
    );
    assert!(g_skill.join("SKILL.md").is_file());
    assert!(env.data.join("install_manifests").read_dir().is_err());

    // Remove malformed mcp_config.json -> real retire succeeds -> dry-run restore passes immutably
    fs::remove_file(&mcp_cfg).unwrap();
    let real_bak = env._tmp.path().join("real_bak_dry");
    let ret_ok = env.run_with_extra_env(
        &[
            "install",
            "--global",
            "--bin-dir",
            &env.bin.to_string_lossy(),
            "--retire-standalone-graphify",
            "--json",
        ],
        &[("JEV_GRAPHIFY_BACKUP_DIR", &real_bak.to_string_lossy())],
    );
    assert!(ret_ok.status.success());

    let post_ret_home = dir_snapshot(&env.home);
    let r_dry = env.run(&[
        "install",
        "--restore-standalone-graphify",
        &real_bak.to_string_lossy(),
        "--dry-run",
        "--json",
    ]);
    assert!(r_dry.status.success());
    let r_dry_json: Value = serde_json::from_slice(&r_dry.stdout).unwrap();
    assert_eq!(r_dry_json["dry_run"], true);
    assert_eq!(r_dry_json["restored_count"], 1);
    assert_eq!(dir_snapshot(&env.home), post_ret_home);

    // Conflict during --dry-run restore MUST STILL fail closed without mutation
    fs::create_dir_all(&g_skill).unwrap();
    fs::write(g_skill.join("conflict.txt"), b"keep").unwrap();
    let r_dry_conflict = env.run(&[
        "install",
        "--restore-standalone-graphify",
        &real_bak.to_string_lossy(),
        "--dry-run",
        "--json",
    ]);
    assert_eq!(r_dry_conflict.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&r_dry_conflict.stderr).unwrap()["error_code"],
        "RESTORE_CONFLICT"
    );
    assert!(g_skill.join("conflict.txt").is_file());
    fs::remove_dir_all(&g_skill).unwrap();
    fs::remove_dir_all(&real_bak).unwrap();

    // 5. Project restore + Unix symlink retirement/restoration parity
    let proj = env._tmp.path().join("proj_restore");
    let ext_skill_src = env._tmp.path().join("ext_graphify_pkg");
    fs::create_dir_all(&ext_skill_src).unwrap();
    fs::write(ext_skill_src.join(".graphify_version"), "0.9.112\n").unwrap();
    fs::write(ext_skill_src.join("SKILL.md"), "# Ext Graphify\n").unwrap();

    let proj_rules_dir = proj.join(".agents/rules");
    fs::create_dir_all(&proj_rules_dir).unwrap();
    fs::write(
        proj_rules_dir.join("graphify.md"),
        "Use `graphify query` when needed.\n",
    )
    .unwrap();
    let proj_skills_dir = proj.join(".codex/skills");
    fs::create_dir_all(&proj_skills_dir).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&ext_skill_src, proj_skills_dir.join("graphify")).unwrap();

    let p_bak = env._tmp.path().join("proj_bak");
    let p_ret = env.run_with_extra_env(
        &[
            "install",
            "--project",
            &proj.to_string_lossy(),
            "--bin-dir",
            &env.bin.to_string_lossy(),
            "--retire-standalone-graphify",
            "--json",
        ],
        &[("JEV_GRAPHIFY_BACKUP_DIR", &p_bak.to_string_lossy())],
    );
    assert!(p_ret.status.success(), "{}", String::from_utf8_lossy(&p_ret.stderr));
    assert!(!proj_rules_dir.join("graphify.md").exists());
    assert!(ext_skill_src.join("SKILL.md").is_file(), "external symlink target stays intact");
    assert!(proj.join(".claude/rules/locate.md").read_to_string_utf8().contains("NEVER invoke standalone"));

    let p_res = env.run(&[
        "install",
        "--restore-standalone-graphify",
        &p_bak.to_string_lossy(),
        "--json",
    ]);
    assert!(p_res.status.success(), "{}", String::from_utf8_lossy(&p_res.stderr));
    assert!(proj_rules_dir.join("graphify.md").is_file());
    #[cfg(unix)]
    assert!(fs::symlink_metadata(proj_skills_dir.join("graphify"))
        .unwrap()
        .file_type()
        .is_symlink());
    let proj_rule_restored = fs::read_to_string(proj.join(".claude/rules/locate.md")).unwrap();
    assert!(!proj_rule_restored.contains("NEVER invoke standalone"));
    assert!(proj_rule_restored.contains("SKIP"));

    let p_un = env.run(&["uninstall", "--project", &proj.to_string_lossy(), "--json"]);
    assert!(p_un.status.success(), "{}", String::from_utf8_lossy(&p_un.stderr));
    assert!(!proj.join(".claude/rules/locate.md").exists());
    assert!(proj_rules_dir.join("graphify.md").is_file());
}

#[test]
fn p4_i2_r01_existing_or_overlapping_backup_dir_fails_without_touching_files() {
    let env = TestEnv::new();

    let g_skill = env.home.join(".gemini/config/skills/graphify");
    fs::create_dir_all(&g_skill).unwrap();
    fs::write(g_skill.join(".graphify_version"), "0.9.112\n").unwrap();
    fs::write(g_skill.join("SKILL.md"), "# Graphify\nRun `graphify query` on `graphify-out/`\n")
        .unwrap();

    // Pre-existing non-empty user backup dir with 0o755 must NEVER be overwritten, chmodded, or deleted.
    let existing_bak = env._tmp.path().join("existing_user_bak");
    fs::create_dir_all(&existing_bak).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&existing_bak, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(existing_bak.join("important.txt"), b"keep-safe").unwrap();

    let pre_home = dir_snapshot(&env.home);
    let pre_data = dir_snapshot(&env.data);

    let out = env.run_with_extra_env(
        &[
            "install",
            "--global",
            "--bin-dir",
            &env.bin.to_string_lossy(),
            "--retire-standalone-graphify",
            "--json",
        ],
        &[("JEV_GRAPHIFY_BACKUP_DIR", &existing_bak.to_string_lossy())],
    );
    assert_eq!(out.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stderr).unwrap()["error_code"],
        "BACKUP_FAILED"
    );
    assert_eq!(fs::read(existing_bak.join("important.txt")).unwrap(), b"keep-safe");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&existing_bak).unwrap().permissions().mode() & 0o777, 0o755);
    }
    assert_eq!(dir_snapshot(&env.home), pre_home);
    assert_eq!(dir_snapshot(&env.data), pre_data);

    // Overlapping host tree, binary target path, custom --bin-dir root, data_dir, and graphify-out must all fail before mutation.
    let fresh_bin = env._tmp.path().join("fresh_bin_dir");
    for (bin_arg, overlap) in [
        (env.bin.as_path(), env.home.join(".claude/nested_bak")),
        (env.bin.as_path(), env.bin.join(expected_identity())),
        (fresh_bin.as_path(), fresh_bin.clone()),
        (env.bin.as_path(), env.data.join("custom_bak")),
        (env.bin.as_path(), env.home.join("graphify-out/bak")),
    ] {
        let ov_out = env.run_with_extra_env(
            &[
                "install",
                "--global",
                "--bin-dir",
                &bin_arg.to_string_lossy(),
                "--retire-standalone-graphify",
                "--json",
            ],
            &[("JEV_GRAPHIFY_BACKUP_DIR", &overlap.to_string_lossy())],
        );
        assert_eq!(ov_out.status.code(), Some(12), "overlap {} should fail", overlap.display());
        assert_eq!(
            serde_json::from_slice::<Value>(&ov_out.stderr).unwrap()["error_code"],
            "BACKUP_FAILED"
        );
        assert_eq!(dir_snapshot(&env.home), pre_home);
        assert_eq!(dir_snapshot(&env.data), pre_data);
        assert!(!fresh_bin.exists());
    }
}

#[test]
fn p4_i2_r03_empty_subdirs_modes_and_unix_backslash_or_corrupt_inventory() {
    let env = TestEnv::new();
    let skill = env.home.join(".claude/skills/graphify");
    let empty_sub = skill.join("empty_tools");
    fs::create_dir_all(&empty_sub).unwrap();
    fs::write(skill.join(".graphify_version"), "0.9.112\n").unwrap();
    fs::write(skill.join("SKILL.md"), "# Graphify\n").unwrap();
    let script = skill.join("run.sh");
    fs::write(&script, "#!/bin/sh\necho ok\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&empty_sub, fs::Permissions::from_mode(0o750)).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Fresh backup dir retires cleanly, recording empty_tools dir & modes in restore_manifest.json.
    let bak1 = env._tmp.path().join("bak_dir_integrity");
    let ret = env.run_with_extra_env(
        &[
            "install",
            "--global",
            "--bin-dir",
            &env.bin.to_string_lossy(),
            "--retire-standalone-graphify",
            "--json",
        ],
        &[("JEV_GRAPHIFY_BACKUP_DIR", &bak1.to_string_lossy())],
    );
    assert!(ret.status.success(), "{}", String::from_utf8_lossy(&ret.stderr));
    assert!(!skill.exists());
    assert!(bak1.join(".claude__skills__graphify/empty_tools").is_dir());

    let mf: Value =
        serde_json::from_str(&fs::read_to_string(bak1.join("restore_manifest.json")).unwrap())
            .unwrap();
    let dir_entry = mf["restores"].as_array().unwrap()[0].clone();
    assert!(dir_entry["original_dirs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["rel_path"] == "empty_tools" && d["mode"] == 0o750));

    // Unmanifested extra file placed inside backup archive fails closed with BACKUP_CORRUPTED (bijection).
    let rogue = bak1.join(".claude__skills__graphify/rogue.txt");
    fs::write(&rogue, b"tampered").unwrap();
    let bad_res = env.run(&[
        "install",
        "--restore-standalone-graphify",
        &bak1.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(bad_res.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&bad_res.stderr).unwrap()["error_code"],
        "BACKUP_CORRUPTED"
    );
    assert!(!skill.exists());
    fs::remove_file(&rogue).unwrap();

    // Clean restore recreates empty_tools dir and exact modes.
    let ok_res = env.run(&[
        "install",
        "--restore-standalone-graphify",
        &bak1.to_string_lossy(),
        "--json",
    ]);
    assert!(ok_res.status.success(), "{}", String::from_utf8_lossy(&ok_res.stderr));
    assert!(empty_sub.is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&empty_sub).unwrap().permissions().mode() & 0o777, 0o750);
        assert_eq!(fs::metadata(&script).unwrap().permissions().mode() & 0o777, 0o755);
    }

    // Literal backslash in filename inside Unix skill dir fails closed cleanly before deleting anything.
    fs::write(skill.join("bad\\file.txt"), b"x").unwrap();
    let bak2 = env._tmp.path().join("bak_backslash_fail");
    let bs_ret = env.run_with_extra_env(
        &[
            "install",
            "--global",
            "--bin-dir",
            &env.bin.to_string_lossy(),
            "--retire-standalone-graphify",
            "--json",
        ],
        &[("JEV_GRAPHIFY_BACKUP_DIR", &bak2.to_string_lossy())],
    );
    assert_eq!(bs_ret.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<Value>(&bs_ret.stderr).unwrap()["error_code"],
        "UNSAFE_TARGET_PATH"
    );
    assert!(!bak2.exists());
    assert!(skill.join("bad\\file.txt").is_file());
}

#[test]
fn p4_i2_r04_structural_mcp_command_toml_md_guards_and_rule_sync_safety() {
    let env = TestEnv::new();

    // 1. False-positive MCP entries (--note "graphify.serve", --comment "graphifyy", custom wrapper) vs real Graphify
    let mcp_cfg = env.home.join(".gemini/antigravity/mcp_config.json");
    fs::create_dir_all(mcp_cfg.parent().unwrap()).unwrap();
    fs::write(
        &mcp_cfg,
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "false-note": {"command": "echo", "args": ["--note", "graphify.serve"]},
                "false-comment": {"command": "uv", "args": ["run", "--comment", "graphifyy", "mytool"]},
                "custom-graphify-helper": {"command": "node", "args": ["helper.js"]},
                "real-graphify": {"command": "uv", "args": ["run", "-m", "graphify.serve"]}
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // 2. False-positive hooks (grep graphify, echo "graphify.serve") vs real graphify hook
    let claude_cfg = env.home.join(".claude/settings.json");
    fs::create_dir_all(claude_cfg.parent().unwrap()).unwrap();
    fs::write(
        &claude_cfg,
        serde_json::to_string_pretty(&json!({
            "hooks": {
                "PreToolUse": [
                    {"matcher": "Bash", "hooks": [{"type": "command", "command": "grep graphify README.md"}]},
                    {"matcher": "Bash", "hooks": [{"type": "command", "command": "echo \"graphify.serve\""}]},
                    {"matcher": "Bash", "hooks": [{"type": "command", "command": "graphify hook pre-tool"}]}
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // 3. TOML multiline string mentioning [mcp_servers.graphify] + valid [mcp_servers.other] must stay untouched!
    let codex_toml = env.home.join(".codex/config.toml");
    fs::create_dir_all(codex_toml.parent().unwrap()).unwrap();
    let orig_toml = "notes = \"\"\"\n[mcp_servers.graphify]\ncommand = \"uv\"\n\"\"\"\n\n[mcp_servers.other]\ncommand = \"npx\"\n";
    fs::write(&codex_toml, orig_toml).unwrap();

    // 4. Unmodified MD with trailing whitespace/blank lines must remain untouched byte-for-byte!
    let gem_md = env.home.join(".gemini/GEMINI.md");
    fs::create_dir_all(gem_md.parent().unwrap()).unwrap();
    let orig_gem_md = "# Clean Notes\n\nNo graphify marker here.\n\n\n";
    fs::write(&gem_md, orig_gem_md).unwrap();

    // 5. Ambiguous Markdown (nested <!-- graphify -->) must be preserved untouched & reported in skipped!
    let agents_md = env.home.join(".codex/AGENTS.md");
    fs::create_dir_all(agents_md.parent().unwrap()).unwrap();
    let orig_agents_md = "# Header\n<!-- graphify -->\n<!-- graphify -->\nnested\n<!-- /graphify -->\n";
    fs::write(&agents_md, orig_agents_md).unwrap();

    // 6. Real Graphify rule file so restore & rule sync run end-to-end
    let g_rule = env.home.join(".claude/rules/graphify.md");
    fs::create_dir_all(g_rule.parent().unwrap()).unwrap();
    fs::write(&g_rule, "# Rule\nRun `graphify query` on `graphify-out/`\n").unwrap();

    let bak = env._tmp.path().join("bak_r04");
    let ret = env.run_with_extra_env(
        &[
            "install",
            "--global",
            "--bin-dir",
            &env.bin.to_string_lossy(),
            "--retire-standalone-graphify",
            "--json",
        ],
        &[("JEV_GRAPHIFY_BACKUP_DIR", &bak.to_string_lossy())],
    );
    assert!(ret.status.success(), "{}", String::from_utf8_lossy(&ret.stderr));
    let ret_json: Value = serde_json::from_slice(&ret.stdout).unwrap();
    assert!(ret_json["graphify_retirement"]["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["reason"].as_str().unwrap_or("").starts_with("ambiguous_markdown_preserved")));

    let m_after: Value = serde_json::from_str(&fs::read_to_string(&mcp_cfg).unwrap()).unwrap();
    assert!(m_after["mcpServers"].get("false-note").is_some());
    assert!(m_after["mcpServers"].get("false-comment").is_some());
    assert!(m_after["mcpServers"].get("custom-graphify-helper").is_some());
    assert!(m_after["mcpServers"].get("real-graphify").is_none());

    let c_after: Value = serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
    let cmds: Vec<&str> = c_after["hooks"]["PreToolUse"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["hooks"][0]["command"].as_str().unwrap())
        .collect();
    assert_eq!(cmds, vec!["grep graphify README.md", "echo \"graphify.serve\""]);

    assert_eq!(fs::read_to_string(&codex_toml).unwrap(), orig_toml);
    assert_eq!(fs::read_to_string(&gem_md).unwrap(), orig_gem_md);
    assert!(fs::read_to_string(&agents_md).unwrap().starts_with(orig_agents_md));

    // User modifies JEV rule block in ~/.claude/CLAUDE.md -> restore MUST NOT overwrite user edit!
    let claude_md = env.home.join(".claude/CLAUDE.md");
    let user_modified = fs::read_to_string(&claude_md)
        .unwrap()
        .replace("<!-- jev-locate-routing:start -->", "<!-- jev-locate-routing:start -->\n# User Custom");
    fs::write(&claude_md, &user_modified).unwrap();

    let res = env.run(&[
        "install",
        "--restore-standalone-graphify",
        &bak.to_string_lossy(),
        "--json",
    ]);
    assert!(res.status.success(), "{}", String::from_utf8_lossy(&res.stderr));
    let res_json: Value = serde_json::from_slice(&res.stdout).unwrap();
    let synced = res_json["rule_syncs_updated"].as_array().unwrap();
    assert!(!synced.iter().any(|v| v.as_str().unwrap().contains("CLAUDE.md")));
    assert_eq!(fs::read_to_string(&claude_md).unwrap(), user_modified);
}

trait ReadUtf8Ext {
    fn read_to_string_utf8(&self) -> String;
}

impl ReadUtf8Ext for Path {
    fn read_to_string_utf8(&self) -> String {
        fs::read_to_string(self).unwrap()
    }
}
