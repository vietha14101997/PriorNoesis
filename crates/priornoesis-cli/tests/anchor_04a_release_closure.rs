use priornoesis_storage::{LockWaitBudget, StorageManager};
use rusqlite::params;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::TempDir;

struct IsoEnv {
    home: PathBuf,
    cfg: PathBuf,
    data: PathBuf,
    cache: PathBuf,
    bin_dir: PathBuf,
}

fn setup_iso(tmp: &TempDir) -> IsoEnv {
    let home = tmp.path().join("home");
    let cfg = tmp.path().join("cfg");
    let data = tmp.path().join("data");
    let cache = tmp.path().join("cache");
    let bin_dir = tmp.path().join("bin");
    for d in [&home, &cfg, &data, &cache, &bin_dir] {
        fs::create_dir_all(d).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for d in [&cfg, &data, &cache, &bin_dir] {
            fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    IsoEnv {
        home,
        cfg,
        data,
        cache,
        bin_dir,
    }
}

fn clean_bin_cmd(bin: &Path, iso: &IsoEnv) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin:/opt/homebrew/bin")
        .env("LC_ALL", "C")
        .env("HOME", &iso.home)
        .env("XDG_CONFIG_HOME", &iso.cfg)
        .env("XDG_DATA_HOME", &iso.data)
        .env("XDG_CACHE_HOME", &iso.cache)
        .env("JEV_CONFIG_DIR", &iso.cfg)
        .env("JEV_DATA_DIR", &iso.data)
        .env("JEV_CACHE_DIR", &iso.cache)
        .env("JEV_OFFLINE", "1");
    cmd
}

fn init_git_repo(dir: &Path, files: &[(&str, &str)]) {
    fs::create_dir_all(dir).unwrap();
    for args in [
        vec!["-C", &dir.to_string_lossy(), "init", "-b", "main"],
        vec!["-C", &dir.to_string_lossy(), "config", "user.email", "t@e.com"],
        vec!["-C", &dir.to_string_lossy(), "config", "user.name", "Tester"],
    ] {
        let out = Command::new("git").args(&args).output().unwrap();
        assert!(out.status.success(), "git {args:?} failed");
    }
    for (rel, body) in files {
        let target = dir.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(target, body).unwrap();
    }
    for args in [
        vec!["-C", &dir.to_string_lossy(), "add", "."],
        vec!["-C", &dir.to_string_lossy(), "commit", "-m", "init"],
    ] {
        let out = Command::new("git").args(&args).output().unwrap();
        assert!(out.status.success(), "git {args:?} failed");
    }
}

fn run_hook_cmd(bin: &Path, platform: &str, cwd: &Path, iso: &IsoEnv, payload: &Value) -> Value {
    let mut child = clean_bin_cmd(bin, iso)
        .current_dir(cwd)
        .args(["--offline", "hook", "--platform", platform])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(payload.to_string().as_bytes()).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "hook stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn assert_common_r1_clauses(txt: &str, label: &str) {
    for required in [
        "CODEX_THREAD_ID",
        "CLAUDE_CODE_SESSION_ID",
        "ANTIGRAVITY_CONVERSATION_ID",
        "DEVIN_SESSION_ID",
        "transcript",
    ] {
        assert!(txt.contains(required), "{label} missing '{required}'");
    }
    assert!(
        !txt.contains("explicit CLI commands outside hooks pass `--session <ID>` (or `JEV_SESSION_ID`)"),
        "{label} still contains stale manual --session guidance"
    );
    assert!(
        !txt.contains("at phase transitions, after commits, or when `[Anchor Meter]` fires"),
        "{label} still contains stale automatic save-on-pressure rule"
    );
    let lower = txt.to_ascii_lowercase();
    assert!(
        lower.contains("pressure") && lower.contains("not checkpoint value"),
        "{label} must state pressure alone is not checkpoint value"
    );
    assert!(
        lower.contains("never") && lower.contains("resurrect"),
        "{label} must forbid resurrecting completed tasks"
    );
    assert!(
        txt.contains("GO") && lower.contains("fresh authority"),
        "{label} must state historical GO/instructions grant no fresh authority"
    );
}

#[test]
fn r1_shipped_anchor_skill_and_installed_instructions_match_native_binding_and_selective_policy() {
    let tmp = TempDir::new().unwrap();
    let iso = setup_iso(&tmp);
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_priornoesis"));
    let staged_name = if cfg!(feature = "online") {
        "priornoesis"
    } else {
        "priornoesis-offline"
    };
    let staged_bin = iso.bin_dir.join(staged_name);
    fs::copy(&bin, &staged_bin).unwrap();

    let proj = tmp.path().join("proj");
    init_git_repo(&proj, &[("src/lib.rs", "pub fn ok() {}\n")]);

    let inst = clean_bin_cmd(&staged_bin, &iso)
        .args([
            "--offline",
            "install",
            "--project",
            &proj.to_string_lossy(),
            "--bin-dir",
            &iso.bin_dir.to_string_lossy(),
            "--no-copy-bin",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        inst.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&inst.stderr)
    );

    for skill_rel in [
        ".codex/skills/anchor/SKILL.md",
        ".claude/skills/anchor/SKILL.md",
        ".agents/skills/anchor/SKILL.md",
    ] {
        let skill_txt = fs::read_to_string(proj.join(skill_rel)).unwrap();
        assert_common_r1_clauses(&skill_txt, skill_rel);
        for preserved in [
            "--source-revision",
            "--source-nonce",
            "--task",
            "--role",
            "IDENTITY_CONFLICT",
            "--no-jev",
            "--offline",
            "TargetedHandoff",
        ] {
            assert!(
                skill_txt.contains(preserved),
                "{skill_rel} lost preserved contract clause '{preserved}'"
            );
        }
    }

    let schema_txt =
        fs::read_to_string(proj.join(".codex/skills/anchor/references/anchor-schema.md")).unwrap();
    assert_common_r1_clauses(&schema_txt, "anchor-schema.md");
    assert!(schema_txt.contains("hook --platform <host>"));

    let wf_txt = fs::read_to_string(proj.join(".agents/workflows/anchor.md")).unwrap();
    assert_common_r1_clauses(&wf_txt, "workflows/anchor.md");

    for rule_rel in [
        ".agents/rules/locate.md",
        ".devin/rules/locate.md",
        ".claude/rules/locate.md",
    ] {
        let rule_txt = fs::read_to_string(proj.join(rule_rel)).unwrap();
        assert_common_r1_clauses(&rule_txt, rule_rel);
        assert!(!rule_txt.contains("\"\""));
        assert!(rule_txt.contains("SKIP"));
        assert!(rule_txt.contains("DIRECT"));
        assert!(rule_txt.contains("LOCATE"));
        assert!(rule_txt.contains("EXPAND"));
    }

    // Also verify isolated `--global` rule blocks (`always_on_rule_block_variant`) under tmp HOME.
    let g_inst = clean_bin_cmd(&staged_bin, &iso)
        .args([
            "--offline",
            "install",
            "--global",
            "--bin-dir",
            &iso.bin_dir.to_string_lossy(),
            "--no-copy-bin",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        g_inst.status.success(),
        "global install in isolated HOME failed: {}",
        String::from_utf8_lossy(&g_inst.stderr)
    );
    for md_rel in [
        ".codex/AGENTS.md",
        ".claude/CLAUDE.md",
        ".gemini/config/GEMINI.md",
        ".config/devin/AGENTS.md",
    ] {
        let md_txt = fs::read_to_string(iso.home.join(md_rel)).unwrap();
        assert_common_r1_clauses(&md_txt, md_rel);
    }
}

#[test]
fn r2a_legacy_unresolved_claim_refusal_with_exact_matching_revision_and_nonce() {
    let tmp = TempDir::new().unwrap();
    let iso = setup_iso(&tmp);
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_priornoesis"));
    let repo = tmp.path().join("repo_r2a");
    init_git_repo(&repo, &[("main.rs", "fn main() {}\n")]);
    let snap = priornoesis_core::git::git_snapshot(&repo, true);

    let v1_mem = tmp.path().join("v1_mem");
    let v1_anc = tmp.path().join("v1_anc");
    fs::create_dir_all(&v1_mem).unwrap();
    fs::create_dir_all(&v1_anc).unwrap();

    // Case (a): migrated v1.3.3 LegacyUnresolved row (save_nonce='' on migrate, revision=3)
    let v1_key = "anchor_r2a_migrated01";
    fs::write(
        v1_anc.join(format!("{v1_key}.json")),
        serde_json::to_string_pretty(&json!({
            "scope_key": v1_key,
            "git_snapshot": {
                "repo_root": snap.repo_root,
                "state_key": snap.state_key,
                "branch": snap.branch,
                "head_sha": snap.head_sha,
                "dirty_count": 0,
                "sub_repos": [],
                "is_direct_git": true
            },
            "revision": 3,
            "handoff_ready": true,
            "capsule": {
                "goal": "Legacy migrated record should refuse claim",
                "user_constraints": [],
                "pinned_locations": ["main.rs:L1"],
                "dead_ends": [],
                "completed_evicted": [],
                "next_steps": ["Verify refusal"]
            },
            "jev_audit": {"status": "PASS", "ok": true, "verified": true},
            "saved_at": priornoesis_core::now_unix_secs()
        }))
        .unwrap(),
    )
    .unwrap();

    let mig = clean_bin_cmd(&bin, &iso)
        .args([
            "--offline",
            "migrate",
            "--from-v1",
            "--repo",
            &repo.to_string_lossy(),
            "--v1-memory-dir",
            &v1_mem.to_string_lossy(),
            "--v1-anchor-dir",
            &v1_anc.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(mig.status.success(), "{}", String::from_utf8_lossy(&mig.stderr));

    // Case (b): LegacyUnresolved row crafted with matching target, fresh saved_at, revision=4, and exact 32-hex save_nonce
    let storage = StorageManager::from_paths(priornoesis_storage::StoragePaths {
        config_dir: iso.cfg.clone(),
        data_dir: iso.data.clone(),
        cache_dir: iso.cache.clone(),
        state_db_file: iso.data.join("state.sqlite"),
        cache_db_file: iso.cache.join("cache.sqlite"),
        backups_dir: iso.data.join("backups"),
        migrations_dir: iso.data.join("migrations"),
        graphs_dir: iso.cache.join("graphs"),
    });
    let exact_nonce = "0123456789abcdef0123456789abcdef";
    {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO anchor_capsules
                 (scope_key, platform, repo_root, worktree_id, branch, handoff, revision, source_kind,
                  capsule_json, rendered_markdown, git_snapshot_json, jev_audit_json, saved_at,
                  checkpoint_id, scope_kind, render_version, save_nonce, target_platform, target_session_id)
                 VALUES ('anchor_r2a_exact_nonce', 'cli', ?1, ?2, ?3, 1, 4, 'migrated_v1', ?4, 'raw', ?5, '{}', ?6,
                         'chk_r2a_exact', 'legacy_unresolved', 1, ?7, 'codex', 'dest-sess')",
                params![
                    snap.repo_root,
                    snap.state_key,
                    snap.branch,
                    json!({
                        "goal": "Legacy unresolved with matching target and nonce",
                        "user_constraints": [],
                        "pinned_locations": ["main.rs:L1"],
                        "dead_ends": [],
                        "completed_evicted": [],
                        "next_steps": ["Refuse specifically for LegacyUnresolved"]
                    })
                    .to_string(),
                    serde_json::to_string(&snap).unwrap(),
                    priornoesis_core::now_unix_secs(),
                    exact_nonce,
                ],
            )
            .unwrap();
    }

    for (cid, rev) in [(v1_key, "3"), ("chk_r2a_exact", "4")] {
        let out = clean_bin_cmd(&bin, &iso)
            .args([
                "--offline",
                "anchor",
                "claim",
                cid,
                "--repo",
                &repo.to_string_lossy(),
                "--platform",
                "codex",
                "--session",
                "dest-sess",
                "--source-revision",
                rev,
                "--source-nonce",
                exact_nonce,
            ])
            .output()
            .unwrap();
        assert!(!out.status.success(), "expected failure claiming legacy {cid}");
        let err_s = String::from_utf8_lossy(&out.stderr);
        let err_v: Value = serde_json::from_str(err_s.trim())
            .unwrap_or_else(|e| panic!("non-json stderr ({e}): {err_s}"));
        assert_eq!(err_v["error_code"], "ACCESS_DENIED", "got {err_v}");
        let msg = err_v["message"].as_str().unwrap();
        assert!(msg.contains("scope=legacy_unresolved"), "got: {msg}");
        assert!(
            msg.contains("not an authorized targeted handoff"),
            "got: {msg}"
        );
    }

    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let dest_cnt: i64 = sdb
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM anchor_capsules WHERE session_id = 'dest-sess'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(dest_cnt, 0);
    let claims_cnt: i64 = sdb
        .conn()
        .query_row("SELECT COUNT(*) FROM anchor_handoff_claims", [], |r| r.get(0))
        .unwrap();
    assert_eq!(claims_cnt, 0);
}

#[test]
fn r2b_and_r2c_historical_multi_repo_sub_repos_and_unknown_nested_json_honesty() {
    let tmp = TempDir::new().unwrap();
    let iso = setup_iso(&tmp);
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_priornoesis"));
    let ws = tmp.path().join("multi_ws");
    init_git_repo(&ws.join("alpha"), &[("a.rs", "pub fn alpha() {}\n")]);
    init_git_repo(&ws.join("beta"), &[("b.rs", "pub fn beta() {}\n")]);
    let ws_canon = fs::canonicalize(&ws).unwrap();
    let ws_str = ws_canon.to_string_lossy().into_owned();
    let snap_alpha = priornoesis_core::git::git_snapshot(&ws_canon.join("alpha"), true);
    let snap_beta = priornoesis_core::git::git_snapshot(&ws_canon.join("beta"), true);

    let v1_mem = tmp.path().join("v1_mem_multi");
    let v1_anc = tmp.path().join("v1_anc_multi");
    fs::create_dir_all(&v1_mem).unwrap();
    fs::create_dir_all(&v1_anc).unwrap();

    // Realistic v1.3.3 multi-workspace JSON (no head_full_sha, partial jev_audit).
    let multi_key = "anchor_r2b_multiws01";
    let multi_payload = json!({
        "scope_key": multi_key,
        "git_snapshot": {
            "repo_root": ws_str,
            "state_key": format!("{ws_str}::__multi_workspace__"),
            "branch": format!("workspace[alpha:{}, beta:{}]", snap_alpha.branch, snap_beta.branch),
            "head_sha": format!("alpha@{}, beta@{}", snap_alpha.head_sha, snap_beta.head_sha),
            "dirty_count": 3,
            "sub_repos": [
                {"name": "alpha", "branch": snap_alpha.branch, "head_sha": snap_alpha.head_sha, "dirty_count": 1},
                {"name": "beta", "branch": snap_beta.branch, "head_sha": snap_beta.head_sha, "dirty_count": 2}
            ],
            "is_direct_git": false
        },
        "task_id": "T_MULTI",
        "session_id": "v1-multi-sess",
        "handoff_ready": false,
        "revision": 2,
        "source_kind": "manual",
        "capsule": {
            "goal": "Preserve v1.3.3 multi-repo sub_repos without inventing metadata",
            "user_constraints": ["Do not fabricate head_full_sha"],
            "pinned_locations": ["alpha/a.rs:L1"],
            "dead_ends": [],
            "completed_evicted": [],
            "next_steps": ["Inspect show --include-legacy --json"]
        },
        "rendered_markdown": "[ANCHOR CAPSULE — Authoritative Working Memory]\nGoal: old",
        "jev_audit": {"status": "PASS", "ok": true, "verified": true},
        "saved_at": priornoesis_core::now_unix_secs()
    });
    fs::write(
        v1_anc.join(format!("{multi_key}.json")),
        serde_json::to_string_pretty(&multi_payload).unwrap(),
    )
    .unwrap();

    // Second v1.3.3 fixture without git_snapshot or jev_audit
    let unknown_key = "anchor_r2c_unknown01";
    fs::write(
        v1_anc.join(format!("{unknown_key}.json")),
        serde_json::to_string_pretty(&json!({
            "scope_key": unknown_key,
            "capsule": {
                "goal": "Legacy fixture with unknown snapshot and audit",
                "user_constraints": [],
                "pinned_locations": ["alpha/a.rs:L1"],
                "dead_ends": [],
                "completed_evicted": [],
                "next_steps": ["Verify all nested nulls"]
            },
            "saved_at": priornoesis_core::now_unix_secs()
        }))
        .unwrap(),
    )
    .unwrap();

    let mig = clean_bin_cmd(&bin, &iso)
        .args([
            "--offline",
            "migrate",
            "--from-v1",
            "--repo",
            &ws_str,
            "--v1-memory-dir",
            &v1_mem.to_string_lossy(),
            "--v1-anchor-dir",
            &v1_anc.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(mig.status.success(), "{}", String::from_utf8_lossy(&mig.stderr));

    // Align unknown_key's DB repo_root to ws_str (simulating v3->v4 row with '{}' snapshot/audit inside same repo boundary)
    let storage = StorageManager::from_paths(priornoesis_storage::StoragePaths {
        config_dir: iso.cfg.clone(),
        data_dir: iso.data.clone(),
        cache_dir: iso.cache.clone(),
        state_db_file: iso.data.join("state.sqlite"),
        cache_db_file: iso.cache.join("cache.sqlite"),
        backups_dir: iso.data.join("backups"),
        migrations_dir: iso.data.join("migrations"),
        graphs_dir: iso.cache.join("graphs"),
    });
    {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute(
                "UPDATE anchor_capsules SET repo_root = ?1 WHERE scope_key = ?2",
                params![ws_str, unknown_key],
            )
            .unwrap();
    }

    // 1. Inspect multi-repo fixture via show --include-legacy --json
    let show_multi = clean_bin_cmd(&bin, &iso)
        .args([
            "--offline",
            "anchor",
            "show",
            "--id",
            multi_key,
            "--repo",
            &ws_str,
            "--include-legacy",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        show_multi.status.success(),
        "{}",
        String::from_utf8_lossy(&show_multi.stderr)
    );
    let sm: Value = serde_json::from_slice(&show_multi.stdout).unwrap();
    assert_eq!(sm["platform"], "unverified");
    assert_eq!(sm["record"]["platform"], "unverified");
    assert!(sm["historical_head_full_sha"].is_null());
    assert_eq!(sm["snapshot_knowledge"]["repo_root_known"], true);
    assert_eq!(sm["snapshot_knowledge"]["state_key_known"], true);
    assert_eq!(sm["snapshot_knowledge"]["branch_known"], true);
    assert_eq!(sm["snapshot_knowledge"]["head_sha_known"], true);
    assert_eq!(sm["snapshot_knowledge"]["head_full_sha_known"], false);
    assert_eq!(sm["snapshot_knowledge"]["dirty_count_known"], true);
    assert_eq!(sm["snapshot_knowledge"]["is_direct_git_known"], true);
    assert_eq!(sm["snapshot_knowledge"]["sub_repos_known"], true);

    let gsnap = &sm["record"]["git_snapshot"];
    assert_eq!(gsnap["repo_root"], ws_str);
    assert_eq!(gsnap["is_direct_git"], false);
    assert!(gsnap["head_full_sha"].is_null());
    let sub_repos = gsnap["sub_repos"].as_array().unwrap();
    assert_eq!(sub_repos.len(), 2);
    assert_eq!(sub_repos[0]["name"], "alpha");
    assert_eq!(sub_repos[0]["dirty_count"], 1);
    assert_eq!(sub_repos[1]["name"], "beta");
    assert_eq!(sub_repos[1]["dirty_count"], 2);

    assert_eq!(sm["audit_knowledge"]["status_known"], true);
    assert_eq!(sm["audit_knowledge"]["ok_known"], true);
    assert_eq!(sm["audit_knowledge"]["verified_known"], true);
    assert_eq!(sm["audit_knowledge"]["failures_known"], false);
    assert_eq!(sm["audit_knowledge"]["scores_known"], false);
    assert_eq!(sm["audit_knowledge"]["cost_usd_known"], false);
    assert_eq!(sm["record"]["jev_audit"]["status"], "PASS");
    assert_eq!(sm["record"]["jev_audit"]["ok"], true);
    assert!(sm["record"]["jev_audit"]["failures"].is_null());
    assert!(sm["record"]["jev_audit"]["scores"].is_null());
    assert!(sm["record"]["jev_audit"]["cost_usd"].is_null());
    assert!(sm["record"]["save_nonce"].is_null());

    // 2. Inspect unknown-snapshot/audit fixture: every unknown field MUST be null (never "", 0, false, [], or ok=true)
    let show_unk = clean_bin_cmd(&bin, &iso)
        .args([
            "--offline",
            "anchor",
            "show",
            "--id",
            unknown_key,
            "--repo",
            &ws_str,
            "--include-legacy",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        show_unk.status.success(),
        "{}",
        String::from_utf8_lossy(&show_unk.stderr)
    );
    let su: Value = serde_json::from_slice(&show_unk.stdout).unwrap();
    assert_eq!(su["record"]["platform"], "unverified");
    assert!(su["record"]["save_nonce"].is_null());
    for f in [
        "repo_root",
        "state_key",
        "branch",
        "head_sha",
        "head_full_sha",
        "dirty_count",
        "sub_repos",
        "is_direct_git",
    ] {
        assert!(
            su["record"]["git_snapshot"][f].is_null(),
            "expected git_snapshot.{f} to be null when unknown, got {}",
            su["record"]["git_snapshot"][f]
        );
    }
    for f in ["status", "ok", "verified", "failures", "scores", "cost_usd"] {
        assert!(
            su["record"]["jev_audit"][f].is_null(),
            "expected jev_audit.{f} to be null when unknown, got {}",
            su["record"]["jev_audit"][f]
        );
    }

    // 3. Codex hook lifecycle never injects LegacyUnresolved records.
    assert_eq!(
        run_hook_cmd(
            &bin,
            "codex",
            &ws_canon,
            &iso,
            &json!({"hook_event_name": "PreCompact", "session_id": "v1-multi-sess", "cwd": ws_str}),
        ),
        json!({})
    );
    assert_eq!(
        run_hook_cmd(
            &bin,
            "codex",
            &ws_canon,
            &iso,
            &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": "v1-multi-sess", "cwd": ws_str}),
        ),
        json!({})
    );

    // 4. Cross-repo show denied
    let other_ws = tmp.path().join("other_ws");
    init_git_repo(&other_ws, &[("o.rs", "fn o() {}\n")]);
    let cross = clean_bin_cmd(&bin, &iso)
        .args([
            "--offline",
            "anchor",
            "show",
            "--id",
            multi_key,
            "--repo",
            &other_ws.to_string_lossy(),
            "--include-legacy",
        ])
        .output()
        .unwrap();
    assert!(!cross.status.success());
    assert!(String::from_utf8_lossy(&cross.stderr).contains("ACCESS_DENIED"));
}

#[cfg(unix)]
#[test]
fn r3_cli_quick_save_pin_succeeds_under_search_only_ancestor_and_rejects_escapes() {
    use std::os::unix::fs::PermissionsExt;

    struct ChmodRestore(PathBuf);
    impl Drop for ChmodRestore {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
    }

    let tmp = TempDir::new().unwrap();
    let iso = setup_iso(&tmp);
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_priornoesis"));
    let xonly = tmp.path().join("xonly_parent");
    let repo = xonly.join("repo");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.py"), "SECRET = 1\n").unwrap();
    init_git_repo(&repo, &[("src/main.rs", "fn main() {}\n")]);

    std::os::unix::fs::symlink(outside.join("secret.py"), repo.join("src/sym.py")).unwrap();

    let _guard = ChmodRestore(xonly.clone());
    fs::set_permissions(&xonly, fs::Permissions::from_mode(0o111)).unwrap();

    let ok_out = clean_bin_cmd(&bin, &iso)
        .env("CODEX_THREAD_ID", "00000000-0000-4000-8000-00000000040a")
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--compact",
            "--repo",
            &repo.to_string_lossy(),
            "--goal",
            "Verify R3 search-only ancestor pin",
            "--pin",
            "src/main.rs:L1 — ok",
            "--next",
            "Continue",
        ])
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "quick-save failed under 0111 ancestor: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert!(String::from_utf8_lossy(&ok_out.stdout).contains("ANCHOR_SAVED"));

    for bad_pin in ["../outside/secret.py:L1", "src/sym.py:L1"] {
        let bad_out = clean_bin_cmd(&bin, &iso)
            .env("CODEX_THREAD_ID", "00000000-0000-4000-8000-00000000040a")
            .args([
                "--offline",
                "anchor",
                "quick-save",
                "--compact",
                "--repo",
                &repo.to_string_lossy(),
                "--goal",
                "Reject escape pin under 0111 ancestor",
                "--pin",
                bad_pin,
                "--next",
                "Deny",
            ])
            .output()
            .unwrap();
        assert!(
            !bad_out.status.success(),
            "expected escape rejection for {bad_pin}"
        );
    }
}
