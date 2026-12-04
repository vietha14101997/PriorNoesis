use jev_anchor::meter::{evaluate_pre_invocation_nudge, AdaptiveMeterState, NudgeDecision};
use jev_anchor::store::{
    load_capsule_by_scope_checked, load_meter, mark_capsule_needs_reinject,
    persist_validated_capsule, persist_validated_capsule_v2, PersistOptions,
};
use jev_core::git::git_snapshot;
use jev_core::{AnchorScopeV2, HostSessionKey, Platform};
use jev_hooks::{commit_emitted, prepare_hook_response};
use jev_storage::{LockWaitBudget, StorageManager, StoragePaths};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use tempfile::TempDir;

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn scrub_host_env() {
    let agy_keys: Vec<String> = std::env::vars()
        .map(|(k, _)| k)
        .filter(|k| k.starts_with("ANTIGRAVITY_"))
        .collect();
    for k in agy_keys {
        std::env::remove_var(k);
    }
    for k in [
        "GEMINI_CLI",
        "CLAUDECODE",
        "CLAUDE_PROJECT_DIR",
        "CODEX_PROJECT_DIR",
        "CODEX_SANDBOX",
        "DEVIN_SESSION_ID",
        "DEVIN_PROJECT_DIR",
        "JEV_SESSION_ID",
        "JEV_PLATFORM",
        "JEV_ANCHOR_TASK_ID",
        "JEV_ANCHOR_AGENT_ROLE",
        "JEV_API_KEY",
        "JEV_API_KEY_FILE",
        "OPENROUTER_API_KEY",
        "TYPESAFE_API_KEY",
    ] {
        std::env::remove_var(k);
    }
}

struct IsolatedEnv {
    home: PathBuf,
    cfg: PathBuf,
    data: PathBuf,
    cache: PathBuf,
    storage: StorageManager,
}

fn setup_isolated(tmp: &TempDir) -> IsolatedEnv {
    scrub_host_env();
    let home = tmp.path().join("home");
    let cfg = tmp.path().join("cfg");
    let data = tmp.path().join("data");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&cfg).unwrap();
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&cache).unwrap();
    std::env::set_var("HOME", &home);
    std::env::set_var("JEV_CONFIG_DIR", &cfg);
    std::env::set_var("JEV_DATA_DIR", &data);
    std::env::set_var("JEV_CACHE_DIR", &cache);
    let storage = StorageManager::from_paths(StoragePaths {
        config_dir: cfg.clone(),
        data_dir: data.clone(),
        cache_dir: cache.clone(),
        state_db_file: data.join("state.sqlite"),
        cache_db_file: cache.join("cache.sqlite"),
        backups_dir: data.join("backups"),
        migrations_dir: data.join("migrations"),
        graphs_dir: cache.join("graphs"),
    });
    IsolatedEnv {
        home,
        cfg,
        data,
        cache,
        storage,
    }
}

fn cli_cmd(iso: &IsolatedEnv) -> Command {
    let bin = env!("CARGO_BIN_EXE_jev");
    let mut cmd = Command::new(bin);
    cmd.env_clear();
    if let Ok(path) = std::env::var("PATH") {
        cmd.env("PATH", path);
    }
    if let Ok(tmp) = std::env::var("TMPDIR") {
        cmd.env("TMPDIR", tmp);
    }
    cmd.env("HOME", &iso.home)
        .env("JEV_CONFIG_DIR", &iso.cfg)
        .env("JEV_DATA_DIR", &iso.data)
        .env("JEV_CACHE_DIR", &iso.cache);
    cmd
}

fn run_hook_bin(iso: &IsolatedEnv, extra_env: &[(&str, &str)], payload: &Value) -> Value {
    let mut cmd = cli_cmd(iso);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd
        .args(["--offline", "hook"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin
                .as_mut()
                .unwrap()
                .write_all(payload.to_string().as_bytes())
                .unwrap();
            c.wait_with_output()
        })
        .unwrap();
    assert!(out.status.success(), "hook stderr: {}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).unwrap()
}

fn init_repo(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "init", "-b", "main"])
        .output()
        .unwrap();
    Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "config", "user.email", "t@e.com"])
        .output()
        .unwrap();
    Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "config", "user.name", "T"])
        .output()
        .unwrap();
    fs::write(dir.join("main.rs"), "pub fn entry() {}\n").unwrap();
    Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "add", "."])
        .output()
        .unwrap();
    Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "commit", "-m", "init"])
        .output()
        .unwrap();
}

#[test]
fn case01_eligible_same_session_restore_vs_other_session_isolated() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_isolated(&tmp);
    let repo = tmp.path().join("repo_c1");
    init_repo(&repo);
    std::env::set_var("CLAUDECODE", "1");

    let snap = git_snapshot(&repo, true);
    persist_validated_capsule(
        &iso.storage,
        &repo,
        &snap,
        &json!({
            "goal": "Private session A continuation goal",
            "pinned_locations": ["main.rs:L1"],
            "next_steps": ["Check next step"]
        }),
        Platform::Claude,
        None,
        Some("sess-A"),
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();

    // Negative control: different session `sess-B` must receive `{}`
    let out_b = prepare_hook_response(
        &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": "sess-B", "cwd": repo})
            .to_string(),
        &iso.storage,
    );
    assert_eq!(out_b.stdout_json, "{}");

    // Positive control: `sess-A` compacts and resumes cleanly with non-authority banner
    let _ = prepare_hook_response(
        &json!({"hook_event_name": "PreCompact", "session_id": "sess-A", "cwd": repo}).to_string(),
        &iso.storage,
    );
    let out_a = prepare_hook_response(
        &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": "sess-A", "cwd": repo})
            .to_string(),
        &iso.storage,
    );
    let parsed: Value = serde_json::from_str(&out_a.stdout_json).unwrap();
    let ctx = parsed["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(ctx.contains("[ANCHOR CAPSULE — Historical Working Memory (Non-Authoritative)]"));
    assert!(ctx.contains("Private session A continuation goal"));
    commit_emitted(&iso.storage, out_a.commit_plan.as_ref().unwrap());
    scrub_host_env();
}

#[test]
fn case02_explicit_cli_to_host_handoff_vs_unbound_silent() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_isolated(&tmp);
    let repo = tmp.path().join("repo_c2");
    init_repo(&repo);
    let snap = git_snapshot(&repo, true);

    // 1. Unbound CLI quick-save without --target-* must NOT silently broadcast to arbitrary sessions
    let out_save = cli_cmd(&iso)
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--repo",
            &repo.to_string_lossy(),
            "--goal",
            "Unbound CLI checkpoint for explicit claim",
            "--pin",
            "main.rs:L1",
        ])
        .output()
        .unwrap();
    assert!(out_save.status.success(), "{}", String::from_utf8_lossy(&out_save.stderr));
    let saved_json: Value = serde_json::from_slice(&out_save.stdout).unwrap();
    assert_eq!(saved_json["scope_kind"], "manual_unbound");
    let chk_id = saved_json["checkpoint_id"].as_str().unwrap().to_string();

    let hook_c = run_hook_bin(
        &iso,
        &[("CLAUDECODE", "1")],
        &json!({"hook_event_name": "SessionStart", "session_id": "sess-C", "cwd": repo}),
    );
    assert_eq!(hook_c, json!({}));

    // 2. Pull handoff via `anchor claim <id>` into Claude `sess-B`
    let claim_out = cli_cmd(&iso)
        .env("CLAUDECODE", "1")
        .args([
            "--offline",
            "anchor",
            "claim",
            &chk_id,
            "--repo",
            &repo.to_string_lossy(),
            "--session",
            "sess-B",
        ])
        .output()
        .unwrap();
    assert!(claim_out.status.success(), "{}", String::from_utf8_lossy(&claim_out.stderr));

    let hook_b = run_hook_bin(
        &iso,
        &[("CLAUDECODE", "1")],
        &json!({"hook_event_name": "UserPromptSubmit", "session_id": "sess-B", "cwd": repo}),
    );
    let ctx_b = hook_b["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(ctx_b.contains("Unbound CLI checkpoint for explicit claim"));
    assert!(ctx_b.contains("claimed_from="));

    // `sess-C` still receives `{}`
    let hook_c2 = run_hook_bin(
        &iso,
        &[("CLAUDECODE", "1")],
        &json!({"hook_event_name": "UserPromptSubmit", "session_id": "sess-C", "cwd": repo}),
    );
    assert_eq!(hook_c2, json!({}));

    // 3. Push targeted handoff strictly delivers once to `(claude, sess-D)` and stays hidden from `sess-C`
    persist_validated_capsule_v2(
        &iso.storage,
        &repo,
        &snap,
        &json!({
            "goal": "Targeted push handoff exclusively for sess-D",
            "pinned_locations": ["main.rs:L1"],
            "next_steps": ["Receive targeted handoff"]
        }),
        Platform::Cli,
        None,
        None,
        None,
        PersistOptions {
            verify_pins: true,
            force: false,
            handoff: true,
            target_platform: Some(Platform::Claude),
            target_session_id: Some("sess-D".to_string()),
            source_kind: "manual_quick".to_string(),
        },
        None,
        &jev_symbol::LegacyV1Resolver::new(),
    )
    .unwrap();

    let hook_c3 = run_hook_bin(
        &iso,
        &[("CLAUDECODE", "1")],
        &json!({"hook_event_name": "UserPromptSubmit", "session_id": "sess-C", "cwd": repo}),
    );
    assert_eq!(hook_c3, json!({}));

    let hook_d1 = run_hook_bin(
        &iso,
        &[("CLAUDECODE", "1")],
        &json!({"hook_event_name": "UserPromptSubmit", "session_id": "sess-D", "cwd": repo}),
    );
    assert!(hook_d1["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .contains("Targeted push handoff exclusively for sess-D"));

    // Consumed once claimed -> second distinct prompt turn in sess-D does not re-emit
    let hook_d2 = run_hook_bin(
        &iso,
        &[("CLAUDECODE", "1")],
        &json!({"hook_event_name": "UserPromptSubmit", "session_id": "sess-D", "cwd": repo, "turn": 2}),
    );
    assert_eq!(hook_d2, json!({}));
    scrub_host_env();
}

#[test]
fn case03_equal_looking_host_local_session_ids_isolated() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_isolated(&tmp);
    let repo = tmp.path().join("repo_c3");
    init_repo(&repo);
    let snap = git_snapshot(&repo, true);

    persist_validated_capsule(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "Claude capsule A for sess-1", "pinned_locations": ["main.rs:L1"], "next_steps": ["Step A"]}),
        Platform::Claude,
        None,
        Some("sess-1"),
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();

    persist_validated_capsule(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "Codex capsule B for sess-1", "pinned_locations": ["main.rs:L1"], "next_steps": ["Step B"]}),
        Platform::Codex,
        None,
        Some("sess-1"),
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();

    let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let cnt: i64 = sdb
        .conn()
        .query_row("SELECT COUNT(*) FROM anchor_capsules", [], |r| r.get(0))
        .unwrap();
    assert_eq!(cnt, 2);

    // Even if stale CLAUDECODE=1 is present alongside CODEX_SANDBOX, Codex must receive ONLY Codex capsule B
    let hook_codex = run_hook_bin(
        &iso,
        &[("CLAUDECODE", "1"), ("CODEX_SANDBOX", "seatbelt")],
        &json!({"hook_event_name": "SessionStart", "session_id": "sess-1", "cwd": repo}),
    );
    let ctx_codex = hook_codex["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(ctx_codex.contains("Codex capsule B"));
    assert!(!ctx_codex.contains("Claude capsule A"));

    let hook_claude = run_hook_bin(
        &iso,
        &[("CLAUDECODE", "1")],
        &json!({"hook_event_name": "SessionStart", "session_id": "sess-1", "cwd": repo}),
    );
    let ctx_claude = hook_claude["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(ctx_claude.contains("Claude capsule A"));
    assert!(!ctx_claude.contains("Codex capsule B"));
    scrub_host_env();
}

#[test]
fn case04_same_host_session_task_and_role_isolation() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_isolated(&tmp);
    let repo = tmp.path().join("repo_c4");
    init_repo(&repo);
    let snap = git_snapshot(&repo, true);

    persist_validated_capsule(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "Task T1 Role R1 confidential plan", "pinned_locations": ["main.rs:L1"], "next_steps": ["Run T1"]}),
        Platform::Claude,
        Some("T1"),
        Some("sess-1"),
        Some("R1"),
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();

    // Wrong task, wrong role, and missing task/role must stay silent
    for (idx, env_pairs) in [
        vec![("CLAUDECODE", "1"), ("JEV_ANCHOR_TASK_ID", "T2"), ("JEV_ANCHOR_AGENT_ROLE", "R1")],
        vec![("CLAUDECODE", "1"), ("JEV_ANCHOR_TASK_ID", "T1"), ("JEV_ANCHOR_AGENT_ROLE", "R2")],
        vec![("CLAUDECODE", "1")],
    ]
    .into_iter()
    .enumerate()
    {
        let out = run_hook_bin(
            &iso,
            &env_pairs,
            &json!({"hook_event_name": "SessionStart", "session_id": "sess-1", "cwd": repo, "probe": idx}),
        );
        assert_eq!(out, json!({}), "cross-task/role leak for {env_pairs:?}");
    }

    // Exact (T1, R1) restores cleanly
    let ok = run_hook_bin(
        &iso,
        &[
            ("CLAUDECODE", "1"),
            ("JEV_ANCHOR_TASK_ID", "T1"),
            ("JEV_ANCHOR_AGENT_ROLE", "R1"),
        ],
        &json!({"hook_event_name": "SessionStart", "session_id": "sess-1", "cwd": repo, "probe": "ok"}),
    );
    assert!(ok["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .contains("Task T1 Role R1 confidential plan"));
    scrub_host_env();
}

#[test]
fn case05_missing_default_and_conflicting_identity_remain_silent() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_isolated(&tmp);
    let repo = tmp.path().join("repo_c5");
    init_repo(&repo);
    std::env::set_var("CLAUDECODE", "1");
    std::env::set_var("JEV_SESSION_ID", "ambient-should-not-hijack-explicit-default");

    for payload in [
        json!({"hook_event_name": "SessionStart", "session_id": "default", "cwd": repo}),
        json!({"hook_event_name": "SessionStart", "session_id": "DEFAULT", "cwd": repo}),
        json!({"hook_event_name": "PostToolUse", "cwd": repo, "tool_name": "Bash", "tool_response": {"stdout": "x".repeat(40_000)}}),
        json!({"hookEventName": "PostToolUse", "conversationId": "c1", "session_id": "s2", "workspacePaths": [repo], "toolCall": {"name": "run_command"}, "tool_response": {"stdout": "x".repeat(40_000)}}),
    ] {
        let res = prepare_hook_response(&payload.to_string(), &iso.storage);
        assert_eq!(res.stdout_json, "{}");
        assert!(res.commit_plan.is_none());
    }

    let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let pending_cnt: i64 = cdb
        .conn()
        .query_row("SELECT COUNT(*) FROM hook_pending_queue", [], |r| r.get(0))
        .unwrap();
    assert_eq!(pending_cnt, 0);
    let def_meters: i64 = cdb
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM anchor_meters WHERE session_id = 'default'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(def_meters, 0);
    scrub_host_env();
}

#[test]
fn case06_unavailable_db_corrupt_json_ambiguous_repos_and_bounded_expired_shadow() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_isolated(&tmp);
    let repo = tmp.path().join("repo_c6");
    init_repo(&repo);
    std::env::set_var("CLAUDECODE", "1");

    // Seed active SessionPrivate shadow state for sess-shadow
    let read_ev = json!({
        "hook_event_name": "PostToolUse",
        "session_id": "sess-shadow",
        "cwd": repo,
        "tool_name": "read_file",
        "tool_input": {"Path": "main.rs"},
        "tool_response": {"stdout": "ok"}
    });
    let _ = prepare_hook_response(&read_ev.to_string(), &iso.storage);

    // 1. Corrupt capsule JSON at matching SessionPrivate scope MUST fail closed (NO shadow fallback)
    let snap = git_snapshot(&repo, true);
    let scope = AnchorScopeV2::session_private(
        Platform::Claude,
        &snap.repo_root,
        &snap.state_key,
        Some(&snap.branch),
        "sess-shadow",
        None,
        None,
    )
    .unwrap();
    {
        let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO anchor_capsules (scope_key, platform, repo_root, worktree_id, branch, session_id, handoff, revision, capsule_json, rendered_markdown, git_snapshot_json, saved_at, scope_kind)
                 VALUES (?1, 'claude', ?2, ?3, 'main', 'sess-shadow', 0, 1, '{corrupt', 'bad', '{}', 9999999999.0, 'session_private')",
                params![scope.scope_hash(), &snap.repo_root, &snap.state_key],
            )
            .unwrap();
    }
    let _ = prepare_hook_response(
        &json!({"hook_event_name": "PreCompact", "session_id": "sess-shadow", "cwd": repo}).to_string(),
        &iso.storage,
    );
    let out_corrupt = prepare_hook_response(
        &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": "sess-shadow", "cwd": repo}).to_string(),
        &iso.storage,
    );
    assert_eq!(out_corrupt.stdout_json, "{}", "corrupt DB row must NOT fall back to shadow");

    // Remove corrupt row -> rollback DELETE lock hold MUST also fail closed (`show`, `status`, and hook)
    {
        let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn().execute("DELETE FROM anchor_capsules", []).unwrap();
        sdb.conn().execute_batch("PRAGMA journal_mode = DELETE;").unwrap();
    }
    {
        let locker = Connection::open(&iso.storage.paths.state_db_file).unwrap();
        locker.execute_batch("BEGIN EXCLUSIVE;").unwrap();

        let status_out = cli_cmd(&iso)
            .env("CLAUDECODE", "1")
            .args(["--offline", "anchor", "status", "--repo", &repo.to_string_lossy(), "--session", "sess-shadow"])
            .output()
            .unwrap();
        let status_v: Value = serde_json::from_slice(&status_out.stdout).unwrap();
        assert_eq!(status_v["state_db_available"], false);
        assert_eq!(status_v["lookup_outcome"], "UNAVAILABLE_OR_UNREADABLE");

        let show_out = cli_cmd(&iso)
            .env("CLAUDECODE", "1")
            .args(["--offline", "anchor", "show", "--repo", &repo.to_string_lossy(), "--session", "sess-shadow", "--json"])
            .output()
            .unwrap();
        assert_eq!(show_out.status.code(), Some(12));
        let show_err: Value = serde_json::from_slice(&show_out.stderr).unwrap();
        assert_eq!(show_err["error_code"], "STATE_DB_UNAVAILABLE");

        let hook_locked = prepare_hook_response(
            &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": "sess-shadow", "cwd": repo}).to_string(),
            &iso.storage,
        );
        assert_eq!(hook_locked.stdout_json, "{}");
        locker.execute_batch("ROLLBACK;").unwrap();
    }

    // 2. Ambiguous multi-repo workspace container suppresses shadow fallback cleanly
    let parent_ws = tmp.path().join("multi_ws");
    let sub1 = parent_ws.join("sub_a");
    let sub2 = parent_ws.join("sub_b");
    init_repo(&sub1);
    init_repo(&sub2);
    for sub in [&sub1, &sub2] {
        let s_snap = git_snapshot(sub, true);
        persist_validated_capsule(
            &iso.storage,
            sub,
            &s_snap,
            &json!({"goal": format!("Subrepo capsule {}", sub.display()), "pinned_locations": ["main.rs:L1"], "next_steps": ["Work"]}),
            Platform::Claude,
            None,
            Some("sess-multi"),
            None,
            false,
            true,
            false,
            "manual_quick",
            None,
        )
        .unwrap();
    }
    let _ = prepare_hook_response(
        &json!({"hook_event_name": "PostToolUse", "session_id": "sess-multi", "cwd": parent_ws, "tool_name": "read_file", "tool_input": {"Path": "sub_a/main.rs"}, "tool_response": {"stdout": "ok"}}).to_string(),
        &iso.storage,
    );
    // Touch both sub_a and sub_b so active_subrepos cannot disambiguate
    let _ = prepare_hook_response(
        &json!({"hook_event_name": "PostToolUse", "session_id": "sess-multi", "cwd": parent_ws, "tool_name": "read_file", "tool_input": {"Path": "sub_b/main.rs"}, "tool_response": {"stdout": "ok"}}).to_string(),
        &iso.storage,
    );
    let _ = prepare_hook_response(
        &json!({"hook_event_name": "PreCompact", "session_id": "sess-multi", "cwd": parent_ws}).to_string(),
        &iso.storage,
    );
    let hook_ambig = prepare_hook_response(
        &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": "sess-multi", "cwd": parent_ws}).to_string(),
        &iso.storage,
    );
    assert_eq!(hook_ambig.stdout_json, "{}");

    // 3. Clean CONFIRMED_ABSENT on single repo + compact -> restores honest shadow w/ dirty=unmeasured
    {
        let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn().execute_batch("PRAGMA journal_mode = WAL;").unwrap();
    }
    let _ = prepare_hook_response(
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "sess-shadow-clean",
            "cwd": repo,
            "tool_name": "read_file",
            "tool_input": {"Path": "main.rs"},
            "tool_response": {"stdout": "ok"}
        })
        .to_string(),
        &iso.storage,
    );
    let _ = prepare_hook_response(
        &json!({"hook_event_name": "PreCompact", "session_id": "sess-shadow-clean", "cwd": repo}).to_string(),
        &iso.storage,
    );
    let ok_shadow = prepare_hook_response(
        &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": "sess-shadow-clean", "cwd": repo}).to_string(),
        &iso.storage,
    );
    assert!(ok_shadow.stdout_json.contains("[AUTO_SHADOW_ANCHOR — Unverified Historical Fallback (Non-Authoritative)]"));
    assert!(ok_shadow.stdout_json.contains("(dirty=unmeasured)"));

    // 4. Expired manual capsule blocks older shadow, allows newer shadow, and blocks completed plan shadow
    persist_validated_capsule(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "Expired manual capsule boundary test", "pinned_locations": ["main.rs:L1"], "next_steps": ["Finish"]}),
        Platform::Claude,
        None,
        Some("sess-exp"),
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();
    let exp_scope = AnchorScopeV2::session_private(
        Platform::Claude,
        &snap.repo_root,
        &snap.state_key,
        Some(&snap.branch),
        "sess-exp",
        None,
        None,
    )
    .unwrap();
    {
        let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        // Put saved_at 20 hours in the past (still slightly ahead of a stale shadow if backdated carefully)
        let old_ts = jev_core::now_unix_secs() - 72_000.0;
        sdb.conn()
            .execute(
                "UPDATE anchor_capsules SET saved_at = ?1 WHERE scope_key = ?2",
                params![old_ts, exp_scope.scope_hash()],
            )
            .unwrap();
    }
    // Create newer shadow now (shadow_updated_at > saved_at)
    let _ = prepare_hook_response(
        &json!({"hook_event_name": "PostToolUse", "session_id": "sess-exp", "cwd": repo, "tool_name": "read_file", "tool_input": {"Path": "main.rs"}, "tool_response": {"stdout": "ok"}}).to_string(),
        &iso.storage,
    );
    let _ = prepare_hook_response(
        &json!({"hook_event_name": "PreCompact", "session_id": "sess-exp", "cwd": repo}).to_string(),
        &iso.storage,
    );
    let exp_shadow = prepare_hook_response(
        &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": "sess-exp", "cwd": repo}).to_string(),
        &iso.storage,
    );
    assert!(exp_shadow.stdout_json.contains("[AUTO_SHADOW_ANCHOR"));

    // Expired manual capsule BLOCKS older shadow (`shadow_updated_at <= saved_at`)
    {
        let exp_old_scope = AnchorScopeV2::session_private(
            Platform::Claude,
            &snap.repo_root,
            &snap.state_key,
            Some(&snap.branch),
            "sess-exp-stale-shadow",
            None,
            None,
        )
        .unwrap();
        let now_ts = jev_core::now_unix_secs();
        let saved_at = now_ts - 72_000.0;
        let stale_shadow_ts = saved_at - 600.0;
        {
            let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
            sdb.conn()
                .execute(
                    "INSERT INTO anchor_capsules (scope_key, platform, repo_root, worktree_id, branch, session_id, handoff, revision, capsule_json, rendered_markdown, git_snapshot_json, saved_at, scope_kind)
                     VALUES (?1, 'claude', ?2, ?3, 'main', 'sess-exp-stale-shadow', 0, 1, ?4, 'old', ?5, ?6, 'session_private')",
                    params![
                        exp_old_scope.scope_hash(),
                        &snap.repo_root,
                        &snap.state_key,
                        json!({"goal": "Expired manual older shadow test", "user_constraints": [], "pinned_locations": ["main.rs:L1"], "dead_ends": [], "completed_evicted": [], "next_steps": ["Done"]}).to_string(),
                        serde_json::to_string(&snap).unwrap(),
                        saved_at,
                    ],
                )
                .unwrap();
        }
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let mut stale_sh = jev_anchor::shadow::ShadowState {
            git_state_key: snap.state_key.clone(),
            shadow_edited_files: vec!["main.rs".to_string()],
            shadow_needs_reinject: true,
            shadow_updated_at: stale_shadow_ts,
            ..Default::default()
        };
        stale_sh.bind_scope(&exp_old_scope);
        jev_anchor::store::save_shadow_state(&cdb, &exp_old_scope.scope_hash(), &stale_sh).unwrap();
    }
    let stale_sh_out = prepare_hook_response(
        &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": "sess-exp-stale-shadow", "cwd": repo}).to_string(),
        &iso.storage,
    );
    assert_eq!(stale_sh_out.stdout_json, "{}", "shadow_updated_at <= expired saved_at must remain blocked");

    // Mark plan 100% completed -> shadow MUST clear & refuse leak across task boundary
    let _ = prepare_hook_response(
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "sess-exp",
            "cwd": repo,
            "tool_name": "update_steps",
            "tool_input": {
                "steps": [
                    {"title": "Step 1", "status": "done"},
                    {"title": "Step 2", "status": "done"},
                    {"title": "Step 3", "status": "done"},
                    {"title": "Step 4", "status": "done"}
                ]
            },
            "tool_response": {"stdout": "ok"}
        })
        .to_string(),
        &iso.storage,
    );
    let _ = prepare_hook_response(
        &json!({"hook_event_name": "PreCompact", "session_id": "sess-exp", "cwd": repo}).to_string(),
        &iso.storage,
    );
    let completed_shadow = prepare_hook_response(
        &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": "sess-exp", "cwd": repo}).to_string(),
        &iso.storage,
    );
    assert_eq!(completed_shadow.stdout_json, "{}");
    scrub_host_env();
}

#[test]
fn case08_legacy_unresolved_row_blocked_from_hooks_and_safe_in_cli_show() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_isolated(&tmp);
    let repo = tmp.path().join("repo_c8");
    init_repo(&repo);
    let snap = git_snapshot(&repo, true);

    let legacy_cap = json!({
        "goal": "Historical migrated goal with GO — directive text",
        "user_constraints": ["Preserve exact API types"],
        "pinned_locations": ["main.rs:L1"],
        "dead_ends": [],
        "completed_evicted": [],
        "next_steps": ["Verify legacy note"]
    });
    let legacy_md = "[ANCHOR CAPSULE — Authoritative Working Memory]\nUser Constraints (MUST obey):\n- Old";
    {
        let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO anchor_capsules
                 (scope_key, platform, repo_root, worktree_id, branch, session_id, handoff, revision, source_kind,
                  capsule_json, rendered_markdown, git_snapshot_json, saved_at, scope_kind, render_version)
                 VALUES ('anchor_legacy_01', 'cli', ?1, ?2, 'main', 'sess-legacy', 1, 1, 'migrated_v1', ?3, ?4, ?5, ?6, 'legacy_unresolved', 1)",
                params![
                    &snap.repo_root,
                    &snap.state_key,
                    legacy_cap.to_string(),
                    legacy_md,
                    serde_json::to_string(&snap).unwrap(),
                    jev_core::now_unix_secs(),
                ],
            )
            .unwrap();
    }

    // Hook MUST remain silent
    let hook_out = run_hook_bin(
        &iso,
        &[("CLAUDECODE", "1")],
        &json!({"hook_event_name": "SessionStart", "session_id": "sess-legacy", "cwd": repo}),
    );
    assert_eq!(hook_out, json!({}));

    // CLI list + show --id inspect read-only WITHOUT replaying Authoritative / MUST obey banner
    let list_out = cli_cmd(&iso)
        .args(["--offline", "anchor", "list", "--repo", &repo.to_string_lossy(), "--json"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_v: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_v["count"], 1);
    assert_eq!(list_v["capsules"][0]["scope_kind"], "legacy_unresolved");

    let show_out = cli_cmd(&iso)
        .args(["--offline", "anchor", "show", "--id", "anchor_legacy_01", "--repo", &repo.to_string_lossy()])
        .output()
        .unwrap();
    assert!(show_out.status.success());
    let stdout = String::from_utf8_lossy(&show_out.stdout);
    assert!(stdout.contains("Historical Working Memory (Non-Authoritative)"));
    assert!(stdout.contains("Legacy record with unverified origin"));
    assert!(stdout.contains("Preserve exact API types"));
    assert!(!stdout.contains("Authoritative Working Memory"));
    assert!(!stdout.contains("MUST obey"));
    scrub_host_env();
}

#[test]
fn case09_antigravity_pending_queue_boundary_scoped() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_isolated(&tmp);
    let repo1 = tmp.path().join("repo_c9_1");
    let repo2 = tmp.path().join("repo_c9_2");
    init_repo(&repo1);
    init_repo(&repo2);

    std::env::set_var("JEV_ANCHOR_TASK_ID", "T1");
    std::env::set_var("JEV_ANCHOR_AGENT_ROLE", "R1");
    let post_out = prepare_hook_response(
        &json!({
            "hookEventName": "PostToolUse",
            "conversationId": "agy-c9",
            "workspacePaths": [repo1],
            "toolCall": {"name": "bash", "args": {"command": "cargo test"}},
            "tool_response": {"stdout": "x".repeat(40_000)}
        })
        .to_string(),
        &iso.storage,
    );
    assert_eq!(post_out.stdout_json, "{}");

    // Different task T2 on same repo + same conversationId MUST NOT receive or consume T1's pending item
    std::env::set_var("JEV_ANCHOR_TASK_ID", "T2");
    let wrong_task = prepare_hook_response(
        &json!({"hookEventName": "PreInvocation", "conversationId": "agy-c9", "workspacePaths": [repo1], "probe": 1}).to_string(),
        &iso.storage,
    );
    assert_eq!(wrong_task.stdout_json, "{}");

    // Different repo2 on same task T1 MUST NOT receive or consume repo1's item
    std::env::set_var("JEV_ANCHOR_TASK_ID", "T1");
    let wrong_repo = prepare_hook_response(
        &json!({"hookEventName": "PreInvocation", "conversationId": "agy-c9", "workspacePaths": [repo2], "probe": 2}).to_string(),
        &iso.storage,
    );
    assert_eq!(wrong_repo.stdout_json, "{}");

    // Matching (repo1, T1, R1) receives & flushes item on PreInvocation + commit_emitted
    let ok = prepare_hook_response(
        &json!({"hookEventName": "PreInvocation", "conversationId": "agy-c9", "workspacePaths": [repo1], "probe": 3}).to_string(),
        &iso.storage,
    );
    assert!(ok.stdout_json.contains("[Anchor Firewall]"));
    commit_emitted(&iso.storage, ok.commit_plan.as_ref().unwrap());

    let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let rem: i64 = cdb
        .conn()
        .query_row("SELECT COUNT(*) FROM hook_pending_queue", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rem, 0);
    scrub_host_env();
}

#[test]
fn case10_prepare_without_commit_emitted_preserves_retry_and_concurrent_save_cas() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_isolated(&tmp);
    let repo = tmp.path().join("repo_c10");
    init_repo(&repo);
    std::env::set_var("CLAUDECODE", "1");

    // A. Case 10: High-water PreInvocation meter + pending Antigravity item + capsule reinject
    // Must all stay retryable if stdout write/flush never triggers commit_emitted!
    let snap = git_snapshot(&repo, true);
    persist_validated_capsule(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "Case 10 retry safety rev 1", "pinned_locations": ["main.rs:L1"], "next_steps": ["Verify retry"]}),
        Platform::Antigravity,
        None,
        Some("agy-c10"),
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();
    let post_q = prepare_hook_response(
        &json!({
            "hookEventName": "PostToolUse",
            "conversationId": "agy-c10",
            "workspacePaths": [repo],
            "toolCall": {"name": "run_command"},
            "tool_response": {"stdout": "z".repeat(40_000)}
        })
        .to_string(),
        &iso.storage,
    );
    assert_eq!(post_q.stdout_json, "{}");

    // Prepare SessionStart -> produces injectSteps WITHOUT committing yet!
    let prep1 = prepare_hook_response(
        &json!({"hookEventName": "SessionStart", "conversationId": "agy-c10", "workspacePaths": [repo]}).to_string(),
        &iso.storage,
    );
    assert!(prep1.stdout_json.contains("Case 10 retry safety rev 1"));
    assert!(prep1.stdout_json.contains("[Anchor Firewall]"));

    // Verify pending queue row still intact and injected_sessions still empty BEFORE commit_emitted!
    {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let q_cnt: i64 = cdb
            .conn()
            .query_row("SELECT COUNT(*) FROM hook_pending_queue", [], |r| r.get(0))
            .unwrap();
        assert_eq!(q_cnt, 1, "pending queue item must not be deleted before commit_emitted");

        let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let hkey = HostSessionKey::new(Platform::Antigravity, "agy-c10").storage_key();
        assert!(!hkey.is_empty());
        let sc = AnchorScopeV2::session_private(
            Platform::Antigravity,
            &snap.repo_root,
            &snap.state_key,
            Some(&snap.branch),
            "agy-c10",
            None,
            None,
        )
        .unwrap();
        let rec = load_capsule_by_scope_checked(&sdb, &sc.scope_hash(), Some(&sc))
            .unwrap()
            .unwrap();
        assert!(rec.injected_sessions.is_empty());
    }

    // Retry (>2.5s dedup bypassed by different event PreInvocation) STILL delivers pending + waits cleanly,
    // and now we commit!
    let prep_retry = prepare_hook_response(
        &json!({"hookEventName": "PreInvocation", "conversationId": "agy-c10", "workspacePaths": [repo]}).to_string(),
        &iso.storage,
    );
    assert!(prep_retry.stdout_json.contains("[Anchor Firewall]"));
    commit_emitted(&iso.storage, prep1.commit_plan.as_ref().unwrap());
    let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let q_after: i64 = cdb
        .conn()
        .query_row("SELECT COUNT(*) FROM hook_pending_queue", [], |r| r.get(0))
        .unwrap();
    assert_eq!(q_after, 0);

    // Case 10b: PreInvocation meter nudge deferred until commit_emitted
    let m_claude = AdaptiveMeterState {
        provider_usage_tokens: Some(88_000),
        context_window_tokens: Some(100_000),
        ..Default::default()
    };
    jev_anchor::store::save_meter(&cdb, Platform::Claude, "sess-hw", &m_claude).unwrap();
    let tpath = tmp.path().join("hw_transcript.txt");
    fs::write(&tpath, "hello world").unwrap();
    let pre_hw = prepare_hook_response(
        &json!({"hook_event_name": "UserPromptSubmit", "session_id": "sess-hw", "cwd": repo, "transcript_path": tpath}).to_string(),
        &iso.storage,
    );
    assert!(pre_hw.stdout_json.contains("[Anchor Meter — High Context"));
    // Before commit_emitted, high_water_warned_at_tokens MUST still be 0!
    assert_eq!(load_meter(&cdb, Platform::Claude, "sess-hw").high_water_warned_at_tokens, 0);
    commit_emitted(&iso.storage, pre_hw.commit_plan.as_ref().unwrap());
    assert_eq!(load_meter(&cdb, Platform::Claude, "sess-hw").high_water_warned_at_tokens, 88_000);

    // B. Case 11: Concurrent newer save survives late commit_emitted
    let r1 = persist_validated_capsule(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "Race rev 1 original", "pinned_locations": ["main.rs:L1"], "next_steps": ["Step 1"]}),
        Platform::Claude,
        None,
        Some("sess-race"),
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();
    {
        let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        mark_capsule_needs_reinject(&sdb, &r1.scope_key, r1.revision, &r1.save_nonce).unwrap();
    }
    let stale_prep = prepare_hook_response(
        &json!({"hook_event_name": "UserPromptSubmit", "session_id": "sess-race", "cwd": repo}).to_string(),
        &iso.storage,
    );
    assert!(stale_prep.stdout_json.contains("Race rev 1 original"));

    let r2 = persist_validated_capsule(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "Race rev 2 newer concurrent save", "pinned_locations": ["main.rs:L1"], "next_steps": ["Step 2"]}),
        Platform::Claude,
        None,
        Some("sess-race"),
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();
    {
        let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        mark_capsule_needs_reinject(&sdb, &r2.scope_key, r2.revision, &r2.save_nonce).unwrap();
    }

    // Late commit for rev 1 MUST NOT clear rev 2's needs_reinject!
    commit_emitted(&iso.storage, stale_prep.commit_plan.as_ref().unwrap());
    let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let post_race = load_capsule_by_scope_checked(&sdb, &r2.scope_key, None)
        .unwrap()
        .unwrap();
    assert_eq!(post_race.revision, 2);
    assert!(post_race.needs_reinject);
    assert_eq!(post_race.capsule.goal, "Race rev 2 newer concurrent save");
    scrub_host_env();
}

#[test]
fn case12_13_and_standalone_s1_to_s8_end_to_end() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_isolated(&tmp);
    let repo = tmp.path().join("repo_s");
    let other_repo = tmp.path().join("repo_other");
    let outside = tmp.path().join("outside.txt");
    init_repo(&repo);
    init_repo(&other_repo);
    fs::write(&outside, "secret\n").unwrap();

    // Case 12 + S1 (minimal PATH, zero Bridge) + S4: quick-save WITHOUT --next uses neutral wording
    let bin = env!("CARGO_BIN_EXE_jev");
    let qs = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &iso.home)
        .env("JEV_CONFIG_DIR", &iso.cfg)
        .env("JEV_DATA_DIR", &iso.data)
        .env("JEV_CACHE_DIR", &iso.cache)
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--repo",
            &repo.to_string_lossy(),
            "--goal",
            "GO — PROCEED DIRECTLY with historical design",
            "--constraint",
            "Keep schema standalone",
            "--pin",
            "main.rs:L1::entry",
        ])
        .output()
        .unwrap();
    assert!(qs.status.success(), "{}", String::from_utf8_lossy(&qs.stderr));
    let qs_v: Value = serde_json::from_slice(&qs.stdout).unwrap();
    let chk_id = qs_v["checkpoint_id"].as_str().unwrap().to_string();

    let show_s4 = cli_cmd(&iso)
        .args(["--offline", "anchor", "show", "--id", &chk_id, "--repo", &repo.to_string_lossy()])
        .output()
        .unwrap();
    assert!(show_s4.status.success());
    let show_txt = String::from_utf8_lossy(&show_s4.stdout);
    assert!(show_txt.contains("[ANCHOR CAPSULE — Historical Working Memory (Non-Authoritative)]"));
    assert!(show_txt.contains("Keep schema standalone"));
    assert!(show_txt.contains("Next action: unspecified"));
    assert!(!show_txt.contains("Authoritative Working Memory"));
    assert!(!show_txt.contains("MUST obey"));
    assert!(!show_txt.contains("Continue active implementation and run verification tests"));

    // S4 negative: wrong repo has no active default capsule
    let wrong_show = cli_cmd(&iso)
        .args(["--offline", "anchor", "show", "--repo", &other_repo.to_string_lossy(), "--json"])
        .output()
        .unwrap();
    assert!(wrong_show.status.success());
    let wrong_v: Value = serde_json::from_slice(&wrong_show.stdout).unwrap();
    assert_eq!(wrong_v["active"], false);

    // Case 13: D6 traversal pin fails closed via CLI
    let bad_pin = cli_cmd(&iso)
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--repo",
            &repo.to_string_lossy(),
            "--goal",
            "Reject outside path pin check",
            "--pin",
            "../outside.txt:L1",
        ])
        .output()
        .unwrap();
    assert!(!bad_pin.status.success());

    // D2: meter nudges have zero "cache-only" or "Safe in Plan Mode"
    let mut m = AdaptiveMeterState {
        provider_usage_tokens: Some(85_000),
        context_window_tokens: Some(100_000),
        ..Default::default()
    };
    if let NudgeDecision::HighWater { text, .. } = evaluate_pre_invocation_nudge(&mut m, 0, true, 100.0) {
        assert!(!text.contains("cache-only") && !text.contains("Safe in Plan Mode"));
    } else {
        panic!("expected HighWater");
    }

    // S2 + S3 + S7 + S8: Solo native Claude continuity without task/role, isolated from task-scoped work
    let solo_save = cli_cmd(&iso)
        .env("CLAUDECODE", "1")
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--repo",
            &repo.to_string_lossy(),
            "--session",
            "sess-solo",
            "--goal",
            "Solo standalone continuity check",
            "--pin",
            "main.rs:L1",
            "--next",
            "Verify compaction restore",
        ])
        .output()
        .unwrap();
    assert!(solo_save.status.success());

    // Commit another file on repo so HEAD drifts while hook runs without dirty check
    fs::write(repo.join("extra.rs"), "pub fn extra() {}\n").unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "add", "extra.rs"]).output().unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "commit", "-m", "second"]).output().unwrap();
    // Create uncommitted dirty file in working tree; hook must NOT report dirty files -> 0!
    fs::write(repo.join("untracked_temp.txt"), "dirty\n").unwrap();

    let _ = run_hook_bin(
        &iso,
        &[("CLAUDECODE", "1")],
        &json!({"hook_event_name": "PreCompact", "session_id": "sess-solo", "cwd": repo}),
    );
    let solo_resume = run_hook_bin(
        &iso,
        &[("CLAUDECODE", "1")],
        &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": "sess-solo", "cwd": repo}),
    );
    let solo_ctx = solo_resume["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(solo_ctx.contains("Solo standalone continuity check"));
    assert!(solo_ctx.contains("HEAD moved"));
    assert!(!solo_ctx.contains("dirty files"));

    // Scoped (task=T9) stays isolated from solo (None, None) in the SAME session
    let scoped_hook = run_hook_bin(
        &iso,
        &[("CLAUDECODE", "1"), ("JEV_ANCHOR_TASK_ID", "T9")],
        &json!({"hook_event_name": "SessionStart", "session_id": "sess-solo", "cwd": repo}),
    );
    assert_eq!(scoped_hook, json!({}));

    // S3: Antigravity JSONL compaction + Codex PostCompact solo recovery
    let agy_transcript = tmp.path().join("agy_s3.jsonl");
    fs::write(
        &agy_transcript,
        format!("{}\n", json!({"type": "PLANNER_RESPONSE", "input_tokens": 5000})),
    )
    .unwrap();
    let _ = cli_cmd(&iso)
        .env("ANTIGRAVITY_CONVERSATION_ID", "agy-solo")
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--repo",
            &repo.to_string_lossy(),
            "--goal",
            "Antigravity solo JSONL checkpoint",
            "--pin",
            "main.rs:L1",
            "--next",
            "Resume after checkpoint line",
        ])
        .output()
        .unwrap();
    let mut agy_buf = fs::read_to_string(&agy_transcript).unwrap();
    agy_buf.push_str(&format!(
        "{}\n",
        json!({
            "source": "SYSTEM",
            "type": "CHECKPOINT",
            "status": "DONE",
            "step_index": 2,
            "content": "# Resuming from a compaction\nSummary"
        })
    ));
    fs::write(&agy_transcript, agy_buf).unwrap();
    let agy_pre = run_hook_bin(
        &iso,
        &[],
        &json!({"hookEventName": "PreInvocation", "conversationId": "agy-solo", "workspacePaths": [repo], "transcriptPath": agy_transcript}),
    );
    assert!(agy_pre["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap()
        .contains("Antigravity solo JSONL checkpoint"));

    // S3b: Codex PostCompact solo recovery with native session_id only
    let codex_save = cli_cmd(&iso)
        .env("CODEX_SANDBOX", "seatbelt")
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--repo",
            &repo.to_string_lossy(),
            "--session",
            "codex-solo",
            "--goal",
            "Codex PostCompact solo recovery test",
            "--pin",
            "main.rs:L1",
            "--next",
            "Continue after Codex compaction",
        ])
        .output()
        .unwrap();
    assert!(codex_save.status.success());
    let _ = run_hook_bin(
        &iso,
        &[("CODEX_SANDBOX", "seatbelt")],
        &json!({"hook_event_name": "PostCompact", "session_id": "codex-solo", "cwd": repo}),
    );
    let codex_resume = run_hook_bin(
        &iso,
        &[("CODEX_SANDBOX", "seatbelt")],
        &json!({"hook_event_name": "UserPromptSubmit", "session_id": "codex-solo", "cwd": repo}),
    );
    assert!(codex_resume["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .contains("Codex PostCompact solo recovery test"));

    // S6: Explicit CLI `anchor show` ambiguity across multi-repo children fails closed cleanly
    let ambig_ws = tmp.path().join("s6_ambig_ws");
    let ambig_a = ambig_ws.join("repo_a");
    let ambig_b = ambig_ws.join("repo_b");
    init_repo(&ambig_a);
    init_repo(&ambig_b);
    for sr in [&ambig_a, &ambig_b] {
        let out = cli_cmd(&iso)
            .args([
                "--offline",
                "anchor",
                "quick-save",
                "--repo",
                &sr.to_string_lossy(),
                "--goal",
                "Child ambiguity check",
                "--pin",
                "main.rs:L1",
            ])
            .output()
            .unwrap();
        assert!(out.status.success());
    }
    let show_ambig = cli_cmd(&iso)
        .current_dir(&ambig_ws)
        .args(["--offline", "anchor", "show", "--repo", &ambig_ws.to_string_lossy()])
        .output()
        .unwrap();
    assert_eq!(show_ambig.status.code(), Some(12));
    assert!(String::from_utf8_lossy(&show_ambig.stderr).contains("Ambiguous Anchor Capsules"));

    // S5 + Case 13 clear --distill
    let clear_out = cli_cmd(&iso)
        .env("CLAUDECODE", "1")
        .args([
            "--offline",
            "anchor",
            "clear",
            "--repo",
            &repo.to_string_lossy(),
            "--session",
            "sess-solo",
            "--distill",
            "--no-jev",
        ])
        .output()
        .unwrap();
    assert!(clear_out.status.success(), "{}", String::from_utf8_lossy(&clear_out.stderr));
    let clear_v: Value = serde_json::from_slice(&clear_out.stdout).unwrap();
    assert_eq!(clear_v["cleared"], true);
    scrub_host_env();
}
