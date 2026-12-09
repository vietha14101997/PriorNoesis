use priornoesis_anchor::meter::{evaluate_pre_invocation_nudge, AdaptiveMeterState, NudgeDecision};
use priornoesis_anchor::store::{
    claim_capsule_into_scope_v2, load_capsule_by_scope_checked, load_meter, load_shadow_state,
    mark_capsule_needs_reinject, persist_validated_capsule, persist_validated_capsule_v2,
    ClaimOptions, ClaimOutcome, PersistOptions,
};
use priornoesis_anchor::AnchorError;
use priornoesis_core::git::git_snapshot;
use priornoesis_core::{AnchorScopeV2, HostSessionKey, Platform};
use priornoesis_graph::UnifiedSymbolResolver;
use priornoesis_hooks::{commit_emitted, dispatch_hook_to_writer, prepare_hook_response, HookEmitOutcome};
use priornoesis_memory::store::{upsert_memory_shard, UpsertRequest};
use priornoesis_memory::{ShardKind, ShardScope};
use priornoesis_storage::{LockWaitBudget, StorageManager, StoragePaths};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, Write};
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
        "CODEX_THREAD_ID",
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
    std::env::set_var("XDG_CONFIG_HOME", &cfg);
    std::env::set_var("XDG_DATA_HOME", &data);
    std::env::set_var("XDG_CACHE_HOME", &cache);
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
    let bin = env!("CARGO_BIN_EXE_priornoesis");
    let mut cmd = Command::new(bin);
    cmd.env_clear();
    if let Ok(path) = std::env::var("PATH") {
        cmd.env("PATH", path);
    }
    if let Ok(tmp) = std::env::var("TMPDIR") {
        cmd.env("TMPDIR", tmp);
    }
    cmd.env("HOME", &iso.home)
        .env("XDG_CONFIG_HOME", &iso.cfg)
        .env("XDG_DATA_HOME", &iso.data)
        .env("XDG_CACHE_HOME", &iso.cache)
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

fn run_git_checked(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git -C {} {:?} failed: {}",
        dir.display(),
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_repo(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    run_git_checked(dir, &["init", "-b", "main"]);
    run_git_checked(dir, &["config", "user.email", "t@e.com"]);
    run_git_checked(dir, &["config", "user.name", "T"]);
    fs::write(dir.join("main.rs"), "pub fn entry() {}\n").unwrap();
    run_git_checked(dir, &["add", "."]);
    run_git_checked(dir, &["commit", "-m", "init"]);
    let snap = git_snapshot(dir, true);
    assert!(snap.is_direct_git && !snap.head_sha.is_empty());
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

    // 2. Claiming an untargeted ManualUnbound checkpoint MUST be rejected;
    // an explicit TargetedHandoff staged for (claude, sess-B) CAN be claimed into Claude `sess-B`
    let unauth_claim = cli_cmd(&iso)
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
    assert!(!unauth_claim.status.success());

    let targeted_out = cli_cmd(&iso)
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--repo",
            &repo.to_string_lossy(),
            "--target-platform",
            "claude",
            "--target-session",
            "sess-B",
            "--goal",
            "Targeted CLI handoff staged for sess-B",
            "--pin",
            "main.rs:L1",
        ])
        .output()
        .unwrap();
    assert!(targeted_out.status.success(), "{}", String::from_utf8_lossy(&targeted_out.stderr));
    let targeted_v: Value = serde_json::from_slice(&targeted_out.stdout).unwrap();
    let handoff_id = targeted_v["checkpoint_id"].as_str().unwrap().to_string();
    let handoff_rev = targeted_v["revision"].as_i64().unwrap().to_string();
    let handoff_nonce = targeted_v["save_nonce"].as_str().unwrap().to_string();

    let claim_out = cli_cmd(&iso)
        .env("CLAUDECODE", "1")
        .args([
            "--offline",
            "anchor",
            "claim",
            &handoff_id,
            "--repo",
            &repo.to_string_lossy(),
            "--session",
            "sess-B",
            "--source-revision",
            &handoff_rev,
            "--source-nonce",
            &handoff_nonce,
        ])
        .output()
        .unwrap();
    assert!(claim_out.status.success(), "{}", String::from_utf8_lossy(&claim_out.stderr));
    let claim_stdout = String::from_utf8_lossy(&claim_out.stdout);
    let claim_first_line = claim_stdout.lines().next().unwrap();
    let claim_v: Value = serde_json::from_str(claim_first_line).unwrap();
    assert_eq!(claim_v["claim_outcome"], "created");

    let hook_b = run_hook_bin(
        &iso,
        &[("CLAUDECODE", "1")],
        &json!({"hook_event_name": "UserPromptSubmit", "session_id": "sess-B", "cwd": repo}),
    );
    let ctx_b = hook_b["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(ctx_b.contains("Targeted CLI handoff staged for sess-B"));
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
        &priornoesis_symbol::LegacyV1Resolver::new(),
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
        assert!(res
            .commit_plan
            .as_ref()
            .is_none_or(|p| p.is_silent && p.items.is_empty()));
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
    let sh_cnt: i64 = cdb
        .conn()
        .query_row("SELECT COUNT(*) FROM anchor_shadow_state", [], |r| r.get(0))
        .unwrap();
    assert_eq!(sh_cnt, 0);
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
        let old_ts = priornoesis_core::now_unix_secs() - 72_000.0;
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
        let now_ts = priornoesis_core::now_unix_secs();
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
        let mut stale_sh = priornoesis_anchor::shadow::ShadowState {
            git_state_key: snap.state_key.clone(),
            shadow_edited_files: vec!["main.rs".to_string()],
            shadow_needs_reinject: true,
            shadow_updated_at: stale_shadow_ts,
            ..Default::default()
        };
        stale_sh.bind_scope(&exp_old_scope);
        priornoesis_anchor::store::save_shadow_state(&cdb, &exp_old_scope.scope_hash(), &stale_sh).unwrap();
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
                    priornoesis_core::now_unix_secs(),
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

    // Default list / show --id MUST NOT expose legacy_unresolved without --include-legacy
    let list_default = cli_cmd(&iso)
        .args(["--offline", "anchor", "list", "--repo", &repo.to_string_lossy(), "--json"])
        .output()
        .unwrap();
    assert!(list_default.status.success());
    let list_def_v: Value = serde_json::from_slice(&list_default.stdout).unwrap();
    assert_eq!(list_def_v["count"], 0);

    let show_default = cli_cmd(&iso)
        .args(["--offline", "anchor", "show", "--id", "anchor_legacy_01", "--repo", &repo.to_string_lossy()])
        .output()
        .unwrap();
    assert!(!show_default.status.success());

    // Host session calling --include-legacy MUST be rejected
    let show_host_leg = cli_cmd(&iso)
        .env("CLAUDECODE", "1")
        .args([
            "--offline",
            "anchor",
            "show",
            "--id",
            "anchor_legacy_01",
            "--repo",
            &repo.to_string_lossy(),
            "--session",
            "sess-legacy",
            "--include-legacy",
        ])
        .output()
        .unwrap();
    assert!(!show_host_leg.status.success());
    assert!(String::from_utf8_lossy(&show_host_leg.stderr).contains("LEGACY_RECOVERY_CLI_ONLY"));

    // Unbound CLI list + show --id with --include-legacy inspect read-only WITHOUT replaying Authoritative / MUST obey banner
    let list_out = cli_cmd(&iso)
        .args(["--offline", "anchor", "list", "--repo", &repo.to_string_lossy(), "--include-legacy", "--json"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_v: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_v["count"], 1);
    assert_eq!(list_v["capsules"][0]["scope_kind"], "legacy_unresolved");
    assert_eq!(list_v["capsules"][0]["platform"], "unverified");

    let show_out = cli_cmd(&iso)
        .args(["--offline", "anchor", "show", "--id", "anchor_legacy_01", "--repo", &repo.to_string_lossy(), "--include-legacy"])
        .output()
        .unwrap();
    assert!(show_out.status.success());
    let stdout = String::from_utf8_lossy(&show_out.stdout);
    assert!(stdout.contains("Historical Working Memory (Non-Authoritative)"));
    assert!(stdout.contains("origin=unverified"));
    assert!(stdout.contains("Legacy record with unverified origin"));
    assert!(stdout.contains("Preserve exact API types"));
    assert!(!stdout.contains("Authoritative Working Memory"));
    assert!(!stdout.contains("MUST obey"));

    // `show --json` MUST sanitize nested `record.rendered_markdown` while preserving DB row untouched!
    let show_json = cli_cmd(&iso)
        .args(["--offline", "anchor", "show", "--id", "anchor_legacy_01", "--repo", &repo.to_string_lossy(), "--include-legacy", "--json"])
        .output()
        .unwrap();
    assert!(show_json.status.success());
    let sj_v: Value = serde_json::from_slice(&show_json.stdout).unwrap();
    assert_eq!(sj_v["authority"], "historical_non_authoritative");
    assert_eq!(sj_v["stored_render_version"], 1);
    let nested_md = sj_v["record"]["rendered_markdown"].as_str().unwrap();
    assert!(nested_md.contains("Historical Working Memory (Non-Authoritative)"));
    assert!(!nested_md.contains("Authoritative Working Memory"));
    assert!(!nested_md.contains("MUST obey"));

    let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let stored_raw_md: String = sdb
        .conn()
        .query_row(
            "SELECT rendered_markdown FROM anchor_capsules WHERE scope_key = 'anchor_legacy_01'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored_raw_md, legacy_md, "original SQLite legacy row must remain unmodified");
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
    priornoesis_anchor::store::save_meter(&cdb, Platform::Claude, "sess-hw", &m_claude).unwrap();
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
        mark_capsule_needs_reinject(&sdb, &r1.scope_key, r1.revision, &r1.save_nonce, 0).unwrap();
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
        mark_capsule_needs_reinject(&sdb, &r2.scope_key, r2.revision, &r2.save_nonce, 0).unwrap();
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

    // Case 12 + S1 (standalone minimal PATH) + S4: quick-save WITHOUT --next uses neutral wording
    let bin = env!("CARGO_BIN_EXE_priornoesis");
    let qs = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &iso.home)
        .env("XDG_CONFIG_HOME", &iso.cfg)
        .env("XDG_DATA_HOME", &iso.data)
        .env("XDG_CACHE_HOME", &iso.cache)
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
    assert!(show_txt.contains("- Next action: unspecified\n") || show_txt.ends_with("- Next action: unspecified"));
    assert!(!show_txt.contains("await current user direction"));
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

    // S5 + Case 13: retired clear --distill rejects non-destructively while plain clear succeeds
    let clear_distill = cli_cmd(&iso)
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
    assert_eq!(clear_distill.status.code(), Some(12));
    let cd_v: Value = serde_json::from_slice(&clear_distill.stderr).unwrap();
    assert_eq!(cd_v["ok"], false);
    assert_eq!(cd_v["cleared"], false);
    assert_eq!(cd_v["error_code"], "DISTILL_CLEAR_DECOUPLED");

    let show_preserved = cli_cmd(&iso)
        .env("CLAUDECODE", "1")
        .args([
            "--offline",
            "anchor",
            "show",
            "--repo",
            &repo.to_string_lossy(),
            "--session",
            "sess-solo",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(show_preserved.status.success());
    let sp_v: Value = serde_json::from_slice(&show_preserved.stdout).unwrap();
    assert_eq!(sp_v["active"], true);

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
        ])
        .output()
        .unwrap();
    assert!(clear_out.status.success(), "{}", String::from_utf8_lossy(&clear_out.stderr));
    let clear_v: Value = serde_json::from_slice(&clear_out.stdout).unwrap();
    assert_eq!(clear_v["cleared"], true);
    scrub_host_env();
}

struct FailOnWriteWriter;
impl Write for FailOnWriteWriter {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "simulated write failure"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct FailOnFlushWriter {
    written: Vec<u8>,
}
impl FailOnFlushWriter {
    fn new() -> Self {
        Self { written: Vec::new() }
    }
}
impl Write for FailOnFlushWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.written.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "simulated flush failure"))
    }
}

#[test]
fn c1_claim_authorization_and_boundary_rejections() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_isolated(&tmp);
    let repo1 = tmp.path().join("repo_c1_a");
    let repo2 = tmp.path().join("repo_c1_b");
    init_repo(&repo1);
    init_repo(&repo2);
    let snap1 = git_snapshot(&repo1, true);
    let snap2 = git_snapshot(&repo2, true);
    let resolver = priornoesis_symbol::LegacyV1Resolver::new();

    // 1. SessionPrivate (even with handoff=true!) MUST NOT be claimable by another session
    let priv_handoff = persist_validated_capsule(
        &iso.storage,
        &repo1,
        &snap1,
        &json!({"goal": "Private capsule with bare handoff flag", "pinned_locations": ["main.rs:L1"], "next_steps": ["Protect"]}),
        Platform::Claude,
        None,
        Some("sess-owner"),
        None,
        true,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();
    assert!(matches!(
        claim_capsule_into_scope_v2(
            &iso.storage,
            priv_handoff.checkpoint_id_or_key(),
            &snap1,
            Platform::Claude,
            "sess-other",
            None,
            None,
            &ClaimOptions::for_source_generation(priv_handoff.revision, &priv_handoff.save_nonce),
        ),
        Err(AnchorError::Unauthorized(_))
    ));

    // 2. ManualUnbound (with handoff=true) MUST NOT be claimable across sessions
    let unbound = persist_validated_capsule(
        &iso.storage,
        &repo1,
        &snap1,
        &json!({"goal": "Unbound capsule with handoff flag", "pinned_locations": ["main.rs:L1"], "next_steps": ["Deny"]}),
        Platform::Cli,
        None,
        None,
        None,
        true,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();
    assert!(matches!(
        claim_capsule_into_scope_v2(
            &iso.storage,
            unbound.checkpoint_id_or_key(),
            &snap1,
            Platform::Codex,
            "sess-codex",
            None,
            None,
            &ClaimOptions::for_source_generation(unbound.revision, &unbound.save_nonce),
        ),
        Err(AnchorError::Unauthorized(_))
    ));

    // 3. TargetedHandoff staged for (codex, sess-rx, task=T1, role=R1)
    let targeted = persist_validated_capsule_v2(
        &iso.storage,
        &repo1,
        &snap1,
        &json!({"goal": "Targeted handoff strictly for codex sess-rx", "pinned_locations": ["main.rs:L1"], "next_steps": ["Claim"]}),
        Platform::Claude,
        Some("T1"),
        Some("sess-tx"),
        Some("R1"),
        PersistOptions {
            verify_pins: true,
            force: false,
            handoff: true,
            target_platform: Some(Platform::Codex),
            target_session_id: Some("sess-rx".to_string()),
            source_kind: "manual_quick".to_string(),
        },
        None,
        &resolver,
    )
    .unwrap();

    for err_res in [
        // Wrong target platform (even with valid source generation)
        claim_capsule_into_scope_v2(&iso.storage, targeted.checkpoint_id_or_key(), &snap1, Platform::Claude, "sess-rx", Some("T1"), Some("R1"), &ClaimOptions::for_source_generation(targeted.revision, &targeted.save_nonce)),
        // Wrong target session
        claim_capsule_into_scope_v2(&iso.storage, targeted.checkpoint_id_or_key(), &snap1, Platform::Codex, "sess-wrong", Some("T1"), Some("R1"), &ClaimOptions::for_source_generation(targeted.revision, &targeted.save_nonce)),
        // Wrong task
        claim_capsule_into_scope_v2(&iso.storage, targeted.checkpoint_id_or_key(), &snap1, Platform::Codex, "sess-rx", Some("T2"), Some("R1"), &ClaimOptions::for_source_generation(targeted.revision, &targeted.save_nonce)),
        // Wrong role
        claim_capsule_into_scope_v2(&iso.storage, targeted.checkpoint_id_or_key(), &snap1, Platform::Codex, "sess-rx", Some("T1"), Some("R2"), &ClaimOptions::for_source_generation(targeted.revision, &targeted.save_nonce)),
        // Wrong repo/worktree
        claim_capsule_into_scope_v2(&iso.storage, targeted.checkpoint_id_or_key(), &snap2, Platform::Codex, "sess-rx", Some("T1"), Some("R1"), &ClaimOptions::for_source_generation(targeted.revision, &targeted.save_nonce)),
    ] {
        assert!(matches!(err_res, Err(AnchorError::Unauthorized(_))));
    }

    // Exact match succeeds without org roles if standalone targeted handoff omits task/role
    let solo_handoff = persist_validated_capsule_v2(
        &iso.storage,
        &repo1,
        &snap1,
        &json!({"goal": "Standalone targeted handoff without roles", "pinned_locations": ["main.rs:L1"], "next_steps": ["Resume"]}),
        Platform::Cli,
        None,
        None,
        None,
        PersistOptions {
            verify_pins: true,
            force: false,
            handoff: true,
            target_platform: Some(Platform::Devin),
            target_session_id: Some("dev-rx".to_string()),
            source_kind: "manual_quick".to_string(),
        },
        None,
        &resolver,
    )
    .unwrap();
    let ok = claim_capsule_into_scope_v2(
        &iso.storage,
        solo_handoff.checkpoint_id_or_key(),
        &snap1,
        Platform::Devin,
        "dev-rx",
        None,
        None,
        &ClaimOptions::for_source_generation(solo_handoff.revision, &solo_handoff.save_nonce),
    )
    .unwrap();
    assert_eq!(ok.outcome, ClaimOutcome::Created);
    assert!(ok.record.claimed_from.as_deref().unwrap().contains("rev=1|nonce="));

    // 4. LegacyUnresolved row (even if handoff=1 and target matches) MUST be rejected as Unauthorized
    let legacy_row = persist_validated_capsule(
        &iso.storage,
        &repo1,
        &snap1,
        &json!({"goal": "Legacy unresolved claim rejection", "pinned_locations": ["main.rs:L1"], "next_steps": ["Deny"]}),
        Platform::Cli,
        None,
        None,
        None,
        true,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();
    let exp_handoff = persist_validated_capsule_v2(
        &iso.storage,
        &repo1,
        &snap1,
        &json!({"goal": "Expired targeted handoff", "pinned_locations": ["main.rs:L1"], "next_steps": ["Deny"]}),
        Platform::Cli,
        None,
        None,
        None,
        PersistOptions {
            verify_pins: true,
            force: false,
            handoff: true,
            target_platform: Some(Platform::Devin),
            target_session_id: Some("dev-rx".to_string()),
            source_kind: "manual_quick".to_string(),
        },
        None,
        &resolver,
    )
    .unwrap();
    {
        let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute(
                "UPDATE anchor_capsules SET scope_kind = 'legacy_unresolved', target_platform = 'devin', target_session_id = 'dev-rx' WHERE scope_key = ?1",
                params![legacy_row.scope_key],
            )
            .unwrap();
        sdb.conn()
            .execute(
                "UPDATE anchor_capsules SET saved_at = 1.0 WHERE scope_key = ?1",
                params![exp_handoff.scope_key],
            )
            .unwrap();
    }
    assert!(matches!(
        claim_capsule_into_scope_v2(
            &iso.storage,
            legacy_row.checkpoint_id_or_key(),
            &snap1,
            Platform::Devin,
            "dev-rx",
            None,
            None,
            &ClaimOptions::for_source_generation(legacy_row.revision, &legacy_row.save_nonce),
        ),
        Err(AnchorError::Unauthorized(_))
    ));
    assert!(matches!(
        claim_capsule_into_scope_v2(
            &iso.storage,
            exp_handoff.checkpoint_id_or_key(),
            &snap1,
            Platform::Devin,
            "dev-rx",
            None,
            None,
            &ClaimOptions::for_source_generation(exp_handoff.revision, &exp_handoff.save_nonce),
        ),
        Err(AnchorError::Unauthorized(_))
    ));
    scrub_host_env();
}

#[test]
fn c2_destination_preservation_idempotence_and_clear_anti_zombie() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_isolated(&tmp);
    let repo = tmp.path().join("repo_c2_atomic");
    init_repo(&repo);
    let snap = git_snapshot(&repo, true);
    let resolver = priornoesis_symbol::LegacyV1Resolver::new();

    // Pre-existing destination capsule in Claude sess-dest
    let existing_dest = persist_validated_capsule(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "Pre-existing destination working memory", "pinned_locations": ["main.rs:L1"], "next_steps": ["Keep existing"]}),
        Platform::Claude,
        None,
        Some("sess-dest"),
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();

    // Stage TargetedHandoff v1 -> claim WITHOUT --replace MUST preserve existing destination
    let src_v1 = persist_validated_capsule_v2(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "Incoming targeted handoff r1", "pinned_locations": ["main.rs:L1"], "next_steps": ["Replace only explicitly"]}),
        Platform::Cli,
        None,
        None,
        None,
        PersistOptions {
            verify_pins: true,
            force: false,
            handoff: true,
            target_platform: Some(Platform::Claude),
            target_session_id: Some("sess-dest".to_string()),
            source_kind: "manual_quick".to_string(),
        },
        None,
        &resolver,
    )
    .unwrap();

    let blocked = claim_capsule_into_scope_v2(
        &iso.storage,
        src_v1.checkpoint_id_or_key(),
        &snap,
        Platform::Claude,
        "sess-dest",
        None,
        None,
        &ClaimOptions::for_source_generation(src_v1.revision, &src_v1.save_nonce),
    );
    assert!(matches!(blocked, Err(AnchorError::DestinationExists(_))));

    let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let dest_after_block = load_capsule_by_scope_checked(&sdb, &existing_dest.scope_key, None)
        .unwrap()
        .unwrap();
    assert_eq!(dest_after_block.capsule.goal, "Pre-existing destination working memory");
    drop(sdb);

    // Explicit --replace replaces destination atomically and records provenance without mutating source.injected_sessions
    let replaced = claim_capsule_into_scope_v2(
        &iso.storage,
        src_v1.checkpoint_id_or_key(),
        &snap,
        Platform::Claude,
        "sess-dest",
        None,
        None,
        &ClaimOptions {
            expected_source_revision: Some(src_v1.revision),
            expected_source_save_nonce: Some(src_v1.save_nonce.clone()),
            replace_existing: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(replaced.outcome, ClaimOutcome::Replaced);
    assert_eq!(replaced.record.revision, 2);
    assert_eq!(replaced.record.capsule.goal, "Incoming targeted handoff r1");

    // Repeated claim of exact same source generation is idempotent non-destructive
    let idemp = claim_capsule_into_scope_v2(
        &iso.storage,
        src_v1.checkpoint_id_or_key(),
        &snap,
        Platform::Claude,
        "sess-dest",
        None,
        None,
        &ClaimOptions::for_source_generation(src_v1.revision, &src_v1.save_nonce),
    )
    .unwrap();
    assert_eq!(idemp.outcome, ClaimOutcome::AlreadyClaimedSameGeneration);
    assert_eq!(idemp.record.revision, 2);

    // Clear claimed destination -> claimed source r1 must NOT zombie-reinject on SessionStart or SessionStart(compact)!
    let clear_out = cli_cmd(&iso)
        .env("CLAUDECODE", "1")
        .args(["--offline", "anchor", "clear", "--repo", &repo.to_string_lossy(), "--session", "sess-dest"])
        .output()
        .unwrap();
    assert!(clear_out.status.success());
    let hook_after_clear = run_hook_bin(
        &iso,
        &[("CLAUDECODE", "1")],
        &json!({"hook_event_name": "SessionStart", "session_id": "sess-dest", "cwd": repo}),
    );
    assert_eq!(hook_after_clear, json!({}), "claimed-then-cleared handoff must not zombie-reinject");
    let _ = run_hook_bin(
        &iso,
        &[("CLAUDECODE", "1")],
        &json!({"hook_event_name": "PreCompact", "session_id": "sess-dest", "cwd": repo}),
    );
    let compact_after_clear = run_hook_bin(
        &iso,
        &[("CLAUDECODE", "1")],
        &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": "sess-dest", "cwd": repo}),
    );
    assert_eq!(compact_after_clear, json!({}), "cleared scope must stay clear on compact SessionStart");

    // Re-seed destination in sess-dest, advance source targeted handoff to r2 ->
    // wrong expected_source_revision returns GenerationMismatch,
    // and claiming r2 without --replace returns DestinationExists while preserving destination
    let _reseeded = persist_validated_capsule(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "Reseeded destination working memory", "pinned_locations": ["main.rs:L1"], "next_steps": ["Keep reseeded"]}),
        Platform::Claude,
        None,
        Some("sess-dest"),
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();
    let src_v2 = persist_validated_capsule_v2(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "Incoming targeted handoff r2", "pinned_locations": ["main.rs:L1"], "next_steps": ["Verify CAS"]}),
        Platform::Cli,
        None,
        None,
        None,
        PersistOptions {
            verify_pins: true,
            force: false,
            handoff: true,
            target_platform: Some(Platform::Claude),
            target_session_id: Some("sess-dest".to_string()),
            source_kind: "manual_quick".to_string(),
        },
        None,
        &resolver,
    )
    .unwrap();
    assert_eq!(src_v2.revision, 2);
    assert!(matches!(
        claim_capsule_into_scope_v2(
            &iso.storage,
            src_v2.checkpoint_id_or_key(),
            &snap,
            Platform::Claude,
            "sess-dest",
            None,
            None,
            &ClaimOptions::for_source_generation(1, &src_v2.save_nonce),
        ),
        Err(AnchorError::GenerationMismatch(_))
    ));
    assert!(matches!(
        claim_capsule_into_scope_v2(
            &iso.storage,
            src_v2.checkpoint_id_or_key(),
            &snap,
            Platform::Claude,
            "sess-dest",
            None,
            None,
            &ClaimOptions::for_source_generation(src_v2.revision, &src_v2.save_nonce),
        ),
        Err(AnchorError::DestinationExists(_))
    ));
    {
        let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let dest_kept = load_capsule_by_scope_checked(&sdb, &existing_dest.scope_key, None)
            .unwrap()
            .unwrap();
        assert_eq!(dest_kept.capsule.goal, "Reseeded destination working memory");
    }
    scrub_host_env();
}

#[test]
fn c3_explicit_list_show_id_and_status_respect_disclosure_boundaries() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_isolated(&tmp);
    let repo = tmp.path().join("repo_c3_acl");
    init_repo(&repo);
    let snap = git_snapshot(&repo, true);

    let priv_a = persist_validated_capsule(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "Confidential plan for session A", "pinned_locations": ["main.rs:L1"], "next_steps": ["Only A"]}),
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
    persist_validated_capsule(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "Standalone unbound checkpoint", "pinned_locations": ["main.rs:L1"], "next_steps": ["CLI only"]}),
        Platform::Cli,
        None,
        None,
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();

    // Unbound CLI list --all must see ONLY ManualUnbound, NOT sess-A's private checkpoint
    let list_cli = cli_cmd(&iso)
        .args(["--offline", "anchor", "list", "--repo", &repo.to_string_lossy(), "--all", "--json"])
        .output()
        .unwrap();
    assert!(list_cli.status.success());
    let cli_v: Value = serde_json::from_slice(&list_cli.stdout).unwrap();
    assert_eq!(cli_v["count"], 1);
    assert_eq!(cli_v["capsules"][0]["scope_kind"], "manual_unbound");

    // sess-B list --all must see ZERO of sess-A's private checkpoints
    let list_b = cli_cmd(&iso)
        .env("CLAUDECODE", "1")
        .args(["--offline", "anchor", "list", "--repo", &repo.to_string_lossy(), "--session", "sess-B", "--all", "--json"])
        .output()
        .unwrap();
    assert!(list_b.status.success());
    let b_v: Value = serde_json::from_slice(&list_b.stdout).unwrap();
    assert_eq!(b_v["count"], 0);

    // `show --id <priv_a>` from sess-B or unbound CLI MUST fail closed without leaking payload
    for args in [
        vec!["--offline", "anchor", "show", "--id", priv_a.checkpoint_id_or_key(), "--repo", repo.to_str().unwrap()],
        vec!["--offline", "anchor", "show", "--id", priv_a.checkpoint_id_or_key(), "--repo", repo.to_str().unwrap(), "--platform", "claude", "--session", "sess-B"],
    ] {
        let out = cli_cmd(&iso).args(&args).output().unwrap();
        assert!(!out.status.success());
        let err_s = String::from_utf8_lossy(&out.stderr);
        assert!(err_s.contains("ACCESS_DENIED"));
        assert!(!String::from_utf8_lossy(&out.stdout).contains("Confidential plan for session A"));
    }

    // `show --id <priv_a>` from matching caller (claude, sess-A) succeeds
    let show_ok = cli_cmd(&iso)
        .env("CLAUDECODE", "1")
        .args(["--offline", "anchor", "show", "--id", priv_a.checkpoint_id_or_key(), "--repo", &repo.to_string_lossy(), "--session", "sess-A"])
        .output()
        .unwrap();
    assert!(show_ok.status.success());
    assert!(String::from_utf8_lossy(&show_ok.stdout).contains("Confidential plan for session A"));

    // Unbound `status` creates/reads zero "default" meter rows
    let st_out = cli_cmd(&iso)
        .args(["--offline", "anchor", "status", "--repo", &repo.to_string_lossy()])
        .output()
        .unwrap();
    assert!(st_out.status.success());
    let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let def_m: i64 = cdb
        .conn()
        .query_row("SELECT COUNT(*) FROM anchor_meters WHERE session_id = 'default'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(def_m, 0);
    scrub_host_env();
}

#[test]
fn c4_actual_emission_failures_and_generation_safe_retry() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_isolated(&tmp);
    std::env::set_var("CLAUDECODE", "1");
    let repo = tmp.path().join("repo_c4");
    init_repo(&repo);
    let snap = git_snapshot(&repo, true);
    let resolver = UnifiedSymbolResolver::new();

    // 1. Antigravity transcript compaction + pending queue + FailOnWriteWriter & FailOnFlushWriter
    let tpath = tmp.path().join("agy_c4.jsonl");
    fs::write(&tpath, format!("{}\n", json!({"type": "PLANNER_RESPONSE", "input_tokens": 2000}))).unwrap();

    persist_validated_capsule(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "C4 lossless retry across write/flush errors", "pinned_locations": ["main.rs:L1"], "next_steps": ["Retry safely"]}),
        Platform::Antigravity,
        None,
        Some("agy-c4"),
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();

    let mut q_buf = Vec::new();
    let q_res = dispatch_hook_to_writer(
        &json!({
            "hookEventName": "PostToolUse",
            "conversationId": "agy-c4",
            "workspacePaths": [repo],
            "toolCall": {"name": "run_command"},
            "tool_response": {"stdout": "w".repeat(40_000)}
        })
        .to_string(),
        &iso.storage,
        &resolver,
        &mut q_buf,
    );
    assert_eq!(q_res, HookEmitOutcome::EmittedAndCommitted);

    // Append compaction checkpoint before PreInvocation
    let mut t_content = fs::read_to_string(&tpath).unwrap();
    t_content.push_str(&format!(
        "{}\n",
        json!({"source": "SYSTEM", "type": "CHECKPOINT", "status": "DONE", "step_index": 3, "content": "# Resuming from a compaction\nSummary"})
    ));
    fs::write(&tpath, t_content).unwrap();

    let pre_payload = json!({
        "hookEventName": "PreInvocation",
        "conversationId": "agy-c4",
        "workspacePaths": [repo],
        "transcriptPath": tpath
    })
    .to_string();

    // Write failure MUST NOT consume pending queue, capsule, or dedup
    let mut w_fail = FailOnWriteWriter;
    let wf_res = dispatch_hook_to_writer(&pre_payload, &iso.storage, &resolver, &mut w_fail);
    assert!(matches!(wf_res, HookEmitOutcome::WriteFailed(_)));

    // Flush failure with identical stdin immediately after write failure MUST NOT be deduped OR consume state
    let mut f_fail = FailOnFlushWriter::new();
    let ff_res = dispatch_hook_to_writer(&pre_payload, &iso.storage, &resolver, &mut f_fail);
    assert!(matches!(ff_res, HookEmitOutcome::FlushFailed(_)));
    assert!(!f_fail.written.is_empty());

    {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let q_cnt: i64 = cdb.conn().query_row("SELECT COUNT(*) FROM hook_pending_queue", [], |r| r.get(0)).unwrap();
        assert_eq!(q_cnt, 1);
        assert_eq!(load_meter(&cdb, Platform::Antigravity, "agy-c4").compact_epoch, 1);
    }

    // Immediate clean retry with identical stdin succeeds, delivers both, and consumes pending queue without double epoch bump
    let mut ok_buf = Vec::new();
    let ok_res = dispatch_hook_to_writer(&pre_payload, &iso.storage, &resolver, &mut ok_buf);
    assert_eq!(ok_res, HookEmitOutcome::EmittedAndCommitted);
    let ok_str = String::from_utf8(ok_buf).unwrap();
    assert!(ok_str.contains("C4 lossless retry across write/flush errors"));
    assert!(ok_str.contains("[Anchor Firewall]"));
    {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let q_cnt: i64 = cdb.conn().query_row("SELECT COUNT(*) FROM hook_pending_queue", [], |r| r.get(0)).unwrap();
        assert_eq!(q_cnt, 0);
        assert_eq!(load_meter(&cdb, Platform::Antigravity, "agy-c4").compact_epoch, 1);
    }

    // 2. Shadow concurrency safety: prepare -> concurrent PostToolUse advances shadow_gen -> stale commit preserves new shadow
    let _ = prepare_hook_response(
        &json!({"hook_event_name": "PostToolUse", "session_id": "sess-sh-race", "cwd": repo, "tool_name": "read_file", "tool_input": {"Path": "main.rs"}, "tool_response": {"stdout": "ok"}}).to_string(),
        &iso.storage,
    );
    let _ = prepare_hook_response(
        &json!({"hook_event_name": "PreCompact", "session_id": "sess-sh-race", "cwd": repo}).to_string(),
        &iso.storage,
    );
    let stale_sh_prep = prepare_hook_response(
        &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": "sess-sh-race", "cwd": repo}).to_string(),
        &iso.storage,
    );
    assert!(stale_sh_prep.stdout_json.contains("[AUTO_SHADOW_ANCHOR"));
    // Concurrent PostToolUse updates shadow_gen while stale_sh_prep hasn't committed yet
    let _ = prepare_hook_response(
        &json!({"hook_event_name": "PostToolUse", "session_id": "sess-sh-race", "cwd": repo, "tool_name": "update_focus", "tool_input": {"focus": "Fresh concurrent focus"}, "tool_response": {"stdout": "ok"}}).to_string(),
        &iso.storage,
    );
    commit_emitted(&iso.storage, stale_sh_prep.commit_plan.as_ref().unwrap());
    let sc = AnchorScopeV2::session_private(Platform::Claude, &snap.repo_root, &snap.state_key, Some(&snap.branch), "sess-sh-race", None, None).unwrap();
    {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let sh_after = load_shadow_state(&cdb, &sc.scope_hash());
        assert_eq!(sh_after.shadow_focus, "Fresh concurrent focus");
        assert!(sh_after.shadow_needs_reinject, "stale shadow commit must not clear needs_reinject across shadow_gen change");
    }

    // 3. Pending queue row-ID reuse safety: stale commit referencing id=1 with old item_nonce must NOT delete new item reusing id=1
    let _ = prepare_hook_response(
        &json!({
            "hookEventName": "PostToolUse",
            "conversationId": "agy-rowid",
            "workspacePaths": [repo],
            "toolCall": {"name": "run_command"},
            "tool_response": {"stdout": "x".repeat(40_000)}
        })
        .to_string(),
        &iso.storage,
    );
    let stale_q_prep = prepare_hook_response(
        &json!({"hookEventName": "PreInvocation", "conversationId": "agy-rowid", "workspacePaths": [repo]}).to_string(),
        &iso.storage,
    );
    {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        cdb.conn().execute("DELETE FROM hook_pending_queue", []).unwrap();
        cdb.conn().execute("DELETE FROM sqlite_sequence WHERE name = 'hook_pending_queue'", []).unwrap();
        let hkey = HostSessionKey::new(Platform::Antigravity, "agy-rowid").storage_key();
        cdb.conn()
            .execute(
                "INSERT INTO hook_pending_queue (id, host_session_key, text_hash, item_json, boundary_digest, item_nonce, created_at, expires_at)
                 VALUES (1, ?1, 'new_th', ?2, 'new_bnd', 'fresh_nonce_01', 100.0, 9999999999.0)",
                params![hkey, json!({"text": "Fresh item reusing rowid 1", "action": "hook_anchor_nudge", "skill": "anchor", "repo": repo, "platform": "antigravity", "session_id": "agy-rowid", "compact_epoch": 0, "delivered_shards": [], "channel": "hook_nudge"}).to_string()],
            )
            .unwrap();
    }
    commit_emitted(&iso.storage, stale_q_prep.commit_plan.as_ref().unwrap());
    {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let rem: i64 = cdb.conn().query_row("SELECT COUNT(*) FROM hook_pending_queue WHERE item_nonce = 'fresh_nonce_01'", [], |r| r.get(0)).unwrap();
        assert_eq!(rem, 1, "reused row_id with fresh item_nonce must survive stale commit");
    }

    // 4. Stale meter and capsule commit across compaction epoch must not erase newer epoch or observations
    let cap_meter = persist_validated_capsule(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "Meter epoch CAS test", "pinned_locations": ["main.rs:L1"], "next_steps": ["Verify"]}),
        Platform::Claude,
        None,
        Some("sess-meter-ep"),
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();
    let _ = prepare_hook_response(&json!({"hook_event_name": "PreCompact", "session_id": "sess-meter-ep", "cwd": repo}).to_string(), &iso.storage);
    let prep_ep1 = prepare_hook_response(&json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": "sess-meter-ep", "cwd": repo}).to_string(), &iso.storage);
    // Concurrent second PreCompact + tool observation advances compact_epoch to 2 and tool_calls to 1
    let _ = prepare_hook_response(&json!({"hook_event_name": "PreCompact", "session_id": "sess-meter-ep", "cwd": repo}).to_string(), &iso.storage);
    let _ = prepare_hook_response(&json!({"hook_event_name": "PostToolUse", "session_id": "sess-meter-ep", "cwd": repo, "tool_name": "read_file", "tool_input": {"Path": "main.rs"}, "tool_response": {"stdout": "ok"}}).to_string(), &iso.storage);
    commit_emitted(&iso.storage, prep_ep1.commit_plan.as_ref().unwrap());
    let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let m_after = load_meter(&cdb, Platform::Claude, "sess-meter-ep");
    assert_eq!(m_after.compact_epoch, 2);
    assert_eq!(m_after.tool_calls, 1, "stale ResetAfterInject from epoch 1 must not erase epoch 2 tool_calls");
    let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let cap_after = load_capsule_by_scope_checked(&sdb, &cap_meter.scope_key, None)
        .unwrap()
        .unwrap();
    assert!(
        cap_after.needs_reinject,
        "stale CapsuleCommitOp from epoch 1 must not clear epoch-2 needs_reinject"
    );
    scrub_host_env();
}

#[test]
fn c5_memory_recall_preserved_when_anchor_session_missing_default_or_conflicting() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_isolated(&tmp);
    let repo = tmp.path().join("repo_c5");
    init_repo(&repo);
    let resolver = UnifiedSymbolResolver::new();

    upsert_memory_shard(
        &iso.storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Always keep Memory recall isolated from Anchor restrictions".to_string(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: true,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    upsert_memory_shard(
        &iso.storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "entry must stay accessible without session".to_string(),
            anchors_raw: vec![("main.rs".to_string(), Some("entry".to_string()))],
            evidence: Some("main.rs:L1".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: true,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();

    // Missing, "default", and conflicting session identities STILL receive Memory recall cleanly
    for payload in [
        json!({"hook_event_name": "SessionStart", "cwd": repo}),
        json!({"hook_event_name": "SessionStart", "session_id": "default", "cwd": repo}),
        json!({"hookEventName": "PreInvocation", "conversationId": "c1", "session_id": "s2", "workspacePaths": [repo]}),
    ] {
        let mut buf = Vec::new();
        let res = dispatch_hook_to_writer(&payload.to_string(), &iso.storage, &resolver, &mut buf);
        assert_eq!(res, HookEmitOutcome::EmittedAndCommitted);
        let out_s = String::from_utf8(buf).unwrap();
        assert!(out_s.contains("Always keep Memory recall isolated from Anchor restrictions"));
        assert!(!out_s.contains("[ANCHOR CAPSULE"));
    }

    // StandardHook PostToolUse (read_file) without session_id STILL receives file-anchored Memory recall
    let mut file_buf = Vec::new();
    let f_res = dispatch_hook_to_writer(
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "default",
            "cwd": repo,
            "tool_name": "read_file",
            "tool_input": {"Path": "main.rs"},
            "tool_response": {"stdout": "ok"}
        })
        .to_string(),
        &iso.storage,
        &resolver,
        &mut file_buf,
    );
    assert_eq!(f_res, HookEmitOutcome::EmittedAndCommitted);
    assert!(String::from_utf8(file_buf).unwrap().contains("entry must stay accessible without session"));

    let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let def_meters: i64 = cdb.conn().query_row("SELECT COUNT(*) FROM anchor_meters WHERE session_id = 'default'", [], |r| r.get(0)).unwrap();
    let pq_cnt: i64 = cdb.conn().query_row("SELECT COUNT(*) FROM hook_pending_queue", [], |r| r.get(0)).unwrap();
    let sh_cnt: i64 = cdb.conn().query_row("SELECT COUNT(*) FROM anchor_shadow_state", [], |r| r.get(0)).unwrap();
    assert_eq!(def_meters, 0);
    assert_eq!(pq_cnt, 0);
    assert_eq!(sh_cnt, 0);
    scrub_host_env();
}

#[test]
fn q1_mandatory_generation_binding_and_native_receipts() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_isolated(&tmp);
    let repo = tmp.path().join("repo_q1");
    init_repo(&repo);
    let snap = git_snapshot(&repo, true);
    let resolver = priornoesis_symbol::LegacyV1Resolver::new();

    // K. Ordinary standalone non-handoff quick-save works cleanly without target flags or roles
    let priv_save = cli_cmd(&iso)
        .env("CLAUDECODE", "1")
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--compact",
            "--repo",
            &repo.to_string_lossy(),
            "--session",
            "sess-standalone",
            "--goal",
            "Ordinary non-handoff save",
            "--pin",
            "main.rs:L1",
        ])
        .output()
        .unwrap();
    assert!(priv_save.status.success(), "{}", String::from_utf8_lossy(&priv_save.stderr));
    let priv_txt = String::from_utf8_lossy(&priv_save.stdout);
    assert!(priv_txt.contains("ANCHOR_SAVED | id=chk_"));
    assert!(priv_txt.contains("| session_private | r1 |"));
    assert!(!priv_txt.contains("nonce="));

    // J1. Targeted handoff `--compact` save prints usable (id, revision, nonce)
    let compact_handoff = cli_cmd(&iso)
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--compact",
            "--repo",
            &repo.to_string_lossy(),
            "--handoff",
            "--target-platform",
            "claude",
            "--target-session",
            "sess-rx-compact",
            "--goal",
            "Compact handoff gen 1",
            "--pin",
            "main.rs:L1",
        ])
        .output()
        .unwrap();
    assert!(compact_handoff.status.success());
    let compact_s = String::from_utf8_lossy(&compact_handoff.stdout);
    assert!(compact_s.contains("| targeted_handoff | r1 |"));
    assert!(compact_s.contains("| nonce="));
    assert!(compact_s.contains("| target=claude:sess-rx-compact"));
    let parts: Vec<&str> = compact_s.trim().split('|').map(str::trim).collect();
    let cid_compact = parts.iter().find_map(|p| p.strip_prefix("id=")).unwrap().to_string();
    let rev_compact: i64 = parts.iter().find_map(|p| p.strip_prefix("r")).unwrap().parse().unwrap();
    let nonce_compact = parts.iter().find_map(|p| p.strip_prefix("nonce=")).unwrap().to_string();
    assert_eq!(nonce_compact.len(), 32);

    // B & C via CLI: missing both or missing either or malformed nonce rejected cleanly
    for bad_args in [
        vec!["--offline", "anchor", "claim", &cid_compact, "--repo", repo.to_str().unwrap(), "--platform", "claude", "--session", "sess-rx-compact"],
        vec!["--offline", "anchor", "claim", &cid_compact, "--repo", repo.to_str().unwrap(), "--platform", "claude", "--session", "sess-rx-compact", "--source-revision", "1"],
        vec!["--offline", "anchor", "claim", &cid_compact, "--repo", repo.to_str().unwrap(), "--platform", "claude", "--session", "sess-rx-compact", "--source-nonce", &nonce_compact],
        vec!["--offline", "anchor", "claim", &cid_compact, "--repo", repo.to_str().unwrap(), "--platform", "claude", "--session", "sess-rx-compact", "--source-revision", "1", "--source-nonce", "short_bad_nonce"],
    ] {
        let fail = cli_cmd(&iso).args(&bad_args).output().unwrap();
        assert!(!fail.status.success());
        let err_s = String::from_utf8_lossy(&fail.stderr);
        assert!(err_s.contains("ANCHOR_GENERATION_MISMATCH"), "unexpected stderr: {err_s}");
    }

    // J1 claim using compact receipt fields succeeds!
    let claim_compact = cli_cmd(&iso)
        .args([
            "--offline",
            "anchor",
            "claim",
            &cid_compact,
            "--repo",
            &repo.to_string_lossy(),
            "--platform",
            "claude",
            "--session",
            "sess-rx-compact",
            "--source-revision",
            &rev_compact.to_string(),
            "--source-nonce",
            &nonce_compact,
            "--compact",
        ])
        .output()
        .unwrap();
    assert!(claim_compact.status.success(), "{}", String::from_utf8_lossy(&claim_compact.stderr));
    assert!(String::from_utf8_lossy(&claim_compact.stdout).contains("claim=created"));

    // A–I store & CLI tests on JSON handoff lifecycle (r1 -> r2 -> clear & recreate r1)
    let json_handoff_1 = cli_cmd(&iso)
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--repo",
            &repo.to_string_lossy(),
            "--handoff",
            "--target-platform",
            "codex",
            "--target-session",
            "sess-q1-rx",
            "--goal",
            "JSON handoff gen 1",
            "--pin",
            "main.rs:L1",
        ])
        .output()
        .unwrap();
    assert!(json_handoff_1.status.success());
    let j1: Value = serde_json::from_slice(&json_handoff_1.stdout).unwrap();
    let chk_id = j1["checkpoint_id"].as_str().unwrap().to_string();
    let rev1 = j1["revision"].as_i64().unwrap();
    let nonce1 = j1["save_nonce"].as_str().unwrap().to_string();
    assert_eq!(rev1, 1);
    assert_eq!(nonce1.len(), 32);

    // B/C/E at store boundary: missing both, missing rev, missing nonce, rev=0, bad hex, wrong nonce
    for bad_opts in [
        ClaimOptions::default(),
        ClaimOptions { expected_source_revision: Some(1), ..Default::default() },
        ClaimOptions { expected_source_save_nonce: Some(nonce1.clone()), ..Default::default() },
        ClaimOptions::for_source_generation(0, &nonce1),
        ClaimOptions::for_source_generation(1, "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"),
        ClaimOptions::for_source_generation(1, "a".repeat(32)),
    ] {
        let res = claim_capsule_into_scope_v2(
            &iso.storage,
            &chk_id,
            &snap,
            Platform::Codex,
            "sess-q1-rx",
            None,
            None,
            &bad_opts,
        );
        assert!(matches!(res, Err(AnchorError::GenerationMismatch(_))));
    }

    // D & F: Source advances in place to r2 (SAME checkpoint_id!) before receiver claims r1
    let src_r2 = persist_validated_capsule_v2(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "Superseding handoff gen 2", "pinned_locations": ["main.rs:L1"], "next_steps": ["Only r2"]}),
        Platform::Cli,
        None,
        None,
        None,
        PersistOptions {
            verify_pins: true,
            force: false,
            handoff: true,
            target_platform: Some(Platform::Codex),
            target_session_id: Some("sess-q1-rx".to_string()),
            source_kind: "manual_quick".to_string(),
        },
        None,
        &resolver,
    )
    .unwrap();
    assert_eq!(src_r2.checkpoint_id_or_key(), chk_id);
    assert_eq!(src_r2.revision, 2);
    assert_ne!(src_r2.save_nonce, nonce1);

    // Stale r1 receipt MUST be rejected against r2; error MUST NOT echo r2's live save_nonce!
    let stale_err = claim_capsule_into_scope_v2(
        &iso.storage,
        &chk_id,
        &snap,
        Platform::Codex,
        "sess-q1-rx",
        None,
        None,
        &ClaimOptions::for_source_generation(1, &nonce1),
    )
    .unwrap_err();
    assert!(matches!(stale_err, AnchorError::GenerationMismatch(_)));
    assert!(!stale_err.to_string().contains(&src_r2.save_nonce));

    // Wrong nonce matching r2 revision MUST be rejected
    assert!(matches!(
        claim_capsule_into_scope_v2(
            &iso.storage,
            &chk_id,
            &snap,
            Platform::Codex,
            "sess-q1-rx",
            None,
            None,
            &ClaimOptions::for_source_generation(2, &nonce1),
        ),
        Err(AnchorError::GenerationMismatch(_))
    ));

    // I: Verify zero destination created and zero anchor_handoff_claims rows written on failures
    {
        let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let rx_scope = AnchorScopeV2::session_private(Platform::Codex, &snap.repo_root, &snap.state_key, Some(&snap.branch), "sess-q1-rx", None, None).unwrap();
        assert!(load_capsule_by_scope_checked(&sdb, &rx_scope.scope_hash(), Some(&rx_scope)).unwrap().is_none());
        let claims_cnt: i64 = sdb
            .conn()
            .query_row("SELECT COUNT(*) FROM anchor_handoff_claims WHERE target_scope_key = ?1", params![rx_scope.scope_hash()], |r| r.get(0))
            .unwrap();
        assert_eq!(claims_cnt, 0);
    }

    // A & H: Valid r2 claim succeeds and repeating exact r2 claim is idempotent
    let ok_r2 = claim_capsule_into_scope_v2(
        &iso.storage,
        &chk_id,
        &snap,
        Platform::Codex,
        "sess-q1-rx",
        None,
        None,
        &ClaimOptions::for_source_generation(src_r2.revision, &src_r2.save_nonce),
    )
    .unwrap();
    assert_eq!(ok_r2.outcome, ClaimOutcome::Created);
    assert_eq!(ok_r2.record.capsule.goal, "Superseding handoff gen 2");

    let repeat_r2 = claim_capsule_into_scope_v2(
        &iso.storage,
        &chk_id,
        &snap,
        Platform::Codex,
        "sess-q1-rx",
        None,
        None,
        &ClaimOptions::for_source_generation(src_r2.revision, &src_r2.save_nonce),
    )
    .unwrap();
    assert_eq!(repeat_r2.outcome, ClaimOutcome::AlreadyClaimedSameGeneration);

    // G: Clear/remove BOTH source targeted scope AND destination -> recreate source at reused revision=1 ->
    // stale r1 receipt `(rev=1, nonce1)` MUST NOT claim recreated r1 (`nonce_recreated != nonce1`)!
    {
        let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute("DELETE FROM anchor_capsules WHERE scope_key = ?1", params![src_r2.scope_key])
            .unwrap();
        sdb.conn()
            .execute("DELETE FROM anchor_handoff_claims WHERE source_scope_key = ?1", params![src_r2.scope_key])
            .unwrap();
        sdb.conn()
            .execute("DELETE FROM anchor_capsules WHERE scope_key = ?1", params![ok_r2.record.scope_key])
            .unwrap();
    }
    let recreated_r1 = persist_validated_capsule_v2(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "Recreated r1 after clear", "pinned_locations": ["main.rs:L1"], "next_steps": ["Fresh nonce"]}),
        Platform::Cli,
        None,
        None,
        None,
        PersistOptions {
            verify_pins: true,
            force: false,
            handoff: true,
            target_platform: Some(Platform::Codex),
            target_session_id: Some("sess-q1-rx".to_string()),
            source_kind: "manual_quick".to_string(),
        },
        None,
        &resolver,
    )
    .unwrap();
    assert_eq!(recreated_r1.revision, 1);
    assert_ne!(recreated_r1.save_nonce, nonce1);
    assert!(matches!(
        claim_capsule_into_scope_v2(
            &iso.storage,
            recreated_r1.checkpoint_id_or_key(),
            &snap,
            Platform::Codex,
            "sess-q1-rx",
            None,
            None,
            &ClaimOptions::for_source_generation(1, &nonce1),
        ),
        Err(AnchorError::GenerationMismatch(_))
    ));
    scrub_host_env();
}

#[test]
fn q2_explicit_list_disclosure_boundaries_and_acls() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_isolated(&tmp);
    let repo1 = tmp.path().join("repo_q2_main");
    let repo2 = tmp.path().join("repo_q2_other");
    let wt_dir = tmp.path().join("repo_q2_worktree");
    init_repo(&repo1);
    init_repo(&repo2);

    let snap_r1_main = git_snapshot(&repo1, true);
    let snap_r2_main = git_snapshot(&repo2, true);

    // Create a linked git worktree at wt_dir (branch feat/wt) with checked status
    run_git_checked(&repo1, &["worktree", "add", "-b", "feat/wt", wt_dir.to_str().unwrap()]);
    let snap_r1_wt = git_snapshot(&wt_dir, true);

    // Seed SessionPrivate on repo1/main, repo1/wt, and repo2/main with IDENTICAL (Claude, sess-shared)
    let cap_r1_main = persist_validated_capsule(
        &iso.storage,
        &repo1,
        &snap_r1_main,
        &json!({"goal": "SECRET_REPO1_MAIN", "pinned_locations": ["main.rs:L1"], "next_steps": ["Step"]}),
        Platform::Claude,
        None,
        Some("sess-shared"),
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();
    let cap_r1_wt = persist_validated_capsule(
        &iso.storage,
        &wt_dir,
        &snap_r1_wt,
        &json!({"goal": "SECRET_REPO1_WORKTREE", "pinned_locations": ["main.rs:L1"], "next_steps": ["Step"]}),
        Platform::Claude,
        None,
        Some("sess-shared"),
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();
    let cap_r2_main = persist_validated_capsule(
        &iso.storage,
        &repo2,
        &snap_r2_main,
        &json!({"goal": "SECRET_REPO2_MAIN", "pinned_locations": ["main.rs:L1"], "next_steps": ["Step"]}),
        Platform::Claude,
        None,
        Some("sess-shared"),
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();
    let cap_unbound_r2 = persist_validated_capsule(
        &iso.storage,
        &repo2,
        &snap_r2_main,
        &json!({"goal": "SECRET_UNBOUND_REPO2", "pinned_locations": ["main.rs:L1"], "next_steps": ["Step"]}),
        Platform::Cli,
        None,
        None,
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();

    // Switch repo1 to another branch feat/b (checked) -> save SessionPrivate + ManualUnbound on feat/b
    run_git_checked(&repo1, &["checkout", "-b", "feat/b"]);
    let snap_r1_b = git_snapshot(&repo1, true);
    let cap_r1_b = persist_validated_capsule(
        &iso.storage,
        &repo1,
        &snap_r1_b,
        &json!({"goal": "SECRET_REPO1_BRANCH_B", "pinned_locations": ["main.rs:L1"], "next_steps": ["Step"]}),
        Platform::Claude,
        None,
        Some("sess-shared"),
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();
    let cap_unbound_r1_b = persist_validated_capsule(
        &iso.storage,
        &repo1,
        &snap_r1_b,
        &json!({"goal": "SECRET_UNBOUND_BRANCH_B", "pinned_locations": ["main.rs:L1"], "next_steps": ["Step"]}),
        Platform::Cli,
        None,
        None,
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();

    // Switch repo1 back to main & seed authorized TargetedHandoff + ManualUnbound on main
    run_git_checked(&repo1, &["checkout", "main"]);
    let resolver = priornoesis_symbol::LegacyV1Resolver::new();
    let cap_handoff_r1_main = persist_validated_capsule_v2(
        &iso.storage,
        &repo1,
        &snap_r1_main,
        &json!({"goal": "HANDOFF_REPO1_MAIN", "pinned_locations": ["main.rs:L1"], "next_steps": ["Claim"]}),
        Platform::Cli,
        None,
        None,
        None,
        PersistOptions {
            verify_pins: true,
            force: false,
            handoff: true,
            target_platform: Some(Platform::Claude),
            target_session_id: Some("sess-shared".to_string()),
            source_kind: "manual_quick".to_string(),
        },
        None,
        &resolver,
    )
    .unwrap();
    let cap_unbound_r1_main = persist_validated_capsule(
        &iso.storage,
        &repo1,
        &snap_r1_main,
        &json!({"goal": "VISIBLE_UNBOUND_REPO1_MAIN", "pinned_locations": ["main.rs:L1"], "next_steps": ["Own"]}),
        Platform::Cli,
        None,
        None,
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();

    // A & G & I: Caller in (repo1, main, Claude, sess-shared, no task/role) sees ONLY own private + eligible handoff
    for extra in [&[][..], &["--all"][..]] {
        let mut args = vec!["--offline", "anchor", "list", "--repo", repo1.to_str().unwrap(), "--session", "sess-shared", "--json"];
        args.extend_from_slice(extra);
        let out = cli_cmd(&iso).env("CLAUDECODE", "1").args(&args).output().unwrap();
        assert!(out.status.success());
        let txt = String::from_utf8_lossy(&out.stdout);
        let v: Value = serde_json::from_str(&txt).unwrap();
        assert_eq!(v["count"], 2, "unexpected items for {extra:?}: {txt}");
        assert!(txt.contains("SECRET_REPO1_MAIN"));
        assert!(txt.contains("HANDOFF_REPO1_MAIN"));
        assert!(txt.contains(&cap_handoff_r1_main.save_nonce));
        // B/C/D/E/F: ZERO cross-repo, cross-worktree, cross-branch, or foreign ManualUnbound disclosure!
        for secret in [
            "SECRET_REPO1_WORKTREE",
            "SECRET_REPO2_MAIN",
            "SECRET_REPO1_BRANCH_B",
            "SECRET_UNBOUND_REPO2",
            "SECRET_UNBOUND_BRANCH_B",
            "VISIBLE_UNBOUND_REPO1_MAIN",
        ] {
            assert!(!txt.contains(secret), "leaked {secret} in {txt}");
        }
    }
    // Plain text list with `--all` also enforces same full boundaries and shows handoff rev/nonce
    let text_list = cli_cmd(&iso)
        .env("CLAUDECODE", "1")
        .args(["--offline", "anchor", "list", "--repo", &repo1.to_string_lossy(), "--session", "sess-shared", "--all"])
        .output()
        .unwrap();
    assert!(text_list.status.success());
    let text_s = String::from_utf8_lossy(&text_list.stdout);
    assert!(text_s.contains("SECRET_REPO1_MAIN"));
    assert!(text_s.contains("HANDOFF_REPO1_MAIN"));
    assert!(text_s.contains(&cap_handoff_r1_main.save_nonce));
    assert!(!text_s.contains("SECRET_REPO2_MAIN"));
    assert!(!text_s.contains("SECRET_REPO1_WORKTREE"));
    assert!(!text_s.contains("SECRET_REPO1_BRANCH_B"));

    // Verify exact show --id symmetry for (repo1, main, Claude, sess-shared)
    assert!(cli_cmd(&iso).env("CLAUDECODE", "1").args(["--offline", "anchor", "show", "--id", cap_r1_main.checkpoint_id_or_key(), "--repo", &repo1.to_string_lossy(), "--session", "sess-shared"]).output().unwrap().status.success());
    for denied in [&cap_r1_wt, &cap_r2_main, &cap_r1_b, &cap_unbound_r1_b, &cap_unbound_r2] {
        let out = cli_cmd(&iso)
            .env("CLAUDECODE", "1")
            .args(["--offline", "anchor", "show", "--id", denied.checkpoint_id_or_key(), "--repo", &repo1.to_string_lossy(), "--session", "sess-shared"])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("ACCESS_DENIED"));
        assert!(!String::from_utf8_lossy(&out.stdout).contains(&denied.capsule.goal));
    }

    // F: Unbound CLI list / list --all on (repo1, main) sees ONLY ManualUnbound(repo1, main) + Cli->Claude handoff it authored, NEVER repo2 or feat/b!
    let cli_all = cli_cmd(&iso)
        .args(["--offline", "anchor", "list", "--repo", &repo1.to_string_lossy(), "--all", "--json"])
        .output()
        .unwrap();
    assert!(cli_all.status.success());
    let cli_s = String::from_utf8_lossy(&cli_all.stdout);
    assert!(cli_s.contains(&cap_unbound_r1_main.capsule.goal));
    assert!(cli_s.contains("HANDOFF_REPO1_MAIN"));
    for forbidden in ["SECRET_REPO1_MAIN", "SECRET_REPO1_BRANCH_B", "SECRET_REPO2_MAIN", "SECRET_UNBOUND_BRANCH_B", "SECRET_UNBOUND_REPO2"] {
        assert!(!cli_s.contains(forbidden), "unbound CLI leaked {forbidden}");
    }

    // H: LegacyUnresolved in repo1 usable ONLY via unbound CLI with --include-legacy on repo1, never on repo2
    {
        let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO anchor_capsules
                 (scope_key, platform, repo_root, worktree_id, branch, handoff, revision, source_kind,
                  capsule_json, rendered_markdown, git_snapshot_json, saved_at, scope_kind, render_version, save_nonce)
                 VALUES ('q2_legacy_key', 'cli', ?1, ?2, 'main', 0, 1, 'migrated_v1', ?3, 'raw', ?4, ?5, 'legacy_unresolved', 1, '0123456789abcdef0123456789abcdef')",
                params![
                    &snap_r1_main.repo_root,
                    &snap_r1_main.state_key,
                    json!({
                        "goal": "LEGACY_REPO1_GOAL",
                        "user_constraints": ["Recover safely"],
                        "pinned_locations": ["main.rs:L1"],
                        "dead_ends": [],
                        "completed_evicted": [],
                        "next_steps": ["Recover"]
                    }).to_string(),
                    serde_json::to_string(&snap_r1_main).unwrap(),
                    priornoesis_core::now_unix_secs(),
                ],
            )
            .unwrap();
    }
    let leg_r1 = cli_cmd(&iso)
        .args(["--offline", "anchor", "list", "--repo", &repo1.to_string_lossy(), "--include-legacy", "--all", "--json"])
        .output()
        .unwrap();
    assert!(leg_r1.status.success());
    assert!(String::from_utf8_lossy(&leg_r1.stdout).contains("LEGACY_REPO1_GOAL"));

    let leg_r2 = cli_cmd(&iso)
        .args(["--offline", "anchor", "list", "--repo", &repo2.to_string_lossy(), "--include-legacy", "--all", "--json"])
        .output()
        .unwrap();
    assert!(leg_r2.status.success());
    assert!(!String::from_utf8_lossy(&leg_r2.stdout).contains("LEGACY_REPO1_GOAL"));
    scrub_host_env();
}

#[test]
fn d7_end_to_end_v1_3_3_migration_show_list_isolation_claim_and_hook_refusal() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_isolated(&tmp);
    let repo1 = tmp.path().join("d7_repo1");
    let repo2 = tmp.path().join("d7_repo2");
    init_repo(&repo1);
    init_repo(&repo2);
    let snap1 = git_snapshot(&repo1, true);
    let snap2 = git_snapshot(&repo2, true);

    let v1_mem = tmp.path().join("v1_mem_d7");
    let v1_anc = tmp.path().join("v1_anc_d7");
    fs::create_dir_all(&v1_mem).unwrap();
    fs::create_dir_all(&v1_anc).unwrap();

    // Exact v1.3.3 anchor.py JSON shape: 7-field git_snapshot (no head_full_sha),
    // jev_audit without failures/scores/cost_usd, Authoritative markdown banner.
    let v1_scope_key = "anchor_d7v133abcdef01";
    let v1_raw_md = "[ANCHOR CAPSULE — Authoritative Working Memory]\nAuthority: v1 claim\nGoal: Migrated v1.3.3 D7 objective\n";
    let v1_payload = json!({
        "scope_key": v1_scope_key,
        "git_snapshot": {
            "repo_root": snap1.repo_root,
            "state_key": snap1.state_key,
            "branch": snap1.branch,
            "head_sha": snap1.head_sha,
            "dirty_count": 2,
            "sub_repos": [],
            "is_direct_git": true
        },
        "task_id": "T_LEGACY",
        "session_id": "sess-v1",
        "agent_role": "legacy-role",
        "handoff_ready": false,
        "revision": 3,
        "source_kind": "manual",
        "capsule": {
            "goal": "Migrated v1.3.3 D7 objective",
            "user_constraints": ["Preserve D7 compatibility"],
            "pinned_locations": ["main.rs:L1"],
            "dead_ends": ["Do not fabricate head_full_sha"],
            "completed_evicted": ["Verified legacy format"],
            "next_steps": ["Inspect safely via show --include-legacy"]
        },
        "rendered_markdown": v1_raw_md,
        "jev_audit": {
            "status": "PASS",
            "ok": true,
            "verified": true
        },
        "saved_at": priornoesis_core::now_unix_secs(),
        "needs_reinject": true,
        "injected_sessions": ["old-sess"],
        "save_count": 1
    });
    fs::write(
        v1_anc.join(format!("{v1_scope_key}.json")),
        serde_json::to_string_pretty(&v1_payload).unwrap(),
    )
    .unwrap();

    let mig_out = cli_cmd(&iso)
        .args([
            "--offline",
            "migrate",
            "--from-v1",
            "--repo",
            &repo1.to_string_lossy(),
            "--v1-memory-dir",
            &v1_mem.to_string_lossy(),
            "--v1-anchor-dir",
            &v1_anc.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(mig_out.status.success(), "migrate failed: {}", String::from_utf8_lossy(&mig_out.stderr));

    // Save a native ManualUnbound capsule in repo1 + inject corrupted empty-goal LegacyUnresolved rows in repo1 & repo2.
    let save_native = cli_cmd(&iso)
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--repo",
            &repo1.to_string_lossy(),
            "--goal",
            "Native D7 manual checkpoint",
            "--pin",
            "main.rs:L1",
            "--next",
            "Continue",
        ])
        .output()
        .unwrap();
    assert!(save_native.status.success(), "{}", String::from_utf8_lossy(&save_native.stderr));

    {
        let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO anchor_capsules
                 (scope_key, platform, repo_root, worktree_id, branch, handoff, revision, source_kind,
                  capsule_json, rendered_markdown, git_snapshot_json, saved_at, scope_kind, render_version, save_nonce)
                 VALUES ('anchor_d7_corrupt_r1', 'cli', ?1, ?2, ?3, 0, 1, 'migrated_v1', '{}', '', '{}', ?4, 'legacy_unresolved', 1, '0123456789abcdef0123456789abcdef')",
                params![snap1.repo_root, snap1.state_key, snap1.branch, priornoesis_core::now_unix_secs()],
            )
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO anchor_capsules
                 (scope_key, platform, repo_root, worktree_id, branch, handoff, revision, source_kind,
                  capsule_json, rendered_markdown, git_snapshot_json, saved_at, scope_kind, render_version, save_nonce)
                 VALUES ('anchor_d7_corrupt_r2', 'cli', ?1, ?2, ?3, 0, 1, 'migrated_v1', '{}', '', '{}', ?4, 'legacy_unresolved', 1, 'fedcba9876543210fedcba9876543210')",
                params![snap2.repo_root, snap2.state_key, snap2.branch, priornoesis_core::now_unix_secs()],
            )
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO anchor_capsules
                 (scope_key, platform, repo_root, worktree_id, branch, handoff, revision, source_kind,
                  capsule_json, rendered_markdown, git_snapshot_json, saved_at, scope_kind, render_version, save_nonce)
                 VALUES ('anchor_d7_unknown_snap', 'cli', ?1, ?2, NULL, 0, 1, 'migrated_v1', ?3, 'raw', '{}', ?4, 'legacy_unresolved', 1, '11111111111111112222222222222222')",
                params![
                    snap1.repo_root,
                    snap1.state_key,
                    json!({
                        "goal": "Legacy record without snapshot",
                        "user_constraints": [],
                        "pinned_locations": ["main.rs:L1"],
                        "dead_ends": [],
                        "completed_evicted": [],
                        "next_steps": ["Verify unknown snapshot rendering"]
                    })
                    .to_string(),
                    priornoesis_core::now_unix_secs(),
                ],
            )
            .unwrap();
    }

    // 1) Hook must never inject LegacyUnresolved records.
    std::env::set_var("JEV_ANCHOR_SESSION_ID", "d7-hook-sess");
    let hook_out = prepare_hook_response(
        &json!({
            "hookEventName": "PreInvocation",
            "conversationId": "d7-hook-sess",
            "workspacePaths": [repo1]
        })
        .to_string(),
        &iso.storage,
    );
    assert!(!hook_out.stdout_json.contains("Migrated v1.3.3 D7 objective"));
    assert!(!hook_out.stdout_json.contains("Legacy record without snapshot"));
    assert!(!hook_out.stdout_json.contains("Authoritative Working Memory"));
    scrub_host_env();

    // 2) Claim must refuse LegacyUnresolved source specifically as Unauthorized (NOT generation-argument mismatch).
    let claim_out = cli_cmd(&iso)
        .args([
            "--offline",
            "anchor",
            "claim",
            v1_scope_key,
            "--repo",
            &repo1.to_string_lossy(),
            "--platform",
            "codex",
            "--session",
            "dest-sess",
            "--source-revision",
            "3",
            "--source-nonce",
            "0123456789abcdef0123456789abcdef",
        ])
        .output()
        .unwrap();
    assert!(!claim_out.status.success());
    let claim_err = String::from_utf8_lossy(&claim_out.stderr);
    assert!(claim_err.contains("\"error_code\":\"ACCESS_DENIED\""), "got: {claim_err}");
    assert!(claim_err.contains("scope=legacy_unresolved"), "got: {claim_err}");

    // 3) `list` without `--include-legacy` hides all legacy rows and reports zero unreadable rows.
    let list_plain = cli_cmd(&iso)
        .args(["--offline", "anchor", "list", "--repo", &repo1.to_string_lossy(), "--json"])
        .output()
        .unwrap();
    assert!(list_plain.status.success());
    let lp_v: Value = serde_json::from_slice(&list_plain.stdout).unwrap();
    assert_eq!(lp_v["count"], 1);
    assert_eq!(lp_v["unreadable_count"], 0);

    // 4) `list --include-legacy` returns valid native + valid legacy rows AND isolates repo1's corrupt row (never repo2's).
    let list_leg = cli_cmd(&iso)
        .args([
            "--offline",
            "anchor",
            "list",
            "--repo",
            &repo1.to_string_lossy(),
            "--include-legacy",
            "--all",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(list_leg.status.success(), "{}", String::from_utf8_lossy(&list_leg.stderr));
    let ll_v: Value = serde_json::from_slice(&list_leg.stdout).unwrap();
    assert_eq!(ll_v["count"], 3);
    assert_eq!(ll_v["unreadable_count"], 1);
    assert_eq!(ll_v["unreadable"][0]["scope_key"], "anchor_d7_corrupt_r1");

    // 5) `show --id` on migrated v1.3.3 row preserves knowledge & sanitizes output without modifying DB.
    let show_v1 = cli_cmd(&iso)
        .args([
            "--offline",
            "anchor",
            "show",
            "--id",
            v1_scope_key,
            "--repo",
            &repo1.to_string_lossy(),
            "--include-legacy",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(show_v1.status.success(), "{}", String::from_utf8_lossy(&show_v1.stderr));
    let sv1: Value = serde_json::from_slice(&show_v1.stdout).unwrap();
    assert_eq!(sv1["platform"], "unverified");
    assert_eq!(sv1["scope_kind"], "legacy_unresolved");
    assert_eq!(sv1["stored_render_version"], 1);
    assert_eq!(sv1["snapshot_knowledge"]["branch_known"], true);
    assert_eq!(sv1["snapshot_knowledge"]["head_sha_known"], true);
    assert_eq!(sv1["snapshot_knowledge"]["head_full_sha_known"], false);
    assert_eq!(sv1["snapshot_knowledge"]["dirty_count_known"], true);
    assert!(sv1["historical_head_full_sha"].is_null());
    let md1 = sv1["rendered_markdown"].as_str().unwrap();
    assert!(md1.contains("Historical Working Memory (Non-Authoritative)"));
    assert!(md1.contains("origin=unverified"));
    assert!(!md1.contains("Authoritative Working Memory"));

    // 6) `show --id` on unknown-snapshot legacy row renders `unknown` honestly.
    let show_unk = cli_cmd(&iso)
        .args([
            "--offline",
            "anchor",
            "show",
            "--id",
            "anchor_d7_unknown_snap",
            "--repo",
            &repo1.to_string_lossy(),
            "--include-legacy",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(show_unk.status.success(), "{}", String::from_utf8_lossy(&show_unk.stderr));
    let sunk: Value = serde_json::from_slice(&show_unk.stdout).unwrap();
    let unk_md = sunk["rendered_markdown"].as_str().unwrap();
    assert!(unk_md.contains("Git: `unknown` @ `unknown` (dirty=unknown)"), "got:\n{unk_md}");
    assert!(sunk["drift"].as_str().unwrap().contains("saved HEAD unknown"));
    assert!(sunk["drift"].as_str().unwrap().contains("saved dirty count unknown"));

    // 7) `show --id` on corrupt repo1 row returns Unavailable only when authorized (--include-legacy);
    // cross-repo corrupt row or omitting --include-legacy returns ACCESS_DENIED.
    let show_corrupt_auth = cli_cmd(&iso)
        .args([
            "--offline",
            "anchor",
            "show",
            "--id",
            "anchor_d7_corrupt_r1",
            "--repo",
            &repo1.to_string_lossy(),
            "--include-legacy",
        ])
        .output()
        .unwrap();
    assert!(!show_corrupt_auth.status.success());
    assert!(String::from_utf8_lossy(&show_corrupt_auth.stderr).contains("STATE_DB_UNAVAILABLE"));

    let show_corrupt_no_flag = cli_cmd(&iso)
        .args([
            "--offline",
            "anchor",
            "show",
            "--id",
            "anchor_d7_corrupt_r1",
            "--repo",
            &repo1.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(!show_corrupt_no_flag.status.success());
    assert!(String::from_utf8_lossy(&show_corrupt_no_flag.stderr).contains("ACCESS_DENIED"));

    let show_corrupt_r2 = cli_cmd(&iso)
        .args([
            "--offline",
            "anchor",
            "show",
            "--id",
            "anchor_d7_corrupt_r2",
            "--repo",
            &repo1.to_string_lossy(),
            "--include-legacy",
        ])
        .output()
        .unwrap();
    assert!(!show_corrupt_r2.status.success());
    assert!(String::from_utf8_lossy(&show_corrupt_r2.stderr).contains("ACCESS_DENIED"));

    // Original DB row for migrated v1.3.3 capsule remained untouched by read/show.
    let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let stored_md: String = sdb
        .conn()
        .query_row(
            "SELECT rendered_markdown FROM anchor_capsules WHERE scope_key = ?1",
            params![v1_scope_key],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored_md, v1_raw_md);
}
