use priornoesis_anchor::capsule::audit_capsule;
use priornoesis_anchor::meter::{evaluate_pre_invocation_nudge, AdaptiveMeterState, NudgeDecision};
use priornoesis_anchor::store::persist_validated_capsule;
use priornoesis_core::git::git_snapshot;
use priornoesis_core::Platform;
use priornoesis_hooks::{commit_emitted, prepare_hook_response};
use priornoesis_judgment::{DecisionBackend, DecisionRequest, DecisionResponse, JudgmentError};
use priornoesis_storage::{LockWaitBudget, StorageManager, StoragePaths};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use tempfile::TempDir;

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn setup_storage(tmp: &TempDir) -> StorageManager {
    let cfg_dir = tmp.path().join("cfg");
    let data_dir = tmp.path().join("data");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    std::env::set_var("JEV_CONFIG_DIR", &cfg_dir);
    std::env::set_var("JEV_DATA_DIR", &data_dir);
    std::env::set_var("JEV_CACHE_DIR", &cache_dir);
    StorageManager::from_paths(StoragePaths {
        config_dir: cfg_dir,
        data_dir: data_dir.clone(),
        cache_dir: cache_dir.clone(),
        state_db_file: data_dir.join("state.sqlite"),
        cache_db_file: cache_dir.join("cache.sqlite"),
        backups_dir: data_dir.join("backups"),
        migrations_dir: data_dir.join("migrations"),
        graphs_dir: cache_dir.join("graphs"),
    })
}

fn init_git(dir: &PathBuf) {
    fs::create_dir_all(dir).unwrap();
    for args in [
        vec!["-C", &dir.to_string_lossy(), "init", "-b", "main"],
        vec!["-C", &dir.to_string_lossy(), "config", "user.email", "t@e.com"],
        vec!["-C", &dir.to_string_lossy(), "config", "user.name", "T"],
    ] {
        let out = Command::new("git").args(&args).output().unwrap();
        assert!(out.status.success(), "git {args:?} failed");
    }
    fs::write(dir.join("main.rs"), "fn main() {}\n").unwrap();
    for args in [
        vec!["-C", &dir.to_string_lossy(), "add", "."],
        vec!["-C", &dir.to_string_lossy(), "commit", "-m", "init"],
    ] {
        let out = Command::new("git").args(&args).output().unwrap();
        assert!(out.status.success(), "git {args:?} failed");
    }
}

struct RefusalBackend;
impl DecisionBackend for RefusalBackend {
    fn decide(&self, _req: &DecisionRequest) -> Result<DecisionResponse, JudgmentError> {
        Ok(DecisionResponse::from_value(json!({
            "answers": {
                "concrete_anchors": {"type": "refusal", "reason": "unsafe"},
                "resumable_handoff": {"type": "noul", "noul": 0.9}
            }
        })))
    }
}

#[test]
fn antigravity_posttooluse_queues_pending_and_preinvocation_flushes_with_checkpoint() {
    let _g = ENV_LOCK.lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(&tmp);
    let repo = tmp.path().join("repo_agy");
    init_git(&repo);

    let transcript = tmp.path().join("transcript.jsonl");
    fs::write(
        &transcript,
        format!(
            "{}\n",
            json!({"type": "PLANNER_RESPONSE", "input_tokens": 10000, "cache_read_tokens": 2000})
        ),
    )
    .unwrap();

    // Save a manual capsule
    let snap = git_snapshot(&repo, true);
    persist_validated_capsule(
        &storage,
        &repo,
        &snap,
        &json!({
            "goal": "Verify Antigravity hook lifecycle",
            "pinned_locations": ["main.rs:L1 — entrypoint"],
            "next_steps": ["Run cargo test"]
        }),
        Platform::Antigravity,
        None,
        Some("agy-sess-1"),
        None,
        true,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();

    // PostToolUse with large command output -> MUST return {} on stdout and queue pending firewall nudge
    let post_in = json!({
        "hookEventName": "PostToolUse",
        "conversationId": "agy-sess-1",
        "workspacePaths": [repo],
        "toolCall": {"name": "run_command", "args": {"CommandLine": "cargo test"}},
        "tool_response": {"stdout": "x".repeat(40_000)}
    })
    .to_string();
    let post_out = prepare_hook_response(&post_in, &storage);
    assert_eq!(post_out.stdout_json, "{}");

    // Append a SYSTEM/CHECKPOINT compaction event to transcript
    let mut t_content = fs::read_to_string(&transcript).unwrap();
    t_content.push_str(&format!(
        "{}\n",
        json!({
            "source": "SYSTEM",
            "type": "CHECKPOINT",
            "status": "DONE",
            "step_index": 5,
            "created_at": "2026-11-25T10:00:00Z",
            "content": "# Resuming from a compaction\nSummary"
        })
    ));
    fs::write(&transcript, t_content).unwrap();

    // PreInvocation MUST emit injectSteps containing both pending firewall + re-injected capsule!
    let pre_in = json!({
        "hookEventName": "PreInvocation",
        "conversationId": "agy-sess-1",
        "workspacePaths": [repo],
        "transcriptPath": transcript
    })
    .to_string();
    let pre_out = prepare_hook_response(&pre_in, &storage);
    let parsed: serde_json::Value = serde_json::from_str(&pre_out.stdout_json).unwrap();
    let msg = parsed["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap();
    assert!(msg.contains("[Anchor Firewall]"));
    assert!(msg.contains("[ANCHOR CAPSULE"));
    if let Some(plan) = pre_out.commit_plan {
        commit_emitted(&storage, &plan);
    }
}

#[test]
fn devin_2_5s_dedup_and_codex_5s_compact_dedup() {
    let _g = ENV_LOCK.lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(&tmp);
    let repo = tmp.path().join("repo_std");
    init_git(&repo);

    // 1. Devin 2.5s identical stdin dedup
    let hook_in = json!({
        "hook_event_name": "PostToolUse",
        "session_id": "dev-1",
        "cwd": repo,
        "tool_name": "Bash",
        "tool_input": {"command": "echo hi"},
        "tool_response": {"stdout": "y".repeat(40_000)}
    })
    .to_string();
    let first = prepare_hook_response(&hook_in, &storage);
    let first_v: serde_json::Value = serde_json::from_str(&first.stdout_json).unwrap();
    assert!(first_v["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .contains("[Anchor Firewall]"));
    commit_emitted(&storage, first.commit_plan.as_ref().unwrap());
    let second = prepare_hook_response(&hook_in, &storage);
    assert_eq!(second.stdout_json, "{}");

    // 2. Codex PreCompact + PostCompact within 5s bumps compact_epoch only ONCE
    let pre_c = json!({"hook_event_name": "PreCompact", "session_id": "codex-1", "cwd": repo}).to_string();
    let post_c = json!({"hook_event_name": "PostCompact", "session_id": "codex-1", "cwd": repo}).to_string();
    let _ = prepare_hook_response(&pre_c, &storage);
    let _ = prepare_hook_response(&post_c, &storage);
    let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let ep: i64 = cdb
        .conn()
        .query_row(
            "SELECT compact_epoch FROM anchor_meters WHERE session_id = 'codex-1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(ep, 1);
}

#[test]
fn adaptive_meter_4_tier_and_audit_fail_closed_on_refusal() {
    let mut meter = AdaptiveMeterState {
        provider_usage_tokens: Some(85_000),
        context_window_tokens: Some(100_000),
        ..Default::default()
    };
    let dec = evaluate_pre_invocation_nudge(&mut meter, 0, true, 1000.0);
    assert!(matches!(dec, NudgeDecision::HighWater { tier: "host_window", .. }));

    // Tier 4 unknown window + no transcript -> tool_call_milestone
    let mut m4 = AdaptiveMeterState {
        tool_calls: 25,
        ..Default::default()
    };
    let dec4 = evaluate_pre_invocation_nudge(&mut m4, 0, false, 1000.0);
    assert!(matches!(dec4, NudgeDecision::Meter { tier: "tool_call_milestone", .. }));

    // Audit refusal is fail-closed
    let cap = priornoesis_anchor::capsule::AnchorCapsule {
        goal: "Test fail closed audit".to_string(),
        user_constraints: vec![],
        pinned_locations: vec!["main.rs:L1".to_string()],
        dead_ends: vec![],
        completed_evicted: vec![],
        next_steps: vec!["Run tests".to_string()],
    };
    let res = audit_capsule(&cap, None, Some(&RefusalBackend));
    assert!(!res.ok);
    assert_eq!(res.status, "unverified_refusal");
}

#[test]
fn worktree_isolation_auto_shadow_cooldown_and_memory_gate_milestones() {
    let _g = ENV_LOCK.lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(&tmp);
    let repo = tmp.path().join("repo_iso");
    init_git(&repo);

    let wt = tmp.path().join("arbitrary_wt_name");
    Command::new("git")
        .args(["-C", &repo.to_string_lossy(), "worktree", "add", "-b", "feat/iso", &wt.to_string_lossy()])
        .output()
        .unwrap();

    // Save capsule in main repo, verify worktree has its own isolated scope
    let snap_main = git_snapshot(&repo, true);
    persist_validated_capsule(
        &storage,
        &repo,
        &snap_main,
        &json!({
            "goal": "Main branch objective",
            "pinned_locations": ["main.rs:L1"],
            "next_steps": ["Continue main"]
        }),
        Platform::Claude,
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

    let snap_wt = git_snapshot(&wt, true);
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let (wt_cap, _, _) = priornoesis_anchor::store::resolve_effective_capsule(
        &sdb, &wt, &snap_wt, Platform::Claude, None, None, None, false, None,
    );
    assert!(wt_cap.is_none(), "linked worktree must not inherit main branch capsule");

    // Auto-Shadow tracks read-only files in plan mode + fires [Memory Gate] once on >=4-step plan completion
    let read_ev = json!({
        "hook_event_name": "PostToolUse",
        "session_id": "shadow-sess",
        "cwd": wt,
        "tool_name": "read_file",
        "tool_input": {"Path": "main.rs"},
        "tool_response": {"stdout": "ok"}
    })
    .to_string();
    let _ = prepare_hook_response(&read_ev, &storage);

    let plan_ev = json!({
        "hook_event_name": "PostToolUse",
        "session_id": "shadow-sess",
        "cwd": wt,
        "tool_name": "update_steps",
        "tool_input": {
            "steps": [
                {"title": "Step 1", "status": "done"},
                {"title": "Step 2", "status": "done"},
                {"title": "Step 3", "status": "done"},
                {"title": "Step 4", "status": "in_progress"}
            ]
        },
        "tool_response": {"stdout": "ok"}
    })
    .to_string();
    let gate_out = prepare_hook_response(&plan_ev, &storage);
    assert!(gate_out.stdout_json.contains("[Memory Gate]"));

    // Unexpected compaction -> Auto-Shadow restores read_files on next SessionStart
    let _ = prepare_hook_response(
        &json!({"hook_event_name": "PreCompact", "session_id": "shadow-sess", "cwd": wt}).to_string(),
        &storage,
    );
    let resume_out = prepare_hook_response(
        &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": "shadow-sess", "cwd": wt}).to_string(),
        &storage,
    );
    assert!(resume_out.stdout_json.contains("[AUTO_SHADOW_ANCHOR"));
    assert!(resume_out.stdout_json.contains("main.rs"));

    // `--offline` / `priornoesis-offline` blocks `decide` with exit code 14 while `lint` succeeds (0)
    let bin = env!("CARGO_BIN_EXE_priornoesis");
    let lint_ok = Command::new(bin)
        .args(["--offline", "lint"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write;
            c.stdin.as_mut().unwrap().write_all(br#"{"q1":{"type":"noul","instructions":"Is this valid?"}}"#).unwrap();
            c.wait_with_output()
        })
        .unwrap();
    assert!(lint_ok.status.success());

    let decide_blocked = Command::new(bin)
        .args(["--offline", "decide"])
        .env("JEV_API_KEY_FILE", tmp.path().join("cfg/api_key"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write;
            c.stdin.as_mut().unwrap().write_all(br#"{"state":"x","questions":{"q1":{"type":"noul","instructions":"Ok?"}}}"#).unwrap();
            c.wait_with_output()
        })
        .unwrap();
    assert!(!decide_blocked.status.success());
}
