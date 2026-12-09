use priornoesis_anchor::meter::{evaluate_pre_invocation_nudge, AdaptiveMeterState, NudgeDecision};
use priornoesis_anchor::store::{
    load_capsule_by_scope_checked, load_meter, mark_capsule_needs_reinject,
    persist_validated_capsule,
};
use priornoesis_core::git::git_snapshot;
use priornoesis_core::Platform;
use priornoesis_graph::UnifiedSymbolResolver;
use priornoesis_hooks::{commit_emitted, dispatch_hook_to_writer, prepare_hook_response, HookEmitOutcome};
use priornoesis_storage::{LockWaitBudget, StorageManager, StoragePaths};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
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

struct IsoEnv {
    home: PathBuf,
    cfg: PathBuf,
    data: PathBuf,
    cache: PathBuf,
    storage: StorageManager,
}

fn setup_iso(tmp: &TempDir) -> IsoEnv {
    scrub_host_env();
    let home = tmp.path().join("home");
    let cfg = tmp.path().join("cfg");
    let data = tmp.path().join("data");
    let cache = tmp.path().join("cache");
    for d in [&home, &cfg, &data, &cache] {
        fs::create_dir_all(d).unwrap();
    }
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
    IsoEnv {
        home,
        cfg,
        data,
        cache,
        storage,
    }
}

fn init_repo(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    for args in [
        vec!["-C", &dir.to_string_lossy(), "init", "-b", "main"],
        vec!["-C", &dir.to_string_lossy(), "config", "user.email", "t@e.com"],
        vec!["-C", &dir.to_string_lossy(), "config", "user.name", "Tester"],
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

fn clean_cmd(iso: &IsoEnv) -> Command {
    let bin = env!("CARGO_BIN_EXE_priornoesis");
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

fn run_hook_cli(iso: &IsoEnv, env_pairs: &[(&str, &str)], payload: &Value) -> Value {
    let mut cmd = clean_cmd(iso);
    for (k, v) in env_pairs {
        cmd.env(k, v);
    }
    cmd.args(["--offline", "hook"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "hook stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn write_synthetic_codex_rollout(path: &Path, sid: &str, msg_count: usize) {
    let mut buf = String::new();
    buf.push_str(&format!(
        "{}\n",
        json!({"timestamp": "2026-12-06T08:16:40.000Z", "type": "session_meta", "payload": {"id": sid, "cwd": "/synthetic/repo"}})
    ));
    buf.push_str(&format!(
        "{}\n",
        json!({"timestamp": "2026-12-06T08:17:35.000Z", "type": "event_msg", "payload": {"type": "task_started", "turn_id": "turn-1"}})
    ));
    buf.push_str(&format!(
        "{}\n",
        json!({"timestamp": "2026-12-06T08:17:35.100Z", "type": "turn_context", "payload": {"turn_id": "turn-1", "model": "synthetic-codex"}})
    ));
    let pad = "SYNTHETIC_CODEX_CONTEXT_PADDING_".repeat(100);
    for i in 0..msg_count {
        buf.push_str(&format!(
            "{}\n",
            json!({
                "timestamp": format!("2026-12-06T08:17:{:02}.{:03}Z", 36 + (i % 20), i % 1000),
                "type": "response_item",
                "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": format!("item_{i}:{pad}")}]}
            })
        ));
    }
    fs::write(path, buf).unwrap();
}

fn append_synthetic_rollout_bytes(path: &Path, lines_count: usize) {
    let mut fh = OpenOptions::new().append(true).open(path).unwrap();
    let pad = "POST_EPOCH_GENUINE_GROWTH_BLOCK_".repeat(100);
    for i in 0..lines_count {
        writeln!(
            fh,
            "{}",
            json!({
                "timestamp": "2026-12-06T08:20:00.000Z",
                "type": "response_item",
                "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": format!("growth_{i}:{pad}")}]}
            })
        )
        .unwrap();
    }
    fh.flush().unwrap();
}

struct FailingWriter;
impl Write for FailingWriter {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "simulated broken pipe"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "simulated flush error"))
    }
}

#[test]
fn n1_codex_shell_quicksave_binds_automatically_and_matching_hook_retrieves_while_different_recipient_isolated() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_iso(&tmp);
    let repo = tmp.path().join("repo_n1");
    init_repo(&repo);

    let codex_sid = "01a24a6d-357f-7650-935e-7048e68c23fb";
    // Simulated Codex agent tool shell: CODEX_THREAD_ID present, NO --platform / --session / --task / --role
    let qs = clean_cmd(&iso)
        .env("CODEX_THREAD_ID", codex_sid)
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--repo",
            &repo.to_string_lossy(),
            "--goal",
            "Codex shell native continuity B1-TOKEN",
            "--pin",
            "main.rs:L1",
            "--next",
            "Verify hook retrieval",
        ])
        .output()
        .unwrap();
    assert!(
        qs.status.success(),
        "quick-save stderr={}",
        String::from_utf8_lossy(&qs.stderr)
    );
    let qs_v: Value = serde_json::from_slice(&qs.stdout).unwrap();
    assert_eq!(qs_v["platform"], "codex");
    assert_eq!(qs_v["scope_kind"], "session_private");
    assert_eq!(qs_v["session_id"], codex_sid);
    assert_eq!(qs_v["task_id"], Value::Null);
    assert_eq!(qs_v["role"], Value::Null);

    // Simulated Codex hook subprocess: CODEX_THREAD_ID ABSENT, session_id passed in stdin JSON
    let _ = run_hook_cli(
        &iso,
        &[("JEV_PLATFORM", "codex")],
        &json!({"hook_event_name": "PostCompact", "trigger": "manual", "session_id": codex_sid, "cwd": repo}),
    );
    let hit = run_hook_cli(
        &iso,
        &[("JEV_PLATFORM", "codex")],
        &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": codex_sid, "cwd": repo}),
    );
    let ctx = hit["hookSpecificOutput"]["additionalContext"].as_str().unwrap();
    assert!(ctx.contains("Codex shell native continuity B1-TOKEN"));

    // Negative control 1: different Codex recipient sees {}
    let wrong_sid = run_hook_cli(
        &iso,
        &[("JEV_PLATFORM", "codex")],
        &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": "different-codex-session", "cwd": repo}),
    );
    assert_eq!(wrong_sid, json!({}));

    // Negative control 2: same session_id under Platform::Claude sees {} (strict platform isolation)
    let wrong_plat = run_hook_cli(
        &iso,
        &[("CLAUDECODE", "1")],
        &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": codex_sid, "cwd": repo}),
    );
    assert_eq!(wrong_plat, json!({}));

    scrub_host_env();
}

#[test]
fn n1_explicit_handoff_claim_and_fail_closed_conflicts_preserve_boundaries() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_iso(&tmp);
    let repo = tmp.path().join("repo_n1_handoff");
    init_repo(&repo);

    // Intentional explicit TargetedHandoff from native sender session to recipient session
    let handoff_qs = clean_cmd(&iso)
        .env("CODEX_THREAD_ID", "codex-sender-1")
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
            "codex-recv-2",
            "--goal",
            "Explicit Codex handoff goal",
            "--pin",
            "main.rs:L1",
        ])
        .output()
        .unwrap();
    assert!(handoff_qs.status.success());
    let h_v: Value = serde_json::from_slice(&handoff_qs.stdout).unwrap();
    assert_eq!(h_v["scope_kind"], "targeted_handoff");
    assert_eq!(h_v["session_id"], "codex-sender-1");
    assert_eq!(h_v["target_session_id"], "codex-recv-2");
    let chk_id = h_v["checkpoint_id"].as_str().unwrap();
    let nonce = h_v["save_nonce"].as_str().unwrap();

    // Native recipient CODEX_THREAD_ID=codex-recv-2 claims handoff without manual --session
    let claim_out = clean_cmd(&iso)
        .env("CODEX_THREAD_ID", "codex-recv-2")
        .args([
            "--offline",
            "anchor",
            "claim",
            chk_id,
            "--repo",
            &repo.to_string_lossy(),
            "--source-revision",
            "1",
            "--source-nonce",
            nonce,
        ])
        .output()
        .unwrap();
    assert!(
        claim_out.status.success(),
        "claim stderr={}",
        String::from_utf8_lossy(&claim_out.stderr)
    );
    let hook_recv = run_hook_cli(
        &iso,
        &[("JEV_PLATFORM", "codex")],
        &json!({"hook_event_name": "SessionStart", "session_id": "codex-recv-2", "cwd": repo}),
    );
    assert!(hook_recv["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .contains("Explicit Codex handoff goal"));

    // Fail-closed controls: malformed, nested, and conflicting identities reject (exit 12, never ManualUnbound or clear)
    let conflict_cases: &[(&[&str], &[(&str, &str)])] = &[
        (&["anchor", "quick-save", "--repo", &repo.to_string_lossy(), "--goal", "bad", "--pin", "main.rs:L1"], &[("CODEX_THREAD_ID", "default")]),
        (&["anchor", "quick-save", "--repo", &repo.to_string_lossy(), "--goal", "bad", "--pin", "main.rs:L1"], &[("CODEX_THREAD_ID", "../escape")]),
        (&["anchor", "quick-save", "--repo", &repo.to_string_lossy(), "--goal", "bad", "--pin", "main.rs:L1"], &[("CODEX_THREAD_ID", "codex-recv-2"), ("ANTIGRAVITY_CONVERSATION_ID", "agy-1")]),
        (&["anchor", "quick-save", "--repo", &repo.to_string_lossy(), "--goal", "bad", "--pin", "main.rs:L1"], &[("CODEX_THREAD_ID", "codex-recv-2"), ("CLAUDE_PROJECT_DIR", "/tmp/c")]),
        (&["anchor", "quick-save", "--repo", &repo.to_string_lossy(), "--goal", "bad", "--pin", "main.rs:L1"], &[("CODEX_THREAD_ID", "codex-recv-2"), ("JEV_SESSION_ID", "other-env")]),
        (&["anchor", "quick-save", "--repo", &repo.to_string_lossy(), "--session", "", "--goal", "bad", "--pin", "main.rs:L1"], &[("CODEX_THREAD_ID", "codex-recv-2")]),
        (&["anchor", "clear", "--repo", &repo.to_string_lossy()], &[("CODEX_THREAD_ID", "codex-recv-2"), ("ANTIGRAVITY_CONVERSATION_ID", "agy-1")]),
    ];
    for (args, envs) in conflict_cases {
        let mut cmd = clean_cmd(&iso);
        cmd.arg("--offline");
        for (k, v) in *envs {
            cmd.env(k, v);
        }
        cmd.args(*args);
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(12), "expected exit 12 for {envs:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("IDENTITY_CONFLICT"));
    }

    // Status exposes identity_conflict=true cleanly
    let status_conf = clean_cmd(&iso)
        .env("CODEX_THREAD_ID", "codex-recv-2")
        .env("ANTIGRAVITY_CONVERSATION_ID", "agy-1")
        .args(["--offline", "anchor", "status", "--repo", &repo.to_string_lossy()])
        .output()
        .unwrap();
    let st_v: Value = serde_json::from_slice(&status_conf.stdout).unwrap();
    assert_eq!(st_v["identity_conflict"], true);
    assert_eq!(st_v["lookup_outcome"], "AMBIGUOUS");

    // Platform mismatch: --platform claude with CODEX_THREAD_ID must NOT bind CODEX_THREAD_ID
    let claude_mismatch = clean_cmd(&iso)
        .env("CODEX_THREAD_ID", "codex-recv-2")
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--platform",
            "claude",
            "--repo",
            &repo.to_string_lossy(),
            "--goal",
            "Explicit platform claude unbound",
            "--pin",
            "main.rs:L1",
        ])
        .output()
        .unwrap();
    assert!(claude_mismatch.status.success());
    let cm_v: Value = serde_json::from_slice(&claude_mismatch.stdout).unwrap();
    assert_eq!(cm_v["platform"], "claude");
    assert_eq!(cm_v["scope_kind"], "manual_unbound");
    assert_eq!(cm_v["session_id"], Value::Null);

    scrub_host_env();
}

#[test]
fn n2_codex_rollout_retained_history_does_not_fire_spurious_meter_and_measures_post_epoch_growth() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_iso(&tmp);
    let repo = tmp.path().join("repo_n2");
    init_repo(&repo);

    let sid = "00000000-0000-4000-8000-0000000003b2";
    let rollout = tmp.path().join("rollout-codex.jsonl");
    write_synthetic_codex_rollout(&rollout, sid, 80); // ~270 KB retained history
    assert!(fs::metadata(&rollout).unwrap().len() > 260_000);

    // 1. Prompt 1 lifecycle: SessionStart(startup) -> UserPromptSubmit
    let _ = run_hook_cli(
        &iso,
        &[("JEV_PLATFORM", "codex")],
        &json!({"hook_event_name": "SessionStart", "source": "startup", "session_id": sid, "cwd": repo, "transcript_path": rollout}),
    );
    let p1 = run_hook_cli(
        &iso,
        &[("JEV_PLATFORM", "codex")],
        &json!({"hook_event_name": "UserPromptSubmit", "session_id": sid, "cwd": repo, "transcript_path": rollout, "prompt": "p1"}),
    );
    assert_eq!(p1, json!({}));

    // 2. Out-of-band quick-save via CODEX_THREAD_ID
    let qs = clean_cmd(&iso)
        .env("CODEX_THREAD_ID", sid)
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--repo",
            &repo.to_string_lossy(),
            "--goal",
            "N2 verify B1-CANARY-2F79AC1C90E5",
            "--pin",
            "main.rs:L1",
        ])
        .output()
        .unwrap();
    assert!(qs.status.success());

    // 3. Compaction appends summary line -> PreCompact + PostCompact + duplicate PostCompact within 5s
    {
        let mut fh = OpenOptions::new().append(true).open(&rollout).unwrap();
        writeln!(
            fh,
            "{}",
            json!({"timestamp": "2026-12-06T08:18:39.000Z", "type": "compacted", "payload": {"message": "Compacted"}})
        )
        .unwrap();
    }
    for ev in ["PreCompact", "PostCompact", "PostCompact"] {
        let _ = run_hook_cli(
            &iso,
            &[("JEV_PLATFORM", "codex")],
            &json!({"hook_event_name": ev, "trigger": "manual", "session_id": sid, "cwd": repo, "transcript_path": rollout}),
        );
    }
    let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    assert_eq!(load_meter(&cdb, Platform::Codex, sid).compact_epoch, 1);

    // 4. SessionStart(source="compact") emits capsule; immediate UserPromptSubmit MUST return {}
    let ss_c = run_hook_cli(
        &iso,
        &[("JEV_PLATFORM", "codex")],
        &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": sid, "cwd": repo, "transcript_path": rollout}),
    );
    assert!(ss_c["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .contains("B1-CANARY-2F79AC1C90E5"));

    // Simulate tiny prompt message appended (~1.5 KB) with ZERO tool calls
    append_synthetic_rollout_bytes(&rollout, 1);
    let immediate_ups = run_hook_cli(
        &iso,
        &[("JEV_PLATFORM", "codex")],
        &json!({"hook_event_name": "UserPromptSubmit", "session_id": sid, "cwd": repo, "transcript_path": rollout, "prompt": "p2"}),
    );
    assert_eq!(
        immediate_ups,
        json!({}),
        "must not emit spurious [Anchor Meter] immediately after compaction/injection"
    );

    let st_out = clean_cmd(&iso)
        .env("CODEX_THREAD_ID", sid)
        .args(["--offline", "anchor", "status", "--repo", &repo.to_string_lossy()])
        .output()
        .unwrap();
    let st_v: Value = serde_json::from_slice(&st_out.stdout).unwrap();
    assert_eq!(st_v["compact_detection_mode"], "lifecycle_hooks");
    assert_eq!(st_v["metric_source"], "transcript_byte_estimate");
    assert!(st_v["post_compact_transcript_growth_est_tokens"].as_i64().unwrap() < 2_000);
    assert_eq!(st_v["recommend_phase_checkpoint"], false);

    // 5. Genuine +160 KB (~40k tokens >= 38k budget) growth triggers Tier-3 advisory cleanly
    append_synthetic_rollout_bytes(&rollout, 48);
    let growth_ups = run_hook_cli(
        &iso,
        &[("JEV_PLATFORM", "codex")],
        &json!({"hook_event_name": "UserPromptSubmit", "session_id": sid, "cwd": repo, "transcript_path": rollout, "prompt": "p3"}),
    );
    let nudge_txt = growth_ups["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(nudge_txt.contains("[Anchor Meter]"));
    assert!(nudge_txt.contains("est. transcript-growth tokens"));
    assert!(nudge_txt.contains("Advisory only"));

    // Next immediate turn stays quiet due to cooldown/threshold
    let quiet_after = run_hook_cli(
        &iso,
        &[("JEV_PLATFORM", "codex")],
        &json!({"hook_event_name": "UserPromptSubmit", "session_id": sid, "cwd": repo, "transcript_path": rollout, "prompt": "p4"}),
    );
    assert_eq!(quiet_after, json!({}));

    scrub_host_env();
}

#[test]
fn n2_multi_epoch_truncation_replacement_missing_antigravity_and_d5_commit_boundaries() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_iso(&tmp);
    let repo = tmp.path().join("repo_n2_edge");
    init_repo(&repo);

    let sid = "00000000-0000-4000-8000-0000000003b3";
    let rollout = tmp.path().join("rollout-epoch.jsonl");
    write_synthetic_codex_rollout(&rollout, sid, 80); // ~270 KB

    // Epoch 1 compact + growth nudge
    std::env::set_var("JEV_PLATFORM", "codex");
    for ev in ["PreCompact", "PostCompact"] {
        let p = json!({"hook_event_name": ev, "trigger": "manual", "session_id": sid, "cwd": repo, "transcript_path": rollout}).to_string();
        let res = prepare_hook_response(&p, &iso.storage);
        if let Some(plan) = res.commit_plan {
            commit_emitted(&iso.storage, &plan);
        }
    }
    append_synthetic_rollout_bytes(&rollout, 48); // +160 KB
    let ups_e1 = run_hook_cli(
        &iso,
        &[("JEV_PLATFORM", "codex")],
        &json!({"hook_event_name": "UserPromptSubmit", "session_id": sid, "cwd": repo, "transcript_path": rollout}),
    );
    assert!(ups_e1["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .contains("[Anchor Meter]"));

    // Epoch 2 (>5s later): backdate last_compact_epoch_ts by 10s, compact again, verify silent turn then +160KB triggers
    {
        let mut cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let _ = priornoesis_anchor::store::update_meter_atomic(&mut cdb, Platform::Codex, sid, |m| {
            m.last_compact_epoch_ts -= 10.0;
        });
    }
    for ev in ["PreCompact", "PostCompact"] {
        let _ = run_hook_cli(
            &iso,
            &[("JEV_PLATFORM", "codex")],
            &json!({"hook_event_name": ev, "trigger": "manual", "turn_id": "epoch-2", "session_id": sid, "cwd": repo, "transcript_path": rollout}),
        );
    }
    {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let m = load_meter(&cdb, Platform::Codex, sid);
        assert_eq!(m.compact_epoch, 2);
        assert_eq!(m.epoch_nudge_count, 0);
    }
    assert_eq!(
        run_hook_cli(
            &iso,
            &[("JEV_PLATFORM", "codex")],
            &json!({"hook_event_name": "UserPromptSubmit", "turn_id": "epoch-2-silent", "session_id": sid, "cwd": repo, "transcript_path": rollout}),
        ),
        json!({})
    );
    append_synthetic_rollout_bytes(&rollout, 48);
    let ups_e2 = run_hook_cli(
        &iso,
        &[("JEV_PLATFORM", "codex")],
        &json!({"hook_event_name": "UserPromptSubmit", "turn_id": "epoch-2-growth", "session_id": sid, "cwd": repo, "transcript_path": rollout}),
    );
    assert!(ups_e2["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .contains("[Anchor Meter]"));

    // Truncation below baseline re-anchors without spurious nudge
    write_synthetic_codex_rollout(&rollout, sid, 1); // shrink from >500 KB to ~4 KB
    assert_eq!(
        run_hook_cli(
            &iso,
            &[("JEV_PLATFORM", "codex")],
            &json!({"hook_event_name": "UserPromptSubmit", "turn_id": "trunc-1", "session_id": sid, "cwd": repo, "transcript_path": rollout}),
        ),
        json!({})
    );

    // Replacement with new file/path (pre-populated 270 KB) anchors at 0 growth first, measures subsequent +160 KB
    let rollout_v2 = tmp.path().join("rollout-replaced.jsonl");
    write_synthetic_codex_rollout(&rollout_v2, sid, 80);
    assert_eq!(
        run_hook_cli(
            &iso,
            &[("JEV_PLATFORM", "codex")],
            &json!({"hook_event_name": "UserPromptSubmit", "turn_id": "repl-1", "session_id": sid, "cwd": repo, "transcript_path": rollout_v2}),
        ),
        json!({})
    );
    {
        let mut cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let _ = priornoesis_anchor::store::update_meter_atomic(&mut cdb, Platform::Codex, sid, |m| {
            m.last_nudge_ts = 0.0;
        });
    }
    append_synthetic_rollout_bytes(&rollout_v2, 48);
    assert!(
        run_hook_cli(
            &iso,
            &[("JEV_PLATFORM", "codex")],
            &json!({"hook_event_name": "UserPromptSubmit", "turn_id": "repl-2", "session_id": sid, "cwd": repo, "transcript_path": rollout_v2}),
        )["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("[Anchor Meter]")
    );

    // Missing / unreadable transcript reports unavailable cleanly + Tier-4 tool milestone remains available
    let sid_missing = "codex-missing-transcript";
    let missing_path = tmp.path().join("does-not-exist.jsonl");
    let res_missing = run_hook_cli(
        &iso,
        &[("JEV_PLATFORM", "codex")],
        &json!({"hook_event_name": "UserPromptSubmit", "session_id": sid_missing, "cwd": repo, "transcript_path": missing_path}),
    );
    assert_eq!(res_missing, json!({}));
    let st_missing = clean_cmd(&iso)
        .env("CODEX_THREAD_ID", sid_missing)
        .args(["--offline", "anchor", "status", "--repo", &repo.to_string_lossy()])
        .output()
        .unwrap();
    let st_mv: Value = serde_json::from_slice(&st_missing.stdout).unwrap();
    assert_eq!(st_mv["compact_detection_mode"], "unavailable");
    assert_eq!(st_mv["metric_source"], "unavailable");
    let mut m4 = AdaptiveMeterState {
        tool_calls: 25,
        ..Default::default()
    };
    assert!(matches!(
        evaluate_pre_invocation_nudge(&mut m4, 0, false, 1000.0),
        NudgeDecision::Meter {
            tier: "tool_call_milestone",
            ..
        }
    ));

    // Existing Antigravity `.jsonl` behavior preserved
    let agy_log = tmp.path().join("agy-transcript.jsonl");
    fs::write(
        &agy_log,
        format!(
            "{}\n{}\n",
            json!({"type": "PLANNER_RESPONSE", "input_tokens": 10_000, "cache_read_tokens": 1_000}),
            json!({"source": "SYSTEM", "type": "CHECKPOINT", "status": "DONE", "step_index": 1, "created_at": "2026-12-06T08:00:00Z", "content": "# Resuming from a compaction\nSummary"})
        ),
    )
    .unwrap();
    let snap = git_snapshot(&repo, true);
    persist_validated_capsule(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "Antigravity intact", "pinned_locations": ["main.rs:L1"], "next_steps": ["Step"]}),
        Platform::Antigravity,
        None,
        Some("agy-preserve"),
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();
    let agy_pre = run_hook_cli(
        &iso,
        &[],
        &json!({"hookEventName": "PreInvocation", "conversationId": "agy-preserve", "workspacePaths": [repo], "transcriptPath": agy_log}),
    );
    assert!(agy_pre["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap()
        .contains("Antigravity intact"));

    // D5 Failed-Emission / Commit Boundary
    let sid_d5 = "codex-d5-boundary";
    let d5_rollout = tmp.path().join("d5-rollout.jsonl");
    write_synthetic_codex_rollout(&d5_rollout, sid_d5, 1); // ~3.5 KB
    let d5_rec = persist_validated_capsule(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "D5 commit boundary check", "pinned_locations": ["main.rs:L1"], "next_steps": ["Check"]}),
        Platform::Codex,
        None,
        Some(sid_d5),
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();
    // Anchor initial baseline via PostCompact -> commit
    std::env::set_var("JEV_PLATFORM", "codex");
    let resolver = UnifiedSymbolResolver::new();
    let mut healthy = Vec::new();
    let init_out = dispatch_hook_to_writer(
        &json!({"hook_event_name": "PostCompact", "trigger": "manual", "session_id": sid_d5, "cwd": repo, "transcript_path": d5_rollout}).to_string(),
        &iso.storage,
        &resolver,
        &mut healthy,
    );
    assert_eq!(init_out, HookEmitOutcome::EmittedAndCommitted);

    let baseline_before = {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        load_meter(&cdb, Platform::Codex, sid_d5).baseline_transcript_bytes
    };
    {
        let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        mark_capsule_needs_reinject(&sdb, &d5_rec.scope_key, d5_rec.revision, &d5_rec.save_nonce, 1)
            .unwrap();
    }
    append_synthetic_rollout_bytes(&d5_rollout, 1);
    let ss_d5_raw =
        json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": sid_d5, "cwd": repo, "transcript_path": d5_rollout})
            .to_string();
    let mut failing = FailingWriter;
    let fail_res = dispatch_hook_to_writer(&ss_d5_raw, &iso.storage, &resolver, &mut failing);
    assert!(matches!(fail_res, HookEmitOutcome::WriteFailed(_)));

    // Failed write MUST NOT clear needs_reinject OR advance baseline_transcript_bytes!
    {
        let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let rec_after_fail = load_capsule_by_scope_checked(&sdb, &d5_rec.scope_key, None)
            .unwrap()
            .unwrap();
        assert!(rec_after_fail.needs_reinject);
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        assert_eq!(
            load_meter(&cdb, Platform::Codex, sid_d5).baseline_transcript_bytes,
            baseline_before
        );
    }

    // Immediate retry succeeds, commits baseline advance and clears needs_reinject
    let mut ok_buf = Vec::new();
    let retry_res = dispatch_hook_to_writer(&ss_d5_raw, &iso.storage, &resolver, &mut ok_buf);
    assert_eq!(retry_res, HookEmitOutcome::EmittedAndCommitted);
    assert!(String::from_utf8_lossy(&ok_buf).contains("D5 commit boundary check"));
    {
        let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let rec_after_ok = load_capsule_by_scope_checked(&sdb, &d5_rec.scope_key, None)
            .unwrap()
            .unwrap();
        assert!(!rec_after_ok.needs_reinject);
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        assert!(load_meter(&cdb, Platform::Codex, sid_d5).baseline_transcript_bytes > baseline_before);
    }

    // D5 failed nudge write leaves epoch_nudge_count == 0 until healthy retry
    append_synthetic_rollout_bytes(&d5_rollout, 48);
    let ups_d5_raw =
        json!({"hook_event_name": "UserPromptSubmit", "session_id": sid_d5, "cwd": repo, "transcript_path": d5_rollout})
            .to_string();
    let mut fail_nudge = FailingWriter;
    assert!(matches!(
        dispatch_hook_to_writer(&ups_d5_raw, &iso.storage, &resolver, &mut fail_nudge),
        HookEmitOutcome::WriteFailed(_)
    ));
    {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        assert_eq!(load_meter(&cdb, Platform::Codex, sid_d5).epoch_nudge_count, 0);
    }
    let mut ok_nudge = Vec::new();
    assert_eq!(
        dispatch_hook_to_writer(&ups_d5_raw, &iso.storage, &resolver, &mut ok_nudge),
        HookEmitOutcome::EmittedAndCommitted
    );
    assert!(String::from_utf8_lossy(&ok_nudge).contains("[Anchor Meter]"));
    {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        assert_eq!(load_meter(&cdb, Platform::Codex, sid_d5).epoch_nudge_count, 1);
    }

    scrub_host_env();
}
