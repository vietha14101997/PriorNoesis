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
        "CLAUDE_CODE_SESSION_ID",
        "CLAUDE_CODE_REMOTE_SESSION_ID",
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
    bin: PathBuf,
}

fn setup_iso(tmp: &TempDir) -> IsoEnv {
    scrub_host_env();
    let home = tmp.path().join("home");
    let cfg = tmp.path().join("cfg");
    let data = tmp.path().join("data");
    let cache = tmp.path().join("cache");
    let bin = tmp.path().join("bin");
    for d in [&home, &cfg, &data, &cache, &bin] {
        fs::create_dir_all(d).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
    }
    IsoEnv {
        home,
        cfg,
        data,
        cache,
        bin,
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

fn run_generated_claude_hook(
    cmd_str: &str,
    cwd: &Path,
    iso: &IsoEnv,
    extra_env: &[(&str, &str)],
    payload: &Value,
) -> (i32, Value) {
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(cmd_str)
        .current_dir(cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/opt/homebrew/bin")
        .env("LC_ALL", "C")
        .env("HOME", &iso.home)
        .env("XDG_CONFIG_HOME", &iso.cfg)
        .env("XDG_DATA_HOME", &iso.data)
        .env("XDG_CACHE_HOME", &iso.cache)
        .env("JEV_CONFIG_DIR", &iso.cfg)
        .env("JEV_DATA_DIR", &iso.data)
        .env("JEV_CACHE_DIR", &iso.cache);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let rc = out.status.code().unwrap_or(-1);
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    let val = serde_json::from_str::<Value>(stdout_str.trim())
        .unwrap_or_else(|e| panic!("invalid JSON from `{cmd_str}`: {e}\nraw={stdout_str}"));
    (rc, val)
}

fn install_project_and_get_claude_cmds(iso: &IsoEnv, repo: &Path) -> (PathBuf, Value) {
    let candidate = Path::new(env!("CARGO_BIN_EXE_priornoesis"));
    let inst = clean_bin_cmd(candidate, iso)
        .current_dir(repo)
        .args([
            "install",
            "--project",
            &repo.to_string_lossy(),
            "--bin-dir",
            &iso.bin.to_string_lossy(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(inst.status.success(), "{}", String::from_utf8_lossy(&inst.stderr));
    let claude_cfg: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".claude/settings.local.json")).unwrap())
            .unwrap();
    let installed_bin = if iso.bin.join("priornoesis-offline").is_file() {
        iso.bin.join("priornoesis-offline")
    } else {
        iso.bin.join("priornoesis")
    };
    (installed_bin, claude_cfg)
}

#[test]
fn claude_n1_generated_hook_and_native_cli_synthetic_lifecycle() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_iso(&tmp);
    let repo = tmp.path().join("proj_claude_pos");
    init_repo(&repo);

    let (installed_bin, claude_cfg) = install_project_and_get_claude_cmds(&iso, &repo);
    let session_start_cmd = claude_cfg["hooks"]["SessionStart"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap()
        .to_string();
    let pre_compact_cmd = claude_cfg["hooks"]["PreCompact"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap()
        .to_string();
    let post_tool_cmd = claude_cfg["hooks"]["PostToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(session_start_cmd.ends_with(" hook --platform claude"));
    assert!(pre_compact_cmd.ends_with(" hook --platform claude"));

    // Simulated documented Claude Bash tool shell: CLAUDE_CODE_SESSION_ID present, NO --platform / --session
    let claude_sid = "00000000-0000-4000-8000-000000c1a001";
    let qs = clean_bin_cmd(&installed_bin, &iso)
        .env("CLAUDECODE", "1")
        .env("CLAUDE_PROJECT_DIR", &repo)
        .env("CLAUDE_CODE_SESSION_ID", claude_sid)
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--repo",
            &repo.to_string_lossy(),
            "--goal",
            "Claude synthetic CLAUDE_CODE_SESSION_ID checkpoint",
            "--pin",
            "main.rs:L1",
            "--next",
            "Retrieve via generated --platform claude hook",
        ])
        .output()
        .unwrap();
    assert!(qs.status.success(), "{}", String::from_utf8_lossy(&qs.stderr));
    let qv: Value = serde_json::from_slice(&qs.stdout).unwrap();
    assert_eq!(qv["platform"], "claude");
    assert_eq!(qv["scope_kind"], "session_private");
    assert_eq!(qv["session_id"], claude_sid);

    // Synthetic compaction sequence via generated `.claude/settings.local.json` commands (NO JEV_PLATFORM injected)
    let (rc_pre, v_pre) = run_generated_claude_hook(
        &pre_compact_cmd,
        &repo,
        &iso,
        &[
            ("CLAUDECODE", "1"),
            ("CLAUDE_PROJECT_DIR", &repo.to_string_lossy()),
            ("CLAUDE_CODE_SESSION_ID", claude_sid),
        ],
        &json!({"hook_event_name": "PreCompact", "trigger": "manual", "session_id": claude_sid, "cwd": repo}),
    );
    assert_eq!(rc_pre, 0);
    assert_eq!(v_pre, json!({}));

    let (rc_ss, v_ss) = run_generated_claude_hook(
        &session_start_cmd,
        &repo,
        &iso,
        &[
            ("CLAUDECODE", "1"),
            ("CLAUDE_PROJECT_DIR", &repo.to_string_lossy()),
            ("CLAUDE_CODE_SESSION_ID", claude_sid),
            ("CODEX_THREAD_ID", "stale-codex-should-not-override"),
        ],
        &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": claude_sid, "cwd": repo}),
    );
    assert_eq!(rc_ss, 0);
    let emitted = v_ss["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap_or("");
    assert!(
        emitted.contains("Claude synthetic CLAUDE_CODE_SESSION_ID checkpoint"),
        "unexpected emission: {v_ss}"
    );
    assert!(emitted.contains(&format!("origin=claude:{claude_sid}")));

    // Also verify hook retrieval works on an older Claude version without CLAUDE_CODE_SESSION_ID env
    // (re-arm via PreCompact first, then retrieve via SessionStart(compact) with payload session_id only)
    let _ = run_generated_claude_hook(
        &pre_compact_cmd,
        &repo,
        &iso,
        &[("CLAUDECODE", "1")],
        &json!({"hook_event_name": "PreCompact", "trigger": "auto", "turn_id": "legacy-no-env", "session_id": claude_sid, "cwd": repo}),
    );
    let (rc_ss_noenv, v_ss_noenv) = run_generated_claude_hook(
        &session_start_cmd,
        &repo,
        &iso,
        &[("CLAUDECODE", "1")],
        &json!({"hook_event_name": "SessionStart", "source": "compact", "turn_id": "legacy-no-env-ss", "session_id": claude_sid, "cwd": repo}),
    );
    assert_eq!(rc_ss_noenv, 0);
    assert!(v_ss_noenv["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .contains("Claude synthetic CLAUDE_CODE_SESSION_ID checkpoint"));

    // Verify tool-call tracking + deliberate explicit handoff & native claim remain intact
    let (rc_ptu, v_ptu) = run_generated_claude_hook(
        &post_tool_cmd,
        &repo,
        &iso,
        &[("CLAUDE_CODE_SESSION_ID", claude_sid)],
        &json!({"hook_event_name": "PostToolUse", "session_id": claude_sid, "cwd": repo, "tool_name": "Bash", "tool_response": {"stdout": "ok"}}),
    );
    assert_eq!(rc_ptu, 0);
    assert_eq!(v_ptu, json!({}));

    let recv_sid = "00000000-0000-4000-8000-000000c1a002";
    let handoff = clean_bin_cmd(&installed_bin, &iso)
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--repo",
            &repo.to_string_lossy(),
            "--handoff",
            "--target-platform",
            "claude",
            "--target-session",
            recv_sid,
            "--goal",
            "Deliberate handoff to Claude native receiver",
            "--pin",
            "main.rs:L1",
            "--next",
            "Claim cleanly via CLAUDE_CODE_SESSION_ID",
        ])
        .output()
        .unwrap();
    assert!(handoff.status.success(), "{}", String::from_utf8_lossy(&handoff.stderr));
    let hv: Value = serde_json::from_slice(&handoff.stdout).unwrap();
    assert_eq!(hv["scope_kind"], "targeted_handoff");
    let chk_id = hv["checkpoint_id"].as_str().unwrap();
    let src_rev = hv["revision"].as_i64().unwrap().to_string();
    let src_nonce = hv["save_nonce"].as_str().unwrap();

    // Native recipient with CLAUDE_CODE_SESSION_ID claims without manual --session
    let claim = clean_bin_cmd(&installed_bin, &iso)
        .env("CLAUDE_CODE_SESSION_ID", recv_sid)
        .args([
            "--offline",
            "anchor",
            "claim",
            chk_id,
            "--repo",
            &repo.to_string_lossy(),
            "--source-revision",
            &src_rev,
            "--source-nonce",
            src_nonce,
            "--compact",
        ])
        .output()
        .unwrap();
    assert!(claim.status.success(), "{}", String::from_utf8_lossy(&claim.stderr));
    let status_recv = clean_bin_cmd(&installed_bin, &iso)
        .env("CLAUDE_CODE_SESSION_ID", recv_sid)
        .args(["--offline", "anchor", "status", "--repo", &repo.to_string_lossy()])
        .output()
        .unwrap();
    assert!(status_recv.status.success(), "{}", String::from_utf8_lossy(&status_recv.stderr));
    let cv: Value = serde_json::from_slice(&status_recv.stdout).unwrap();
    assert_eq!(cv["has_anchor"], true);
    assert_eq!(cv["scope_kind"], "session_private");
    assert_eq!(cv["platform"], "claude");
    assert_eq!(cv["session_id"], recv_sid);

    let (rc_recv, v_recv) = run_generated_claude_hook(
        &session_start_cmd,
        &repo,
        &iso,
        &[("CLAUDE_CODE_SESSION_ID", recv_sid)],
        &json!({"hook_event_name": "SessionStart", "source": "compact", "turn_id": "recv-claim-ss", "session_id": recv_sid, "cwd": repo}),
    );
    assert_eq!(rc_recv, 0);
    assert!(v_recv["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .contains("Deliberate handoff to Claude native receiver"));

    scrub_host_env();
}

#[test]
fn claude_n1_negative_isolation_conflicts_and_clear_fork_transitions() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_iso(&tmp);
    let repo = tmp.path().join("proj_claude_neg");
    init_repo(&repo);

    let (installed_bin, claude_cfg) = install_project_and_get_claude_cmds(&iso, &repo);
    let session_start_cmd = claude_cfg["hooks"]["SessionStart"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap()
        .to_string();
    let pre_compact_cmd = claude_cfg["hooks"]["PreCompact"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap()
        .to_string();

    // Seed Session A via CLAUDE_CODE_SESSION_ID
    let sid_a = "00000000-0000-4000-8000-000000c1a111";
    let qs_a = clean_bin_cmd(&installed_bin, &iso)
        .env("CLAUDE_CODE_SESSION_ID", sid_a)
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--repo",
            &repo.to_string_lossy(),
            "--goal",
            "Session A confidential Claude checkpoint",
            "--pin",
            "main.rs:L1",
            "--next",
            "Stay isolated to Session A only",
        ])
        .output()
        .unwrap();
    assert!(qs_a.status.success());

    // 1. Different session ID receives `{}`
    let (rc_diff, v_diff) = run_generated_claude_hook(
        &session_start_cmd,
        &repo,
        &iso,
        &[("CLAUDE_CODE_SESSION_ID", "00000000-0000-4000-8000-000000c1a222")],
        &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": "00000000-0000-4000-8000-000000c1a222", "cwd": repo}),
    );
    assert_eq!(rc_diff, 0);
    assert_eq!(v_diff, json!({}));

    // 2. Missing CLAUDE_CODE_SESSION_ID (older Claude / bare CLAUDECODE) -> ManualUnbound (never leaks via hooks)
    let unbound = clean_bin_cmd(&installed_bin, &iso)
        .env("CLAUDECODE", "1")
        .env("CLAUDE_PROJECT_DIR", &repo)
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--repo",
            &repo.to_string_lossy(),
            "--goal",
            "Unbound manual Claude note",
            "--pin",
            "main.rs:L1",
        ])
        .output()
        .unwrap();
    assert!(unbound.status.success());
    let uv: Value = serde_json::from_slice(&unbound.stdout).unwrap();
    assert_eq!(uv["platform"], "claude");
    assert_eq!(uv["scope_kind"], "manual_unbound");
    assert_eq!(uv["session_id"], Value::Null);

    // 2b. CLAUDE_CODE_REMOTE_SESSION_ID alone MUST NOT bind Claude session_private
    let remote_only = clean_bin_cmd(&installed_bin, &iso)
        .env("CLAUDECODE", "1")
        .env("CLAUDE_CODE_REMOTE_SESSION_ID", "remote-999")
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--repo",
            &repo.to_string_lossy(),
            "--goal",
            "Remote ID must remain manual_unbound",
            "--pin",
            "main.rs:L1",
        ])
        .output()
        .unwrap();
    assert!(remote_only.status.success());
    let rv: Value = serde_json::from_slice(&remote_only.stdout).unwrap();
    assert_eq!(rv["scope_kind"], "manual_unbound");
    assert_eq!(rv["session_id"], Value::Null);

    // 3. Malformed CLAUDE_CODE_SESSION_ID, conflicting JEV_SESSION_ID, stale JEV_SESSION_ID without native,
    //    and conflicting other-host hints ALL fail closed with exit 12 (`IDENTITY_CONFLICT`)
    for envs in [
        vec![("CLAUDE_CODE_SESSION_ID", "default")],
        vec![("CLAUDE_CODE_SESSION_ID", "../escape")],
        vec![("CLAUDE_CODE_SESSION_ID", sid_a), ("JEV_SESSION_ID", "stale-other")],
        vec![("CLAUDE_PROJECT_DIR", repo.to_str().unwrap()), ("JEV_SESSION_ID", "stale-no-native")],
        vec![("CLAUDE_CODE_SESSION_ID", sid_a), ("CODEX_THREAD_ID", "codex-1")],
        vec![("CLAUDE_CODE_SESSION_ID", sid_a), ("ANTIGRAVITY_CONVERSATION_ID", "agy-1")],
        vec![("CLAUDE_CODE_SESSION_ID", sid_a), ("JEV_PLATFORM", "codex")],
    ] {
        let mut cmd = clean_bin_cmd(&installed_bin, &iso);
        for (k, v) in &envs {
            cmd.env(k, v);
        }
        let out = cmd
            .args([
                "--offline",
                "anchor",
                "quick-save",
                "--repo",
                &repo.to_string_lossy(),
                "--goal",
                "Should fail closed",
                "--pin",
                "main.rs:L1",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(12), "expected exit 12 for {envs:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("IDENTITY_CONFLICT"),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 4. Conflicting hook/native identity AND malformed CLAUDE_CODE_SESSION_ID return `{}` without disclosing Session A
    for (idx, bad_hook_env) in [
        vec![("CLAUDE_CODE_SESSION_ID", "different-native-id")],
        vec![("CLAUDE_CODE_SESSION_ID", "../escape")],
    ]
    .into_iter()
    .enumerate()
    {
        let (rc, val) = run_generated_claude_hook(
            &session_start_cmd,
            &repo,
            &iso,
            &bad_hook_env,
            &json!({"hook_event_name": "SessionStart", "source": "compact", "turn_id": format!("conf-hook-{idx}"), "session_id": sid_a, "cwd": repo}),
        );
        assert_eq!(rc, 0);
        assert_eq!(val, json!({}));
    }

    // 5. Synthetic /clear and --fork-session transitions (updated CLAUDE_CODE_SESSION_ID + hook SessionStart source)
    //    DO NOT leak Session A's private capsule!
    let _ = run_generated_claude_hook(
        &pre_compact_cmd,
        &repo,
        &iso,
        &[("CLAUDE_CODE_SESSION_ID", sid_a)],
        &json!({"hook_event_name": "PreCompact", "trigger": "manual", "session_id": sid_a, "cwd": repo}),
    );

    let cleared_sid = "00000000-0000-4000-8000-000000c1ac1r";
    let (rc_clr, v_clr) = run_generated_claude_hook(
        &session_start_cmd,
        &repo,
        &iso,
        &[("CLAUDE_CODE_SESSION_ID", cleared_sid)],
        &json!({"hook_event_name": "SessionStart", "source": "clear", "session_id": cleared_sid, "cwd": repo}),
    );
    assert_eq!(rc_clr, 0);
    assert_eq!(v_clr, json!({}));

    let forked_sid = "00000000-0000-4000-8000-000000c1af0r";
    let (rc_fork, v_fork) = run_generated_claude_hook(
        &session_start_cmd,
        &repo,
        &iso,
        &[("CLAUDE_CODE_SESSION_ID", forked_sid)],
        &json!({"hook_event_name": "SessionStart", "source": "fork", "session_id": forked_sid, "cwd": repo}),
    );
    assert_eq!(rc_fork, 0);
    assert_eq!(v_fork, json!({}));

    // Session A itself STILL retrieves Session A's capsule safely
    let (rc_orig, v_orig) = run_generated_claude_hook(
        &session_start_cmd,
        &repo,
        &iso,
        &[("CLAUDE_CODE_SESSION_ID", sid_a)],
        &json!({"hook_event_name": "SessionStart", "source": "compact", "turn_id": "after-clear-fork", "session_id": sid_a, "cwd": repo}),
    );
    assert_eq!(rc_orig, 0);
    assert!(v_orig["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .contains("Session A confidential Claude checkpoint"));

    scrub_host_env();
}
