use priornoesis_anchor::store::{
    load_capsule_by_scope_checked, load_meter, mark_capsule_needs_reinject,
    persist_validated_capsule, save_meter, update_meter_atomic,
};
use priornoesis_anchor::transcript::{
    measure_transcript_for_meter_detailed, observe_live_transcript, scan_antigravity_transcript,
    TranscriptAvailability, TranscriptMeasurementState,
};
use priornoesis_core::git::git_snapshot;
use priornoesis_core::{now_unix_secs, Platform};
use priornoesis_graph::UnifiedSymbolResolver;
use priornoesis_hooks::{
    commit_emitted, dispatch_hook_to_writer_with_platform, prepare_hook_response_with_platform,
    HookEmitOutcome,
};
use priornoesis_storage::{LockWaitBudget, StorageManager, StoragePaths};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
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

struct IsoEnv {
    home: PathBuf,
    cfg: PathBuf,
    data: PathBuf,
    cache: PathBuf,
    bin: PathBuf,
    storage: StorageManager,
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
        bin,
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

fn run_generated_shell_hook(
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

fn write_rollout_lines(path: &Path, sid: &str, count: usize) {
    let mut s = format!(
        "{}\n",
        json!({"type":"session_meta","payload":{"id":sid,"cwd":"/tmp/repo"}})
    );
    for i in 0..count {
        s.push_str(&format!(
            "{}\n",
            json!({"type":"response_item","id":i,"text":"x".repeat(3300)})
        ));
    }
    fs::write(path, s).unwrap();
}

fn append_rollout_lines(path: &Path, count: usize, tag: usize) {
    let mut fh = OpenOptions::new().append(true).open(path).unwrap();
    for i in 0..count {
        writeln!(
            fh,
            "{}",
            json!({"type":"response_item","tag":tag,"id":i,"text":"y".repeat(3300)})
        )
        .unwrap();
    }
    fh.flush().unwrap();
}

#[cfg(unix)]
struct ChmodRestoreGuard {
    path: PathBuf,
    mode: u32,
}

#[cfg(unix)]
impl Drop for ChmodRestoreGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
    }
}

struct FailingWriter;
impl Write for FailingWriter {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct FlushFailingWriter {
    buf: Vec<u8>,
}
impl Write for FlushFailingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "flush pipe broken"))
    }
}

#[test]
fn n1r_generated_installer_codex_hook_closes_provenance_without_env_and_upgrades_cleanly() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_iso(&tmp);
    let repo = tmp.path().join("proj_n1r");
    init_repo(&repo);

    let candidate = Path::new(env!("CARGO_BIN_EXE_priornoesis"));
    let inst1 = clean_bin_cmd(candidate, &iso)
        .current_dir(&repo)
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
    assert!(inst1.status.success(), "{}", String::from_utf8_lossy(&inst1.stderr));

    // Verify all 4 generated project host configs declare explicit `--platform <host>`
    let codex_cfg: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".codex/hooks.json")).unwrap()).unwrap();
    let claude_cfg: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".claude/settings.local.json")).unwrap())
            .unwrap();
    let agy_cfg: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".agents/hooks.json")).unwrap()).unwrap();
    let devin_cfg: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".devin/hooks.v1.json")).unwrap())
            .unwrap();

    let codex_cmd = codex_cfg["hooks"]["SessionStart"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(codex_cmd.ends_with(" hook --platform codex"), "codex_cmd={codex_cmd}");
    assert!(
        claude_cfg["hooks"]["SessionStart"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .ends_with(" hook --platform claude")
    );
    assert!(
        agy_cfg["jev_anchor"]["SessionStart"][0]["command"]
            .as_str()
            .unwrap()
            .ends_with(" hook --platform antigravity")
    );
    assert!(
        devin_cfg["PostCompaction"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .ends_with(" hook --platform devin")
    );

    let installed_bin = if iso.bin.join("priornoesis-offline").is_file() {
        iso.bin.join("priornoesis-offline")
    } else {
        iso.bin.join("priornoesis")
    };

    // Ordinary automatic CLI quick-save in simulated Codex tool shell (CODEX_THREAD_ID present, NO --platform / --session)
    let codex_sid = "00000000-0000-4000-8000-0000000000a1";
    let qs = clean_bin_cmd(&installed_bin, &iso)
        .env("CODEX_THREAD_ID", codex_sid)
        .args([
            "--offline",
            "anchor",
            "quick-save",
            "--repo",
            &repo.to_string_lossy(),
            "--goal",
            "N1-R installer generated codex provenance marker",
            "--pin",
            "main.rs:L1",
            "--next",
            "Verify exact generated hook command",
        ])
        .output()
        .unwrap();
    assert!(qs.status.success(), "{}", String::from_utf8_lossy(&qs.stderr));
    let qv: Value = serde_json::from_slice(&qs.stdout).unwrap();
    assert_eq!(qv["platform"], "codex");
    assert_eq!(qv["scope_kind"], "session_private");
    assert_eq!(qv["session_id"], codex_sid);

    // Invoke EXACT generated .codex/hooks.json commands via /bin/sh -c with ZERO JEV_PLATFORM and ZERO CODEX_THREAD_ID
    let pre_cmd = codex_cfg["hooks"]["PreCompact"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    let post_cmd = codex_cfg["hooks"]["PostCompact"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    let (rc_pre, v_pre) = run_generated_shell_hook(
        pre_cmd,
        &repo,
        &iso,
        &[],
        &json!({"hook_event_name": "PreCompact", "trigger": "manual", "session_id": codex_sid, "cwd": repo}),
    );
    assert_eq!(rc_pre, 0);
    assert_eq!(v_pre, json!({}));

    let (rc_post, v_post) = run_generated_shell_hook(
        post_cmd,
        &repo,
        &iso,
        &[],
        &json!({"hook_event_name": "PostCompact", "trigger": "manual", "session_id": codex_sid, "cwd": repo}),
    );
    assert_eq!(rc_post, 0);
    assert_eq!(v_post, json!({}));

    // Wrong recipient MUST get `{}` even through the generated `--platform codex` hook
    let wrong_sid = "00000000-0000-4000-8000-0000000000b2";
    let (rc_wrong, v_wrong) = run_generated_shell_hook(
        &codex_cmd,
        &repo,
        &iso,
        &[],
        &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": wrong_sid, "cwd": repo}),
    );
    assert_eq!(rc_wrong, 0);
    assert_eq!(v_wrong, json!({}));

    // Matching recipient with stale ambient override hints MUST still resolve `codex` and emit exact capsule!
    let (rc_match, v_match) = run_generated_shell_hook(
        &codex_cmd,
        &repo,
        &iso,
        &[
            ("JEV_PLATFORM", "claude"),
            ("CLAUDE_PROJECT_DIR", "/tmp/wrong_claude_dir"),
            ("ANTIGRAVITY_CONVERSATION_ID", "agy-stale-99"),
        ],
        &json!({"hook_event_name": "SessionStart", "source": "compact", "session_id": codex_sid, "cwd": repo}),
    );
    assert_eq!(rc_match, 0);
    assert!(
        v_match["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("N1-R installer generated codex provenance marker"),
        "unexpected match output: {v_match}"
    );

    // Invalid `--platform` token AND schema-mismatched payload fail closed cleanly with `{}` (exit 0)
    let bad_plat_cmd = codex_cmd.replace("--platform codex", "--platform bogus-host");
    let (rc_bad_plat, v_bad_plat) = run_generated_shell_hook(
        &bad_plat_cmd,
        &repo,
        &iso,
        &[("JEV_PLATFORM", "codex")],
        &json!({"hook_event_name": "SessionStart", "session_id": codex_sid, "cwd": repo}),
    );
    assert_eq!(rc_bad_plat, 0);
    assert_eq!(v_bad_plat, json!({}));

    let (rc_schema_bad, v_schema_bad) = run_generated_shell_hook(
        &codex_cmd,
        &repo,
        &iso,
        &[],
        &json!({"hookEventName": "SessionStart", "conversationId": codex_sid, "workspacePaths": [repo]}),
    );
    assert_eq!(rc_schema_bad, 0);
    assert_eq!(v_schema_bad, json!({}));

    // Idempotence: second install keeps exact single `--platform codex` hook entry per event
    let inst2 = clean_bin_cmd(candidate, &iso)
        .current_dir(&repo)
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
    assert!(inst2.status.success());
    let inst2_v: Value = serde_json::from_slice(&inst2.stdout).unwrap();
    let codex_cfg2: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".codex/hooks.json")).unwrap()).unwrap();
    assert_eq!(codex_cfg2["hooks"]["SessionStart"].as_array().unwrap().len(), 1);
    assert_eq!(
        codex_cfg2["hooks"]["SessionStart"][0]["hooks"][0]["command"],
        codex_cmd
    );

    // Safe upgrade simulation: roll back manifest + `.codex/hooks.json` entry to legacy `<bin> hook`, re-install, verify clean upgrade
    let legacy_cmd = codex_cmd.replace(" hook --platform codex", " hook");
    let mf_path = PathBuf::from(inst2_v["manifest_path"].as_str().unwrap());
    let mut mf: Value = serde_json::from_str(&fs::read_to_string(&mf_path).unwrap()).unwrap();
    for rec in mf["owned_hooks"].as_array_mut().unwrap() {
        if rec["flavor"] == "codex" {
            rec["command"] = json!(legacy_cmd);
        }
    }
    fs::write(&mf_path, serde_json::to_string_pretty(&mf).unwrap()).unwrap();
    let mut legacy_codex = codex_cfg2.clone();
    for ev in ["SessionStart", "UserPromptSubmit", "PostToolUse", "PreCompact", "PostCompact"] {
        legacy_codex["hooks"][ev][0]["hooks"][0]["command"] = json!(legacy_cmd);
    }
    fs::write(
        repo.join(".codex/hooks.json"),
        serde_json::to_string_pretty(&legacy_codex).unwrap(),
    )
    .unwrap();

    let inst_upgrade = clean_bin_cmd(candidate, &iso)
        .current_dir(&repo)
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
    assert!(inst_upgrade.status.success(), "{}", String::from_utf8_lossy(&inst_upgrade.stderr));
    let upgraded_codex: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".codex/hooks.json")).unwrap()).unwrap();
    assert_eq!(upgraded_codex["hooks"]["SessionStart"].as_array().unwrap().len(), 1);
    assert_eq!(
        upgraded_codex["hooks"]["SessionStart"][0]["hooks"][0]["command"],
        codex_cmd
    );

    // Clean uninstall removes owned `--platform` hooks cleanly
    let uninst = clean_bin_cmd(candidate, &iso)
        .current_dir(&repo)
        .args(["uninstall", "--project", &repo.to_string_lossy(), "--json"])
        .output()
        .unwrap();
    assert!(uninst.status.success(), "{}", String::from_utf8_lossy(&uninst.stderr));
    assert!(!repo.join(".codex/hooks.json").exists());

    scrub_host_env();
}

#[test]
fn m1_measurement_availability_and_baseline_contract_across_fixtures() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_iso(&tmp);
    let repo = tmp.path().join("repo_m1");
    init_repo(&repo);
    let bin = Path::new(env!("CARGO_BIN_EXE_priornoesis"));

    // 1. Metadata available (GenericAppendOnlyBytes):
    //    unknown baseline -> known zero growth -> estimated nonzero growth (without reading content!)
    let codex_sid = "00000000-0000-4000-8000-00000000m1a1";
    let rollout = tmp.path().join("m1-rollout.jsonl");
    write_rollout_lines(&rollout, codex_sid, 10);

    // Pre-baseline meter pointing to rollout with `baseline_initialized = false` and `baseline_transcript_bytes = 0`
    {
        let mut cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let _ = update_meter_atomic(&mut cdb, Platform::Codex, codex_sid, |m| {
            m.lifecycle_tracked = true;
            m.transcript_path = Some(fs::canonicalize(&rollout).unwrap().to_string_lossy().into_owned());
            m.baseline_initialized = false;
            m.baseline_transcript_bytes = 0;
        });
    }
    let st_unknown = clean_bin_cmd(bin, &iso)
        .env("CODEX_THREAD_ID", codex_sid)
        .args(["--offline", "anchor", "status", "--repo", &repo.to_string_lossy()])
        .output()
        .unwrap();
    let st_u: Value = serde_json::from_slice(&st_unknown.stdout).unwrap();
    assert_eq!(st_u["transcript_availability"], "metadata_available");
    assert_eq!(st_u["measurement_state"], "baseline_unknown");
    assert_eq!(st_u["metric_source"], "baseline_unknown");
    assert_eq!(st_u["post_compact_transcript_growth_bytes"], 0);

    // Even chmod 0o000 on the Codex rollout file keeps metadata available cleanly without opening file content!
    #[cfg(unix)]
    let rollout_perm_guard = {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&rollout, fs::Permissions::from_mode(0o000)).unwrap();
        ChmodRestoreGuard {
            path: rollout.clone(),
            mode: 0o644,
        }
    };

    // Anchor baseline via PostCompact -> KnownZeroGrowth
    let resolver = UnifiedSymbolResolver::new();
    let mut sink = Vec::new();
    let pc = json!({"hook_event_name": "PostCompact", "trigger": "manual", "session_id": codex_sid, "cwd": repo, "transcript_path": rollout}).to_string();
    assert_eq!(
        dispatch_hook_to_writer_with_platform(&pc, &iso.storage, &resolver, Some("codex"), &mut sink),
        HookEmitOutcome::EmittedAndCommitted
    );
    let st_zero = clean_bin_cmd(bin, &iso)
        .env("CODEX_THREAD_ID", codex_sid)
        .args(["--offline", "anchor", "status", "--repo", &repo.to_string_lossy()])
        .output()
        .unwrap();
    let st_z: Value = serde_json::from_slice(&st_zero.stdout).unwrap();
    assert_eq!(st_z["transcript_availability"], "metadata_available");
    assert_eq!(st_z["measurement_state"], "known_zero_growth");
    assert_eq!(st_z["metric_source"], "transcript_byte_estimate");
    assert_eq!(st_z["post_compact_transcript_growth_bytes"], 0);

    #[cfg(unix)]
    drop(rollout_perm_guard);

    // Append growth -> EstimatedNonzeroGrowth
    append_rollout_lines(&rollout, 6, 1);
    let st_grown = clean_bin_cmd(bin, &iso)
        .env("CODEX_THREAD_ID", codex_sid)
        .args(["--offline", "anchor", "status", "--repo", &repo.to_string_lossy()])
        .output()
        .unwrap();
    let st_g: Value = serde_json::from_slice(&st_grown.stdout).unwrap();
    assert_eq!(st_g["transcript_availability"], "metadata_available");
    assert_eq!(st_g["measurement_state"], "estimated_nonzero_growth");
    assert!(st_g["post_compact_transcript_growth_bytes"].as_u64().unwrap() > 15_000);
    assert!(st_g["post_compact_transcript_growth_est_tokens"].as_i64().unwrap() > 3_500);

    // 2. Metadata unavailable: unreadable parent dir (chmod 0o000 on unix) AND nonexistent file
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let locked_dir = tmp.path().join("locked_dir");
        fs::create_dir_all(&locked_dir).unwrap();
        let in_locked = locked_dir.join("rollout-locked.jsonl");
        write_rollout_lines(&in_locked, "locked-sid", 2);
        fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).unwrap();
        let _dir_guard = ChmodRestoreGuard {
            path: locked_dir.clone(),
            mode: 0o755,
        };
        let obs_locked = observe_live_transcript(
            Platform::Codex,
            Some(&in_locked.to_string_lossy()),
            Some("locked-sid"),
        );
        assert_eq!(
            obs_locked.availability,
            TranscriptAvailability::MetadataUnavailable
        );
        let mut m_locked = Default::default();
        let rep_locked = measure_transcript_for_meter_detailed(&mut m_locked, &obs_locked);
        assert_eq!(rep_locked.measurement_state, TranscriptMeasurementState::Unavailable);
        assert!(!rep_locked.measurement_usable);
    }

    // 3. Antigravity JSONL: ContentReadable vs ContentUnreadable (chmod 0o000) & Corrupt JSONL
    let agy_sid = "agy-m1-conv-1";
    let agy_dir = iso
        .home
        .join(".gemini/antigravity/brain")
        .join(agy_sid)
        .join(".system_generated/logs");
    fs::create_dir_all(&agy_dir).unwrap();
    let agy_log = agy_dir.join("transcript.jsonl");
    fs::write(
        &agy_log,
        format!(
            "{}\n{}\n",
            json!({"source":"SYSTEM","type":"CHECKPOINT","status":"DONE","step_index":1,"created_at":"2026-12-06T00:00:00Z","content":"# Resuming from a compaction\nSummary"}),
            json!({"type":"USER_MESSAGE","text":"hello"})
        ),
    )
    .unwrap();

    // Readable content works
    let mut m_agy = Default::default();
    let sc_ok = scan_antigravity_transcript(&agy_log, &mut m_agy);
    assert_eq!(sc_ok.availability, TranscriptAvailability::ContentReadable);
    assert_eq!(sc_ok.compact_detection_mode, "event_based");

    // chmod 0o000 makes Antigravity content unreadable -> MUST NOT misreport known zero growth or event_based!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&agy_log, fs::Permissions::from_mode(0o000)).unwrap();
        let _agy_guard = ChmodRestoreGuard {
            path: agy_log.clone(),
            mode: 0o644,
        };
        let mut m_unreadable = m_agy.clone();
        m_unreadable.tool_calls = 30;
        let sc_bad = scan_antigravity_transcript(&agy_log, &mut m_unreadable);
        assert_eq!(sc_bad.availability, TranscriptAvailability::ContentUnreadable);
        assert_eq!(sc_bad.metric_source, "unavailable");
        assert_eq!(sc_bad.compact_detection_mode, "unavailable");

        let st_agy_bad = clean_bin_cmd(bin, &iso)
            .env("ANTIGRAVITY_CONVERSATION_ID", agy_sid)
            .args(["--offline", "anchor", "status", "--repo", &repo.to_string_lossy()])
            .output()
            .unwrap();
        let v_agy_bad: Value = serde_json::from_slice(&st_agy_bad.stdout).unwrap();
        assert_eq!(v_agy_bad["compact_detection_mode"], "unavailable");
        assert_eq!(v_agy_bad["metric_source"], "unavailable");
        assert_eq!(v_agy_bad["transcript_availability"], "content_unreadable");
        assert_eq!(v_agy_bad["measurement_state"], "unavailable");

        // Also ensure PreInvocation hook does NOT suppress Tier 4 tool milestone when transcript content is unreadable
        {
            let mut cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
            let mut st_m = m_agy.clone();
            st_m.tool_calls = 30;
            st_m.epoch_nudge_count = 0;
            st_m.last_nudge_ts = 0.0;
            save_meter(&mut cdb, Platform::Antigravity, agy_sid, &st_m).unwrap();
        }
        let prep = prepare_hook_response_with_platform(
            &json!({"hookEventName": "PreInvocation", "conversationId": agy_sid, "workspacePaths": [repo]}).to_string(),
            &iso.storage,
            &resolver,
            Some("antigravity"),
        );
        let pv: Value = serde_json::from_str(&prep.stdout_json).unwrap();
        let msg = pv["injectSteps"][0]["systemMessage"]["systemMessage"].as_str().unwrap_or("");
        assert!(msg.contains("30 tool calls"), "expected Tier 4 fallback advisory, got: {pv}");
    }

    // Corrupt unparseable JSONL fails as ContentUnreadable without advancing read_offset
    let corrupt_log = tmp.path().join("corrupt-agy.jsonl");
    fs::write(&corrupt_log, "not-valid-json-line-1\nstill-broken\n").unwrap();
    let mut m_corrupt = Default::default();
    let sc_corrupt = scan_antigravity_transcript(&corrupt_log, &mut m_corrupt);
    assert_eq!(sc_corrupt.availability, TranscriptAvailability::ContentUnreadable);
    assert_eq!(sc_corrupt.metric_source, "unavailable");
    assert_eq!(m_corrupt.read_offset, 0);

    scrub_host_env();
}

#[test]
fn m2_duplicate_compact_preserves_growth_and_stale_prepared_reset_does_not_clobber_newer_generation() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let iso = setup_iso(&tmp);
    let repo = tmp.path().join("repo_m2");
    init_repo(&repo);
    let snap = git_snapshot(&repo, true);
    let resolver = UnifiedSymbolResolver::new();

    // Part A1: PreCompact -> PostCompact -> genuine growth + tool calls -> delayed/duplicate PostCompact within 5s
    let sid_a = "00000000-0000-4000-8000-00000000m2a1";
    let rollout_a = tmp.path().join("rollout-m2a.jsonl");
    write_rollout_lines(&rollout_a, sid_a, 20);
    let cap_a = persist_validated_capsule(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "M2 duplicate compact non-erasure", "pinned_locations": ["main.rs:L1"], "next_steps": ["Verify"]}),
        Platform::Codex,
        None,
        Some(sid_a),
        None,
        false,
        true,
        false,
        "manual_quick",
        None,
    )
    .unwrap();

    for (ev, tid) in [("PreCompact", "t1-pre"), ("PostCompact", "t1-post")] {
        let mut sink = Vec::new();
        let raw = json!({"hook_event_name": ev, "trigger": "manual", "turn_id": tid, "session_id": sid_a, "cwd": repo, "transcript_path": rollout_a}).to_string();
        assert_eq!(
            dispatch_hook_to_writer_with_platform(&raw, &iso.storage, &resolver, Some("codex"), &mut sink),
            HookEmitOutcome::EmittedAndCommitted
        );
    }
    // Emit SessionStart(compact) to clear needs_reinject cleanly in Epoch 1
    {
        let mut sink = Vec::new();
        let ss = json!({"hook_event_name": "SessionStart", "source": "compact", "turn_id": "t1-ss", "session_id": sid_a, "cwd": repo, "transcript_path": rollout_a}).to_string();
        assert_eq!(
            dispatch_hook_to_writer_with_platform(&ss, &iso.storage, &resolver, Some("codex"), &mut sink),
            HookEmitOutcome::EmittedAndCommitted
        );
    }
    let baseline_ep1 = {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        load_meter(&cdb, Platform::Codex, sid_a).baseline_transcript_bytes
    };

    // Simulate genuine post-compaction tool usage + rollout growth (+180 KB)
    for call_i in 0..2 {
        let mut sink = Vec::new();
        let ptu = json!({
            "hook_event_name": "PostToolUse",
            "turn_id": format!("t1-tool-{call_i}"),
            "session_id": sid_a,
            "cwd": repo,
            "tool_name": "read_file",
            "tool_response": {"stdout": "z".repeat(4_000)},
        })
        .to_string();
        assert_eq!(
            dispatch_hook_to_writer_with_platform(&ptu, &iso.storage, &resolver, Some("codex"), &mut sink),
            HookEmitOutcome::EmittedAndCommitted
        );
    }
    append_rollout_lines(&rollout_a, 54, 1);

    let (acc_before_dup, calls_before_dup) = {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let m = load_meter(&cdb, Platform::Codex, sid_a);
        (m.accumulated_tool_tokens, m.tool_calls)
    };
    assert!(acc_before_dup > 0);
    assert_eq!(calls_before_dup, 2);

    // Delayed/duplicate PostCompact (distinct turn_id bypassing stdin dedup, within 5s of Epoch 1!)
    {
        let mut sink = Vec::new();
        let dup_post = json!({"hook_event_name": "PostCompact", "trigger": "manual", "turn_id": "t1-post-duplicate", "session_id": sid_a, "cwd": repo, "transcript_path": rollout_a}).to_string();
        assert_eq!(
            dispatch_hook_to_writer_with_platform(&dup_post, &iso.storage, &resolver, Some("codex"), &mut sink),
            HookEmitOutcome::EmittedAndCommitted
        );
    }

    // Genuine growth, tool calls, baseline, AND non-rearmed needs_reinject MUST all survive!
    {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let m = load_meter(&cdb, Platform::Codex, sid_a);
        assert_eq!(m.compact_epoch, 1);
        assert_eq!(m.baseline_transcript_bytes, baseline_ep1);
        assert_eq!(m.accumulated_tool_tokens, acc_before_dup);
        assert_eq!(m.tool_calls, calls_before_dup);
        let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let rec = load_capsule_by_scope_checked(&sdb, &cap_a.scope_key, None)
            .unwrap()
            .unwrap();
        assert!(!rec.needs_reinject, "duplicate PostCompact must not re-arm needs_reinject");
    }

    // Subsequent UserPromptSubmit MUST still fire `[Anchor Meter]` for the genuine Epoch 1 growth!
    let mut ups_buf = Vec::new();
    let ups = json!({"hook_event_name": "UserPromptSubmit", "turn_id": "t1-ups", "session_id": sid_a, "cwd": repo, "transcript_path": rollout_a}).to_string();
    assert_eq!(
        dispatch_hook_to_writer_with_platform(&ups, &iso.storage, &resolver, Some("codex"), &mut ups_buf),
        HookEmitOutcome::EmittedAndCommitted
    );
    let ups_v: Value = serde_json::from_slice(&ups_buf).unwrap();
    assert!(
        ups_v["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("[Anchor Meter]"),
        "expected meter nudge after duplicate PostCompact, got {ups_v}"
    );

    // Distinct subsequent compaction (Epoch 2, >5s later): cleanly advances 1 -> 2, resets counters & re-anchors
    {
        let mut cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let _ = update_meter_atomic(&mut cdb, Platform::Codex, sid_a, |m| {
            m.last_compact_epoch_ts -= 10.0;
        });
    }
    for (ev, tid) in [("PreCompact", "t2-pre"), ("PostCompact", "t2-post")] {
        let mut sink = Vec::new();
        let raw = json!({"hook_event_name": ev, "trigger": "manual", "turn_id": tid, "session_id": sid_a, "cwd": repo, "transcript_path": rollout_a}).to_string();
        assert_eq!(
            dispatch_hook_to_writer_with_platform(&raw, &iso.storage, &resolver, Some("codex"), &mut sink),
            HookEmitOutcome::EmittedAndCommitted
        );
    }
    {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let m2 = load_meter(&cdb, Platform::Codex, sid_a);
        assert_eq!(m2.compact_epoch, 2);
        assert_eq!(m2.epoch_nudge_count, 0);
        assert_eq!(m2.accumulated_tool_tokens, 0);
        assert_eq!(m2.tool_calls, 0);
        assert!(m2.baseline_transcript_bytes > baseline_ep1);
    }

    // Part A2: Standalone PostCompact -> genuine growth -> duplicate PostCompact within 5s
    let sid_standalone = "00000000-0000-4000-8000-00000000m2a2";
    let rollout_sa = tmp.path().join("rollout-m2sa.jsonl");
    write_rollout_lines(&rollout_sa, sid_standalone, 10);
    {
        let mut sink = Vec::new();
        let r1 = json!({"hook_event_name": "PostCompact", "turn_id": "sa-1", "session_id": sid_standalone, "cwd": repo, "transcript_path": rollout_sa}).to_string();
        assert_eq!(
            dispatch_hook_to_writer_with_platform(&r1, &iso.storage, &resolver, Some("codex"), &mut sink),
            HookEmitOutcome::EmittedAndCommitted
        );
    }
    let sa_base = {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        load_meter(&cdb, Platform::Codex, sid_standalone).baseline_transcript_bytes
    };
    {
        let mut sink = Vec::new();
        let ptu = json!({"hook_event_name": "PostToolUse", "turn_id": "sa-tool", "session_id": sid_standalone, "cwd": repo, "tool_name": "read_file", "tool_response": {"stdout": "q".repeat(3_800)}}).to_string();
        assert_eq!(
            dispatch_hook_to_writer_with_platform(&ptu, &iso.storage, &resolver, Some("codex"), &mut sink),
            HookEmitOutcome::EmittedAndCommitted
        );
    }
    append_rollout_lines(&rollout_sa, 10, 2);
    {
        let mut sink = Vec::new();
        let r_dup = json!({"hook_event_name": "PostCompact", "turn_id": "sa-1-dup", "session_id": sid_standalone, "cwd": repo, "transcript_path": rollout_sa}).to_string();
        assert_eq!(
            dispatch_hook_to_writer_with_platform(&r_dup, &iso.storage, &resolver, Some("codex"), &mut sink),
            HookEmitOutcome::EmittedAndCommitted
        );
    }
    {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let m_sa = load_meter(&cdb, Platform::Codex, sid_standalone);
        assert_eq!(m_sa.compact_epoch, 1);
        assert_eq!(m_sa.baseline_transcript_bytes, sa_base);
        assert!(m_sa.accumulated_tool_tokens > 0);
    }

    // Part B1: Stale prepared ResetAfterInject MUST NOT clobber newer transcript path within same compact_epoch
    let sid_b1 = "00000000-0000-4000-8000-00000000m2b1";
    let r_old = tmp.path().join("rollout-old.jsonl");
    let r_new = tmp.path().join("rollout-new.jsonl");
    write_rollout_lines(&r_old, sid_b1, 15); // larger stale file
    write_rollout_lines(&r_new, sid_b1, 4); // newer smaller file
    let cap_b1 = persist_validated_capsule(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "M2 stale ResetAfterInject path race", "pinned_locations": ["main.rs:L1"], "next_steps": ["Check"]}),
        Platform::Codex,
        None,
        Some(sid_b1),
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
        mark_capsule_needs_reinject(&sdb, &cap_b1.scope_key, cap_b1.revision, &cap_b1.save_nonce, 1)
            .unwrap();
        let mut cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let _ = update_meter_atomic(&mut cdb, Platform::Codex, sid_b1, |m| {
            m.compact_epoch = 1;
            m.last_compact_epoch_ts = now_unix_secs();
        });
    }
    let stale_prep = prepare_hook_response_with_platform(
        &json!({"hook_event_name": "UserPromptSubmit", "turn_id": "b1-stale", "session_id": sid_b1, "cwd": repo, "transcript_path": r_old}).to_string(),
        &iso.storage,
        &resolver,
        Some("codex"),
    );
    let stale_plan = stale_prep.commit_plan.expect("prepared inject");

    // Newer observation transitions to r_new within SAME compact_epoch (gen increments 1 -> 2)
    {
        let mut sink = Vec::new();
        let newer_ups = json!({"hook_event_name": "UserPromptSubmit", "turn_id": "b1-newer", "session_id": sid_b1, "cwd": repo, "transcript_path": r_new}).to_string();
        assert_eq!(
            dispatch_hook_to_writer_with_platform(&newer_ups, &iso.storage, &resolver, Some("codex"), &mut sink),
            HookEmitOutcome::EmittedAndCommitted
        );
    }
    let expected_new_path = fs::canonicalize(&r_new).unwrap().to_string_lossy().into_owned();
    let expected_new_size = fs::metadata(&r_new).unwrap().len();
    let gen_after_new = {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        load_meter(&cdb, Platform::Codex, sid_b1).transcript_generation
    };

    // Now late-arriving stale commit_emitted runs: MUST NOT overwrite r_new path/baseline/generation!
    commit_emitted(&iso.storage, &stale_plan);
    {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let m_b1 = load_meter(&cdb, Platform::Codex, sid_b1);
        assert_eq!(m_b1.transcript_path.as_deref(), Some(expected_new_path.as_str()));
        assert_eq!(m_b1.baseline_transcript_bytes, expected_new_size);
        assert_eq!(m_b1.transcript_generation, gen_after_new);
    }

    // Part B2: Same-path atomic inode replacement before commit_emitted + D5 failed write & flush boundary
    let sid_b2 = "00000000-0000-4000-8000-00000000m2b2";
    let r_atomic = tmp.path().join("rollout-atomic.jsonl");
    write_rollout_lines(&r_atomic, sid_b2, 12);
    let cap_b2 = persist_validated_capsule(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "M2 inode replacement and D5 write/flush boundary", "pinned_locations": ["main.rs:L1"], "next_steps": ["Check"]}),
        Platform::Codex,
        None,
        Some(sid_b2),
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
        mark_capsule_needs_reinject(&sdb, &cap_b2.scope_key, cap_b2.revision, &cap_b2.save_nonce, 1)
            .unwrap();
        let mut cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let _ = update_meter_atomic(&mut cdb, Platform::Codex, sid_b2, |m| {
            m.compact_epoch = 1;
            m.last_compact_epoch_ts = now_unix_secs();
        });
    }

    // D5: Failed Write AND Failed Flush retain prior durable delivery state
    let d5_raw = json!({"hook_event_name": "SessionStart", "source": "compact", "turn_id": "b2-d5", "session_id": sid_b2, "cwd": repo, "transcript_path": r_atomic}).to_string();
    let mut w_fail = FailingWriter;
    assert!(matches!(
        dispatch_hook_to_writer_with_platform(&d5_raw, &iso.storage, &resolver, Some("codex"), &mut w_fail),
        HookEmitOutcome::WriteFailed(_)
    ));
    let mut f_fail = FlushFailingWriter { buf: Vec::new() };
    assert!(matches!(
        dispatch_hook_to_writer_with_platform(&d5_raw, &iso.storage, &resolver, Some("codex"), &mut f_fail),
        HookEmitOutcome::FlushFailed(_)
    ));
    {
        let sdb = iso.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let rec_b2 = load_capsule_by_scope_checked(&sdb, &cap_b2.scope_key, None)
            .unwrap()
            .unwrap();
        assert!(rec_b2.needs_reinject);
        assert!(rec_b2.injected_sessions.is_empty());
    }

    // Prepare with inode 1, then atomically replace r_atomic -> inode 2 via PostCompact before commit_emitted!
    let prep_ino1 = prepare_hook_response_with_platform(&d5_raw, &iso.storage, &resolver, Some("codex"));
    let plan_ino1 = prep_ino1.commit_plan.expect("prepared plan on inode 1");
    let r_atomic_tmp = tmp.path().join("rollout-atomic.jsonl.new");
    write_rollout_lines(&r_atomic_tmp, sid_b2, 3);
    fs::rename(&r_atomic_tmp, &r_atomic).unwrap();
    let (new_ino, new_size_ino2) = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let md = fs::metadata(&r_atomic).unwrap();
            (md.ino(), md.len())
        }
        #[cfg(not(unix))]
        {
            (0u64, fs::metadata(&r_atomic).unwrap().len())
        }
    };
    {
        let mut sink = Vec::new();
        let ups_ino2 = json!({"hook_event_name": "UserPromptSubmit", "turn_id": "b2-ino2", "session_id": sid_b2, "cwd": repo, "transcript_path": r_atomic}).to_string();
        assert_eq!(
            dispatch_hook_to_writer_with_platform(&ups_ino2, &iso.storage, &resolver, Some("codex"), &mut sink),
            HookEmitOutcome::EmittedAndCommitted
        );
    }
    let gen_ino2 = {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        load_meter(&cdb, Platform::Codex, sid_b2).transcript_generation
    };
    commit_emitted(&iso.storage, &plan_ino1);
    {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let m_after = load_meter(&cdb, Platform::Codex, sid_b2);
        #[cfg(unix)]
        assert_eq!(m_after.transcript_ino, new_ino);
        assert_eq!(m_after.baseline_transcript_bytes, new_size_ino2);
        assert_eq!(m_after.transcript_generation, gen_ino2);
    }

    // Part B3: Same-path, same-inode truncation before commit_emitted within same compact_epoch
    let sid_b3 = "00000000-0000-4000-8000-00000000m2b3";
    let r_trunc = tmp.path().join("rollout-trunc.jsonl");
    write_rollout_lines(&r_trunc, sid_b3, 18); // ~60 KB
    let cap_b3 = persist_validated_capsule(
        &iso.storage,
        &repo,
        &snap,
        &json!({"goal": "M2 stale ResetAfterInject truncation race", "pinned_locations": ["main.rs:L1"], "next_steps": ["Check"]}),
        Platform::Codex,
        None,
        Some(sid_b3),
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
        mark_capsule_needs_reinject(&sdb, &cap_b3.scope_key, cap_b3.revision, &cap_b3.save_nonce, 1)
            .unwrap();
        let mut cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let _ = update_meter_atomic(&mut cdb, Platform::Codex, sid_b3, |m| {
            m.compact_epoch = 1;
            m.last_compact_epoch_ts = now_unix_secs();
        });
    }
    let stale_trunc_prep = prepare_hook_response_with_platform(
        &json!({"hook_event_name": "SessionStart", "source": "compact", "turn_id": "b3-stale", "session_id": sid_b3, "cwd": repo, "transcript_path": r_trunc}).to_string(),
        &iso.storage,
        &resolver,
        Some("codex"),
    );
    let stale_trunc_plan = stale_trunc_prep.commit_plan.expect("prepared trunc plan");
    // In-place truncate (same path, same inode via OpenOptions truncate, not rename!) to < 4 KB
    {
        let mut fh = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&r_trunc)
            .unwrap();
        writeln!(fh, "{}", json!({"type":"session_meta","payload":{"id":sid_b3}})).unwrap();
        fh.flush().unwrap();
    }
    let truncated_size = fs::metadata(&r_trunc).unwrap().len();
    {
        let mut sink = Vec::new();
        let ups_trunc = json!({"hook_event_name": "UserPromptSubmit", "turn_id": "b3-after-trunc", "session_id": sid_b3, "cwd": repo, "transcript_path": r_trunc}).to_string();
        assert_eq!(
            dispatch_hook_to_writer_with_platform(&ups_trunc, &iso.storage, &resolver, Some("codex"), &mut sink),
            HookEmitOutcome::EmittedAndCommitted
        );
    }
    let gen_after_trunc = {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        load_meter(&cdb, Platform::Codex, sid_b3).transcript_generation
    };
    commit_emitted(&iso.storage, &stale_trunc_plan);
    {
        let cdb = iso.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let m_b3 = load_meter(&cdb, Platform::Codex, sid_b3);
        assert_eq!(m_b3.baseline_transcript_bytes, truncated_size);
        assert_eq!(m_b3.transcript_generation, gen_after_trunc);
    }

    scrub_host_env();
}
