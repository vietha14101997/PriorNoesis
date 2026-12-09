use priornoesis_memory::store::{upsert_memory_shard, UpsertRequest};
use priornoesis_memory::{ShardKind, ShardScope};
use priornoesis_storage::{LockWaitBudget, StorageManager, StoragePaths};
use serde_json::json;
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Instant;
use tempfile::TempDir;

#[test]
fn hook_cli_latency_p95_under_50ms_and_16_thread_soak() {
    let tmp = TempDir::new().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let data_dir = tmp.path().join("data");
    let cache_dir = tmp.path().join("cache");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&repo).unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "init", "-b", "main"]).output().unwrap();
    fs::write(repo.join("lib.rs"), "pub fn run() {}\n").unwrap();

    // 1. 16-thread concurrency soak across state.sqlite + cache.sqlite
    let storage = Arc::new(StorageManager::from_paths(StoragePaths {
        config_dir: cfg_dir.clone(),
        data_dir: data_dir.clone(),
        cache_dir: cache_dir.clone(),
        state_db_file: data_dir.join("state.sqlite"),
        cache_db_file: cache_dir.join("cache.sqlite"),
        backups_dir: data_dir.join("backups"),
        migrations_dir: data_dir.join("migrations"),
        graphs_dir: cache_dir.join("graphs"),
    }));

    let mut handles = Vec::new();
    for tid in 0..16 {
        let st = Arc::clone(&storage);
        let rp = repo.clone();
        handles.push(std::thread::spawn(move || {
            let mut local_ok = 0usize;
            let mut local_retries = 0u32;
            for iter in 0..5 {
                let outcome = upsert_memory_shard(
                    &st,
                    &UpsertRequest {
                        repo_root: rp.clone(),
                        kind: ShardKind::OwnerPreference,
                        statement: format!("Concurrent invariant thread {tid} iteration {iter} check"),
                        anchors_raw: vec![],
                        evidence: Some("user_explicit".to_string()),
                        explicit_supersedes: vec![],
                        scope: Some(ShardScope::Repository),
                        owner_confirmed: false,
                        trust_override: None,
                        skip_durability_gate: false,
                    },
                    None,
                )
                .expect("16-thread soak upsert must succeed without silent failure");
                local_ok += 1;
                local_retries += outcome.cas_retries;
                let payload = json!({
                    "hook_event_name": "PostToolUse",
                    "session_id": format!("soak-{tid}"),
                    "cwd": rp,
                    "tool_name": "Read",
                    "tool_input": {"file_path": "lib.rs"},
                    "tool_response": {"stdout": "ok"}
                })
                .to_string();
                let out = priornoesis_hooks::prepare_hook_response(&payload, &st);
                if let Some(plan) = out.commit_plan {
                    priornoesis_hooks::commit_emitted(&st, &plan);
                }
            }
            (local_ok, local_retries)
        }));
    }
    let mut total_ok = 0usize;
    let mut total_cas_retries = 0u32;
    for h in handles {
        let (ok, retries) = h.join().unwrap();
        total_ok += ok;
        total_cas_retries += retries;
    }
    assert_eq!(total_ok, 80, "all 80 concurrent upserts must succeed");

    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    assert!(sdb.integrity_check().unwrap());
    assert!(cdb.integrity_check().unwrap());
    let persisted: i64 = sdb
        .conn()
        .query_row("SELECT COUNT(*) FROM memory_shards", [], |r| r.get(0))
        .unwrap();
    assert_eq!(persisted, 80);
    println!("16-thread soak: 80/80 upserts ok (total_cas_retries={total_cas_retries})");

    // 1b. Multi-process CLI concurrency: 6 parallel `priornoesis memory remember` child processes
    let bin = env!("CARGO_BIN_EXE_priornoesis");
    let mut proc_children = Vec::new();
    for p in 0..6 {
        let child = Command::new(bin)
            .env("JEV_CONFIG_DIR", &cfg_dir)
            .env("JEV_DATA_DIR", &data_dir)
            .env("JEV_CACHE_DIR", &cache_dir)
            .args([
                "--offline",
                "memory",
                "remember",
                "--repo",
                &repo.to_string_lossy(),
                "--kind",
                "HIDDEN_INVARIANT",
                "--file",
                "lib.rs",
                "--symbol",
                "run",
                "--statement",
                &format!("Multi-process invariant {p} must keep lib.rs pure"),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        proc_children.push(child);
    }
    for ch in proc_children {
        let out = ch.wait_with_output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }
    let persisted_after_mp: i64 = sdb
        .conn()
        .query_row("SELECT COUNT(*) FROM memory_shards", [], |r| r.get(0))
        .unwrap();
    assert_eq!(persisted_after_mp, 86);

    // 2. 200 sequential `priornoesis hook` CLI invocations measuring end-to-end process latency
    let mut times_ms = Vec::with_capacity(200);
    for i in 0..200 {
        let payload = json!({
            "hook_event_name": "PostToolUse",
            "session_id": "bench-sess",
            "cwd": repo,
            "tool_name": "Read",
            "tool_input": {"file_path": "lib.rs", "iter": i},
            "tool_response": {"stdout": "ok"}
        })
        .to_string();
        let t0 = Instant::now();
        let mut child = Command::new(bin)
            .env("JEV_CONFIG_DIR", &cfg_dir)
            .env("JEV_DATA_DIR", &data_dir)
            .env("JEV_CACHE_DIR", &cache_dir)
            .arg("hook")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(payload.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        let elapsed = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(out.status.success());
        times_ms.push(elapsed);
    }
    times_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p50 = times_ms[100];
    let p95 = times_ms[189];
    let p99 = times_ms[197];
    println!("priornoesis hook latency (200 runs): p50={p50:.2}ms p95={p95:.2}ms p99={p99:.2}ms");
    assert!(p95 < 50.0, "hook p95={p95:.2}ms exceeded 50ms budget!");
}
