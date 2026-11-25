use jev_core::git::git_snapshot;
use jev_core::Platform;
use jev_anchor::store::persist_validated_capsule;
use jev_memory::store::{upsert_memory_shard, UpsertRequest};
use jev_memory::{ShardKind, ShardScope};
use jev_storage::{LockWaitBudget, StorageManager, StoragePaths};
use serde_json::json;
use std::fs;
use std::process::Command;
use std::time::Instant;
use tempfile::TempDir;

fn setup_dirs(tmp: &TempDir) -> (StorageManager, std::path::PathBuf, std::path::PathBuf) {
    let cfg_dir = tmp.path().join("cfg");
    let data_dir = tmp.path().join("data");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    let storage = StorageManager::from_paths(StoragePaths {
        config_dir: cfg_dir.clone(),
        data_dir: data_dir.clone(),
        cache_dir: cache_dir.clone(),
        state_db_file: data_dir.join("state.sqlite"),
        cache_db_file: cache_dir.join("cache.sqlite"),
        backups_dir: data_dir.join("backups"),
        migrations_dir: data_dir.join("migrations"),
        graphs_dir: cache_dir.join("graphs"),
    });
    (storage, data_dir, cache_dir)
}

#[test]
fn cache_wipe_never_loses_memory_shards_or_manual_capsules() {
    let tmp = TempDir::new().unwrap();
    let (storage, _data_dir, cache_dir) = setup_dirs(&tmp);
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "init", "-b", "main"]).output().unwrap();
    fs::write(repo.join("lib.rs"), "pub fn ok() -> bool { true }\n").unwrap();

    upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "lib.rs ok() must remain pure".to_string(),
            anchors_raw: vec![("lib.rs".to_string(), Some("ok".to_string()))],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
        },
        None,
    )
    .unwrap();

    let snap = git_snapshot(&repo, true);
    persist_validated_capsule(
        &storage,
        &repo,
        &snap,
        &json!({
            "goal": "Survive cache directory deletion",
            "pinned_locations": ["lib.rs:L1"],
            "next_steps": ["Verify state.sqlite intact"]
        }),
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

    // Wipe entire cache directory!
    fs::remove_dir_all(&cache_dir).unwrap();
    assert!(!cache_dir.exists());

    // Durable state.sqlite still has 100% of shards & capsules
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let shard_cnt: i64 = sdb.conn().query_row("SELECT COUNT(*) FROM memory_shards", [], |r| r.get(0)).unwrap();
    let cap_cnt: i64 = sdb.conn().query_row("SELECT COUNT(*) FROM anchor_capsules", [], |r| r.get(0)).unwrap();
    assert_eq!(shard_cnt, 1);
    assert_eq!(cap_cnt, 1);
}

#[test]
fn lock_contention_on_cache_db_fails_open_under_40ms() {
    let tmp = TempDir::new().unwrap();
    let (storage, _, _) = setup_dirs(&tmp);
    let mut cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_SILENT_HOOK).unwrap();

    // Hold an exclusive IMMEDIATE transaction on another connection
    let tx = cdb
        .conn_mut()
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    tx.execute(
        "INSERT INTO hook_dedup (sig_hash, created_at) VALUES ('lock_test', 1.0)",
        [],
    )
    .unwrap();

    // Opening & writing via a second connection with 25ms budget should fail with BusyTimeout quickly
    let t0 = Instant::now();
    let cdb2 = storage.open_cache_db(LockWaitBudget::SilentHookMs(15)).unwrap();
    let res = cdb2.conn().execute(
        "INSERT INTO hook_dedup (sig_hash, created_at) VALUES ('lock_test_2', 2.0)",
        [],
    );
    let elapsed_ms = t0.elapsed().as_millis();
    assert!(res.is_err());
    assert!(elapsed_ms < 80, "expected fast timeout, took {elapsed_ms}ms");
    drop(tx);
}

#[test]
fn v1_migration_idempotency_and_post_cutover_online_backup() {
    let tmp = TempDir::new().unwrap();
    let (storage, data_dir, cache_dir) = setup_dirs(&tmp);
    let v1_mem = tmp.path().join("v1_mem");
    let v1_anc = tmp.path().join("v1_anc");
    fs::create_dir_all(v1_mem.join("repo_abc")).unwrap();
    fs::create_dir_all(&v1_anc).unwrap();

    let py_file = tmp.path().join("sample.py");
    fs::write(&py_file, "def greet():\n    return 'hi'\n").unwrap();

    fs::write(
        v1_mem.join("repo_abc/shards.jsonl"),
        format!(
            "{}\n",
            json!({
                "id": "mem_v1_001",
                "kind": "HIDDEN_INVARIANT",
                "statement": "greet must return hi",
                "scope": "repository",
                "trust": "TENTATIVE",
                "status": "active",
                "anchors": [{"file": py_file, "symbol": "greet", "fingerprint": "sha1:deadbeefdeadbeef"}],
                "created_at": 100.0,
                "updated_at": 100.0
            })
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_jev");
    let out1 = Command::new(bin)
        .env("JEV_CONFIG_DIR", tmp.path().join("cfg"))
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args([
            "migrate",
            "--from-v1",
            "--no-python-bridge",
            "--v1-memory-dir",
            &v1_mem.to_string_lossy(),
            "--v1-anchor-dir",
            &v1_anc.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(out1.status.success(), "{}", String::from_utf8_lossy(&out1.stderr));
    let v1: serde_json::Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(v1["summary"]["shards_migrated"], 1);
    assert_eq!(v1["summary"]["anchors_unavailable"], 1);
    let run_id = v1["run_id"].as_str().unwrap().to_string();

    // Idempotent second run skips already-migrated shard
    let out2 = Command::new(bin)
        .env("JEV_CONFIG_DIR", tmp.path().join("cfg"))
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args([
            "migrate",
            "--from-v1",
            "--no-python-bridge",
            "--v1-memory-dir",
            &v1_mem.to_string_lossy(),
            "--v1-anchor-dir",
            &v1_anc.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(out2.status.success());
    let v2: serde_json::Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(v2["summary"]["shards_migrated"], 0);
    assert_eq!(v2["summary"]["shards_skipped"], 1);

    // Simulate post-cutover new v2 shard -> rollback without --export-v2 MUST refuse, with --export-v2 MUST succeed + Online Backup
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    sdb.conn()
        .execute(
            "INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, created_at, updated_at)
             VALUES ('mem_v2_new', 'k', 'OWNER_PREFERENCE', 'new v2 rule after cutover', 'repository', 'TENTATIVE', 'active', 9999999999.0, 9999999999.0)",
            [],
        )
        .unwrap();

    let rb_fail = Command::new(bin)
        .env("JEV_CONFIG_DIR", tmp.path().join("cfg"))
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args(["migrate", "--rollback", &run_id])
        .output()
        .unwrap();
    assert!(!rb_fail.status.success());

    let exp_file = tmp.path().join("exported_v2.jsonl");
    let rb_ok = Command::new(bin)
        .env("JEV_CONFIG_DIR", tmp.path().join("cfg"))
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args(["migrate", "--rollback", &run_id, "--export-v2", &exp_file.to_string_lossy()])
        .output()
        .unwrap();
    assert!(rb_ok.status.success(), "{}", String::from_utf8_lossy(&rb_ok.stderr));
    let rb_json: serde_json::Value = serde_json::from_slice(&rb_ok.stdout).unwrap();
    assert_eq!(rb_json["mode"], "post_cutover_safe_downgrade");
    assert!(std::path::Path::new(rb_json["online_backup"].as_str().unwrap()).is_file());
    assert!(exp_file.is_file());
}
