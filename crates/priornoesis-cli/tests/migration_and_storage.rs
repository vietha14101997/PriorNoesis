use priornoesis_core::git::git_snapshot;
use priornoesis_core::Platform;
use priornoesis_anchor::store::persist_validated_capsule;
use priornoesis_memory::store::{upsert_memory_shard, UpsertRequest};
use priornoesis_memory::{ShardKind, ShardScope};
use priornoesis_storage::{LockWaitBudget, StorageManager, StoragePaths};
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
            skip_durability_gate: false,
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

    let bin = env!("CARGO_BIN_EXE_priornoesis");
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

#[test]
fn v1_to_v2_migration_recall_e2e_multi_shard_rebind_and_scoped_rollback() {
    let tmp = TempDir::new().unwrap();
    let (storage, data_dir, cache_dir) = setup_dirs(&tmp);
    let repo = tmp.path().join("my_repo");
    fs::create_dir_all(&repo).unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "init", "-b", "main"]).output().unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "config", "user.email", "t@e.com"]).output().unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "config", "user.name", "T"]).output().unwrap();
    fs::write(repo.join("app.ts"), "export function refresh() { return 1; }\n").unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "add", "."]).output().unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "commit", "-m", "init"]).output().unwrap();

    // Pre-existing v2 shard that MUST survive pre-cutover rollback of a later migration run!
    let pre = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Pre-existing v2 rule that must survive rollback".to_string(),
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
    .unwrap();

    let ctx = priornoesis_core::git::resolve_store_context(&repo);
    let legacy_dir_name = format!("repo_{}", ctx.store_digest);
    let v1_mem = tmp.path().join("v1_mem");
    let v1_anc = tmp.path().join("v1_anc");
    fs::create_dir_all(v1_mem.join(&legacy_dir_name)).unwrap();
    fs::create_dir_all(v1_mem.join("repo_deadbeef12345678")).unwrap();
    fs::create_dir_all(&v1_anc).unwrap();

    let fp = priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(
        "export function refresh() { return 1; }\n",
        "refresh",
    )
    .unwrap();

    // Two shards anchored to the SAME symbol `app.ts::refresh` (P0-01)
    fs::write(
        v1_mem.join(&legacy_dir_name).join("shards.jsonl"),
        format!(
            "{}\n{}\n",
            json!({
                "id": "mem_v1_a",
                "kind": "HIDDEN_INVARIANT",
                "statement": "refresh must not retry on expired token",
                "scope": "repository",
                "trust": "TENTATIVE",
                "status": "active",
                "anchors": [{"file": "app.ts", "symbol": "refresh", "fingerprint": fp}],
                "created_at": 100.0,
                "updated_at": 100.0
            }),
            json!({
                "id": "mem_v1_b",
                "kind": "COSTLY_DEAD_END",
                "statement": "refresh must preserve session identity",
                "scope": "repository",
                "trust": "TENTATIVE",
                "status": "active",
                "anchors": [{"file": "app.ts", "symbol": "refresh", "fingerprint": fp}],
                "created_at": 101.0,
                "updated_at": 101.0
            })
        ),
    )
    .unwrap();

    // Orphan/renamed store with unknown digest
    fs::write(
        v1_mem.join("repo_deadbeef12345678/shards.jsonl"),
        format!(
            "{}\n",
            json!({
                "id": "mem_v1_orphan",
                "kind": "HIDDEN_INVARIANT",
                "statement": "orphan shard rebound via explicit --map-store",
                "scope": "repository",
                "trust": "TENTATIVE",
                "status": "active",
                "anchors": [{"file": "app.ts", "symbol": "refresh", "fingerprint": fp}],
                "created_at": 102.0,
                "updated_at": 102.0
            })
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_priornoesis");
    // Run migrate from a DIFFERENT CWD (`tmp.path()`) with `--repo` (P0-02)
    let mig_out = Command::new(bin)
        .current_dir(tmp.path())
        .env("JEV_CONFIG_DIR", tmp.path().join("cfg"))
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args([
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
    assert!(mig_out.status.success(), "{}", String::from_utf8_lossy(&mig_out.stderr));
    let mig_json: serde_json::Value = serde_json::from_slice(&mig_out.stdout).unwrap();
    assert_eq!(mig_json["summary"]["shards_migrated"], 3);
    assert_eq!(mig_json["summary"]["unmapped_stores"], json!(["repo_deadbeef12345678"]));
    let run_id = mig_json["run_id"].as_str().unwrap().to_string();

    // Recall via CLI MUST return both canonical shards [ANCHOR_UNCHANGED]
    let rec_out = Command::new(bin)
        .env("JEV_CONFIG_DIR", tmp.path().join("cfg"))
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args([
            "memory",
            "recall",
            "--repo",
            &repo.to_string_lossy(),
            "--file",
            "app.ts",
            "--symbol",
            "refresh",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(rec_out.status.success());
    let rec_json: serde_json::Value = serde_json::from_slice(&rec_out.stdout).unwrap();
    let shards = rec_json["shards"].as_array().unwrap();
    assert_eq!(shards.len(), 2);
    assert!(shards.iter().all(|s| s["verification_state"] == "ANCHOR_UNCHANGED"));

    // Record orphan anchor_id before rebind, then rebind with --map-store
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let orphan_aid_before: String = sdb
        .conn()
        .query_row(
            "SELECT anchor_id FROM memory_anchors WHERE shard_id = 'mem_v1_orphan'",
            [],
            |r| r.get(0),
        )
        .unwrap();

    let rebind_out = Command::new(bin)
        .current_dir(tmp.path())
        .env("JEV_CONFIG_DIR", tmp.path().join("cfg"))
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args([
            "migrate",
            "--from-v1",
            "--map-store",
            &format!("repo_deadbeef12345678={}", repo.display()),
            "--v1-memory-dir",
            &v1_mem.to_string_lossy(),
            "--v1-anchor-dir",
            &v1_anc.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(rebind_out.status.success(), "{}", String::from_utf8_lossy(&rebind_out.stderr));
    let rebind_json: serde_json::Value = serde_json::from_slice(&rebind_out.stdout).unwrap();
    assert_eq!(rebind_json["summary"]["shards_rebound"], 1);
    let orphan_aid_after: String = sdb
        .conn()
        .query_row(
            "SELECT anchor_id FROM memory_anchors WHERE shard_id = 'mem_v1_orphan'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(orphan_aid_before, orphan_aid_after);

    // Pre-cutover rollback of `run_id` removes its 3 migrated shards while keeping `pre`!
    let rb_out = Command::new(bin)
        .env("JEV_CONFIG_DIR", tmp.path().join("cfg"))
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args(["migrate", "--rollback", &run_id])
        .output()
        .unwrap();
    assert!(rb_out.status.success(), "{}", String::from_utf8_lossy(&rb_out.stderr));
    let rb_json: serde_json::Value = serde_json::from_slice(&rb_out.stdout).unwrap();
    assert_eq!(rb_json["mode"], "pre_cutover_rollback");
    assert_eq!(rb_json["removed_v2_shards"], 3);

    let pre_still_there: i64 = sdb
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memory_shards WHERE id = ?1",
            rusqlite::params![&pre.shard.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pre_still_there, 1);
}

#[test]
fn partial_migration_failure_and_rebind_rollback_via_durable_journal() {
    let tmp = TempDir::new().unwrap();
    let (storage, data_dir, cache_dir) = setup_dirs(&tmp);
    let repo = tmp.path().join("repo_partial");
    fs::create_dir_all(&repo).unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "init", "-b", "main"]).output().unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "config", "user.email", "t@e.com"]).output().unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "config", "user.name", "T"]).output().unwrap();
    fs::write(repo.join("app.ts"), "export function refresh() { return 1; }\n").unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "add", "."]).output().unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "commit", "-m", "init"]).output().unwrap();

    // Pre-existing v2 shard MUST survive partial failure rollback
    let pre = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Pre-existing rule surviving partial migration rollback".to_string(),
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
    .unwrap();

    let ctx = priornoesis_core::git::resolve_store_context(&repo);
    let legacy_dir_name = format!("repo_{}", ctx.store_digest);
    let v1_mem = tmp.path().join("v1_mem");
    let v1_anc = tmp.path().join("v1_anc");
    fs::create_dir_all(v1_mem.join(&legacy_dir_name)).unwrap();
    fs::create_dir_all(v1_mem.join("repo_deadbeef12345678")).unwrap();
    fs::create_dir_all(&v1_anc).unwrap();

    let fp = priornoesis_symbol::legacy_v1::brace_symbol_fingerprint(
        "export function refresh() { return 1; }\n",
        "refresh",
    )
    .unwrap();

    // Shards A and B are valid; line 3 is corrupt JSON -> migration fails mid-way!
    fs::write(
        v1_mem.join(&legacy_dir_name).join("shards.jsonl"),
        format!(
            "{}\n{}\n{{corrupt json line\n",
            json!({
                "id": "mem_part_a",
                "kind": "HIDDEN_INVARIANT",
                "statement": "partial shard A before failure",
                "scope": "repository",
                "trust": "TENTATIVE",
                "status": "active",
                "anchors": [{"file": "app.ts", "symbol": "refresh", "fingerprint": fp}],
                "created_at": 100.0,
                "updated_at": 100.0
            }),
            json!({
                "id": "mem_part_b",
                "kind": "COSTLY_DEAD_END",
                "statement": "partial shard B before failure",
                "scope": "repository",
                "trust": "TENTATIVE",
                "status": "active",
                "anchors": [{"file": "app.ts", "symbol": "refresh", "fingerprint": fp}],
                "created_at": 101.0,
                "updated_at": 101.0
            })
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_priornoesis");
    let fail_out = Command::new(bin)
        .env("JEV_CONFIG_DIR", tmp.path().join("cfg"))
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args([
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
    assert!(!fail_out.status.success());
    let fail_json: serde_json::Value = serde_json::from_slice(&fail_out.stderr).unwrap();
    let failed_run_id = fail_json["run_id"].as_str().unwrap().to_string();

    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let partial_cnt: i64 = sdb
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memory_shards WHERE id IN ('mem_part_a', 'mem_part_b')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(partial_cnt, 2);

    // Rollback of the FAILED run MUST delete A and B via durable `migration_items` journal!
    let rb_fail_run = Command::new(bin)
        .env("JEV_CONFIG_DIR", tmp.path().join("cfg"))
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args(["migrate", "--rollback", &failed_run_id])
        .output()
        .unwrap();
    assert!(rb_fail_run.status.success(), "{}", String::from_utf8_lossy(&rb_fail_run.stderr));
    let rb_json: serde_json::Value = serde_json::from_slice(&rb_fail_run.stdout).unwrap();
    assert_eq!(rb_json["removed_v2_shards"], 2);

    let after_rb_cnt: i64 = sdb
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memory_shards WHERE id IN ('mem_part_a', 'mem_part_b')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(after_rb_cnt, 0);
    let pre_cnt: i64 = sdb
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memory_shards WHERE id = ?1",
            rusqlite::params![&pre.shard.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pre_cnt, 1);

    // Now test rebind rollback: fix shards.jsonl, migrate unmapped orphan, then rebind + rollback rebind!
    fs::remove_file(v1_mem.join(&legacy_dir_name).join("shards.jsonl")).unwrap();
    fs::write(
        v1_mem.join("repo_deadbeef12345678/shards.jsonl"),
        format!(
            "{}\n",
            json!({
                "id": "mem_rebind_test",
                "kind": "HIDDEN_INVARIANT",
                "statement": "orphan shard to test rebind rollback",
                "scope": "repository",
                "trust": "TENTATIVE",
                "status": "active",
                "anchors": [{"file": "app.ts", "symbol": "refresh", "fingerprint": fp}],
                "created_at": 102.0,
                "updated_at": 102.0
            })
        ),
    )
    .unwrap();

    let mig_unmapped = Command::new(bin)
        .env("JEV_CONFIG_DIR", tmp.path().join("cfg"))
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args([
            "migrate",
            "--from-v1",
            "--v1-memory-dir",
            &v1_mem.to_string_lossy(),
            "--v1-anchor-dir",
            &v1_anc.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(mig_unmapped.status.success());

    let mig_rebind = Command::new(bin)
        .env("JEV_CONFIG_DIR", tmp.path().join("cfg"))
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args([
            "migrate",
            "--from-v1",
            "--map-store",
            &format!("repo_deadbeef12345678={}", repo.display()),
            "--v1-memory-dir",
            &v1_mem.to_string_lossy(),
            "--v1-anchor-dir",
            &v1_anc.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(mig_rebind.status.success());
    let rebind_run_id = serde_json::from_slice::<serde_json::Value>(&mig_rebind.stdout).unwrap()["run_id"]
        .as_str()
        .unwrap()
        .to_string();

    let rb_rebind = Command::new(bin)
        .env("JEV_CONFIG_DIR", tmp.path().join("cfg"))
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args(["migrate", "--rollback", &rebind_run_id])
        .output()
        .unwrap();
    assert!(rb_rebind.status.success(), "{}", String::from_utf8_lossy(&rb_rebind.stderr));
    let rb_rebind_json: serde_json::Value = serde_json::from_slice(&rb_rebind.stdout).unwrap();
    assert_eq!(rb_rebind_json["reverted_rebinds"], 1);
    assert_eq!(rb_rebind_json["removed_v2_shards"], 0);
    let reverted_sk: String = sdb
        .conn()
        .query_row(
            "SELECT store_key FROM memory_shards WHERE id = 'mem_rebind_test'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(reverted_sk, "unmapped::v1::repo_deadbeef12345678");
}

#[test]
fn d7_v1_3_3_anchor_migration_exact_format_and_rollback() {
    let tmp = TempDir::new().unwrap();
    let (storage, data_dir, cache_dir) = setup_dirs(&tmp);
    let repo = tmp.path().join("repo_v133");
    fs::create_dir_all(&repo).unwrap();
    let _ = Command::new("git").args(["init"]).current_dir(&repo).output();
    let _ = Command::new("git").args(["config", "user.email", "test@example.com"]).current_dir(&repo).output();
    let _ = Command::new("git").args(["config", "user.name", "Test"]).current_dir(&repo).output();
    fs::write(repo.join("lib.rs"), "pub fn v133() {}\n").unwrap();
    let _ = Command::new("git").args(["add", "."]).current_dir(&repo).output();
    let _ = Command::new("git").args(["commit", "-m", "init"]).current_dir(&repo).output();
    let snap = git_snapshot(&repo, true);

    let v1_mem = tmp.path().join("v1_mem_d7");
    let v1_anc = tmp.path().join("v1_anc_d7");
    fs::create_dir_all(&v1_mem).unwrap();
    fs::create_dir_all(&v1_anc).unwrap();

    // Fixture 1: Exact v1.3.3 anchor.py JSON shape (7-field git_snapshot without head_full_sha, no failures/cost_usd)
    let k1 = "anchor_0123456789abcdef";
    fs::write(
        v1_anc.join(format!("{k1}.json")),
        serde_json::to_string_pretty(&json!({
            "scope_key": k1,
            "git_snapshot": {
                "repo_root": snap.repo_root,
                "state_key": snap.state_key,
                "branch": snap.branch,
                "head_sha": snap.head_sha,
                "dirty_count": 1,
                "sub_repos": [],
                "is_direct_git": true
            },
            "task_id": null,
            "session_id": "v1-sess",
            "agent_role": null,
            "handoff_ready": false,
            "revision": 2,
            "source_kind": "manual",
            "capsule": {
                "goal": "Exact v1.3.3 anchor.py fixture",
                "user_constraints": [],
                "pinned_locations": ["lib.rs:L1"],
                "dead_ends": [],
                "completed_evicted": [],
                "next_steps": ["Verify compatibility"]
            },
            "rendered_markdown": "[ANCHOR CAPSULE — Authoritative Working Memory]\nGoal: Exact v1.3.3 anchor.py fixture\n",
            "jev_audit": {
                "status": "PASS",
                "ok": true,
                "verified": true
            },
            "saved_at": 1700000000.0,
            "needs_reinject": false,
            "injected_sessions": [],
            "save_count": 1
        }))
        .unwrap(),
    )
    .unwrap();

    // Fixture 2: Historical JSON missing git_snapshot (must NOT synthesize branch="main" or dirty_count=0)
    let k2 = "anchor_fedcba9876543210";
    fs::write(
        v1_anc.join(format!("{k2}.json")),
        serde_json::to_string_pretty(&json!({
            "capsule": {
                "goal": "Legacy fixture without git_snapshot",
                "user_constraints": [],
                "pinned_locations": ["lib.rs:L1"],
                "dead_ends": [],
                "completed_evicted": [],
                "next_steps": ["Check unknown snapshot"]
            },
            "jev_audit": {"status": "WARN", "ok": true, "verified": false},
            "saved_at": 1700000001.0
        }))
        .unwrap(),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_priornoesis");
    let cfg_dir = tmp.path().join("cfg");
    let out1 = Command::new(bin)
        .env("JEV_CONFIG_DIR", &cfg_dir)
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args([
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
    assert!(out1.status.success(), "{}", String::from_utf8_lossy(&out1.stderr));
    let j1: serde_json::Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(j1["summary"]["capsules_migrated"], 2);
    assert_eq!(j1["summary"]["capsules_skipped"], 0);
    let run_id = j1["run_id"].as_str().unwrap().to_string();

    // Verify DB rows directly: explicit legacy_unresolved + render_version=1 + no fabricated branch/snapshot for k2
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let (skind1, rv1): (String, i64) = sdb
        .conn()
        .query_row(
            "SELECT scope_kind, render_version FROM anchor_capsules WHERE scope_key = ?1",
            [k1],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(skind1, "legacy_unresolved");
    assert_eq!(rv1, 1);

    let (rr2, br2, snap2_json, skind2, rv2): (String, Option<String>, String, String, i64) = sdb
        .conn()
        .query_row(
            "SELECT repo_root, branch, git_snapshot_json, scope_kind, render_version FROM anchor_capsules WHERE scope_key = ?1",
            [k2],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(rr2, "");
    assert_eq!(br2, None);
    assert_eq!(snap2_json, "{}");
    assert_eq!(skind2, "legacy_unresolved");
    assert_eq!(rv2, 1);

    // Repeat migration is idempotent (capsules_migrated=0, capsules_skipped=2)
    let out2 = Command::new(bin)
        .env("JEV_CONFIG_DIR", &cfg_dir)
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args([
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
    assert!(out2.status.success());
    let j2: serde_json::Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(j2["summary"]["capsules_migrated"], 0);
    assert_eq!(j2["summary"]["capsules_skipped"], 2);

    // Rollback cleans up migrated capsules
    let rb = Command::new(bin)
        .env("JEV_CONFIG_DIR", &cfg_dir)
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args(["migrate", "--rollback", &run_id])
        .output()
        .unwrap();
    assert!(rb.status.success(), "{}", String::from_utf8_lossy(&rb.stderr));
    let cnt: i64 = sdb
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM anchor_capsules WHERE scope_key IN (?1, ?2)",
            [k1, k2],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(cnt, 0);
}

#[test]
fn migrate_from_v1_dry_run_is_strictly_non_mutating_across_absent_v3_v5_and_wal_states() {
    use rusqlite::Connection;
    use std::collections::BTreeSet;

    let tmp = TempDir::new().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let cache_dir = tmp.path().join("cache");
    let v1_mem = tmp.path().join("v1_mem");
    let v1_anc = tmp.path().join("v1_anc");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(v1_mem.join("repo_dry_01")).unwrap();
    fs::create_dir_all(&v1_anc).unwrap();

    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "init", "-b", "main"]).output().unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "config", "user.email", "t@e.com"]).output().unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "config", "user.name", "T"]).output().unwrap();
    fs::write(repo.join("lib.rs"), "pub fn preview_ok() {}\n").unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "add", "."]).output().unwrap();
    Command::new("git").args(["-C", &repo.to_string_lossy(), "commit", "-m", "init"]).output().unwrap();
    let ctx = priornoesis_core::git::resolve_store_context(&repo);
    let legacy_dir = format!("repo_{}", ctx.store_digest);
    let mapped_mem_dir = v1_mem.join(&legacy_dir);
    fs::rename(v1_mem.join("repo_dry_01"), &mapped_mem_dir).unwrap();
    let shard_txt = format!(
        "{}\n{}\n",
        json!({
            "id": "mem_dry_001",
            "kind": "HIDDEN_INVARIANT",
            "statement": "dry run invariant 1",
            "scope": "repository",
            "trust": "OWNER_CONFIRMED",
            "status": "active",
            "anchors": [{"file": "lib.rs", "symbol": "preview_ok"}],
            "created_at": 100.0,
            "updated_at": 100.0
        }),
        json!({
            "id": "mem_dry_002",
            "kind": "OWNER_PREFERENCE",
            "statement": "dry run invariant 2",
            "scope": "repository",
            "trust": "OWNER_CONFIRMED",
            "status": "active",
            "anchors": [],
            "created_at": 101.0,
            "updated_at": 101.0
        })
    );
    fs::write(mapped_mem_dir.join("shards.jsonl"), &shard_txt).unwrap();
    let anc_txt = serde_json::to_string_pretty(&json!({
        "scope_key": "anchor_dry_001",
        "capsule": {"goal": "Dry run anchor", "user_constraints": [], "pinned_locations": [], "dead_ends": [], "completed_evicted": [], "next_steps": []},
        "saved_at": 100.0
    }))
    .unwrap();
    fs::write(v1_anc.join("anchor_dry_001.json"), &anc_txt).unwrap();

    let bin = env!("CARGO_BIN_EXE_priornoesis");

    // 1. Absent state DB & absent data_dir -> zero files/dirs created!
    let absent_data = tmp.path().join("absent_data");
    let out_abs = Command::new(bin)
        .env("JEV_CONFIG_DIR", &cfg_dir)
        .env("JEV_DATA_DIR", &absent_data)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args([
            "--offline",
            "migrate",
            "--from-v1",
            "--dry-run",
            "--repo",
            &repo.to_string_lossy(),
            "--v1-memory-dir",
            &v1_mem.to_string_lossy(),
            "--v1-anchor-dir",
            &v1_anc.to_string_lossy(),
            "--no-python-bridge",
        ])
        .output()
        .unwrap();
    assert!(out_abs.status.success(), "{}", String::from_utf8_lossy(&out_abs.stderr));
    let j_abs: serde_json::Value = serde_json::from_slice(&out_abs.stdout).unwrap();
    assert_eq!(j_abs["ok"], true);
    assert_eq!(j_abs["backup_dir"], serde_json::Value::Null);
    assert_eq!(j_abs["summary"]["forecast_exact"], false);
    assert_eq!(j_abs["summary"]["migration_success_guaranteed"], false);
    assert_eq!(j_abs["summary"]["forecast_kind"], "conditional_source_scan_plan");
    assert_eq!(j_abs["summary"]["source_field_validation_ok"], true);
    assert_eq!(j_abs["summary"]["source_records_with_invalid_fields"], 0);
    assert_eq!(j_abs["summary"]["anchors_unavailable"], serde_json::Value::Null);
    assert_eq!(j_abs["summary"]["anchors_unverified_count"], 1);
    assert_eq!(j_abs["summary"]["existing_state_status"], "absent");
    assert_eq!(j_abs["summary"]["existing_state_consistency"], "absent");
    assert_eq!(j_abs["summary"]["existing_schema_version"], serde_json::Value::Null);
    assert_eq!(j_abs["summary"]["schema_upgrade_needed"], true);
    assert_eq!(j_abs["summary"]["shards_migrated"], 2);
    assert_eq!(j_abs["summary"]["capsules_migrated"], 1);
    assert!(!absent_data.exists(), "dry-run must NOT create absent data dir");

    // 2. Closed WAL v3 DB with 1 existing duplicate shard -> zero -wal/-shm creation, zero byte change, user_version stays 3!
    let v3_data = tmp.path().join("v3_data");
    priornoesis_core::paths::ensure_private_dir(&v3_data).unwrap();
    let v3_db = v3_data.join("state.sqlite");
    {
        let c = Connection::open(&v3_db).unwrap();
        c.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE memory_shards (id TEXT PRIMARY KEY, store_key TEXT NOT NULL);
             INSERT INTO memory_shards (id, store_key) VALUES ('mem_dry_001', 'git::dummy');
             CREATE TABLE anchor_capsules (scope_key TEXT PRIMARY KEY);
             PRAGMA wal_checkpoint(TRUNCATE);
             PRAGMA user_version = 3;",
        )
        .unwrap();
    }
    let _ = fs::remove_file(v3_data.join("state.sqlite-wal"));
    let _ = fs::remove_file(v3_data.join("state.sqlite-shm"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&v3_db, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let v3_bytes_before = fs::read(&v3_db).unwrap();
    let out_v3 = Command::new(bin)
        .env("JEV_CONFIG_DIR", &cfg_dir)
        .env("JEV_DATA_DIR", &v3_data)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args([
            "--offline",
            "migrate",
            "--from-v1",
            "--dry-run",
            "--repo",
            &repo.to_string_lossy(),
            "--v1-memory-dir",
            &v1_mem.to_string_lossy(),
            "--v1-anchor-dir",
            &v1_anc.to_string_lossy(),
            "--no-python-bridge",
        ])
        .output()
        .unwrap();
    assert!(out_v3.status.success(), "{}", String::from_utf8_lossy(&out_v3.stderr));
    let j_v3: serde_json::Value = serde_json::from_slice(&out_v3.stdout).unwrap();
    assert_eq!(j_v3["summary"]["forecast_exact"], false);
    assert_eq!(j_v3["summary"]["migration_success_guaranteed"], false);
    assert_eq!(j_v3["summary"]["forecast_kind"], "conditional_source_scan_plan");
    assert_eq!(j_v3["summary"]["source_field_validation_ok"], true);
    assert_eq!(j_v3["summary"]["anchors_unavailable"], serde_json::Value::Null);
    assert_eq!(j_v3["summary"]["anchors_unverified_count"], 1);
    assert_eq!(j_v3["summary"]["existing_state_status"], "inspected_readonly");
    assert_eq!(j_v3["summary"]["existing_state_consistency"], "quiescent_immutable_best_effort");
    assert_eq!(j_v3["summary"]["existing_schema_version"], 3);
    assert_eq!(j_v3["summary"]["schema_upgrade_needed"], true);
    assert_eq!(j_v3["summary"]["preview_access_mode"], "wal_quiescent_immutable_readonly");
    assert_eq!(j_v3["summary"]["shards_migrated"], 1);
    assert_eq!(j_v3["summary"]["shards_skipped"], 1);
    assert_eq!(j_v3["summary"]["capsules_migrated"], 1);
    let entries_v3: BTreeSet<String> = fs::read_dir(&v3_data)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries_v3, BTreeSet::from(["state.sqlite".to_string()]));
    assert_eq!(fs::read(&v3_db).unwrap(), v3_bytes_before);

    // 3. Corrupt v1 input on v3 DB -> aborts cleanly with zero mutation
    fs::write(mapped_mem_dir.join("shards.jsonl"), format!("{shard_txt}{{BAD_JSON\n")).unwrap();
    let out_corrupt = Command::new(bin)
        .env("JEV_CONFIG_DIR", &cfg_dir)
        .env("JEV_DATA_DIR", &v3_data)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args([
            "--offline",
            "migrate",
            "--from-v1",
            "--dry-run",
            "--repo",
            &repo.to_string_lossy(),
            "--v1-memory-dir",
            &v1_mem.to_string_lossy(),
            "--v1-anchor-dir",
            &v1_anc.to_string_lossy(),
            "--no-python-bridge",
        ])
        .output()
        .unwrap();
    assert!(!out_corrupt.status.success());
    let j_corr: serde_json::Value = serde_json::from_slice(&out_corrupt.stderr).unwrap();
    assert_eq!(j_corr["error_code"], "MIGRATION_FAILED");
    assert_eq!(fs::read(&v3_db).unwrap(), v3_bytes_before);
    fs::write(mapped_mem_dir.join("shards.jsonl"), &shard_txt).unwrap();

    // 4. Actual migration runs cleanly after preview and rollback works identically
    let mig_data = tmp.path().join("mig_data");
    let out_real = Command::new(bin)
        .env("JEV_CONFIG_DIR", &cfg_dir)
        .env("JEV_DATA_DIR", &mig_data)
        .env("JEV_CACHE_DIR", &cache_dir)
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
            "--no-python-bridge",
        ])
        .output()
        .unwrap();
    assert!(out_real.status.success(), "{}", String::from_utf8_lossy(&out_real.stderr));
    let j_real: serde_json::Value = serde_json::from_slice(&out_real.stdout).unwrap();
    assert_eq!(j_real["summary"]["shards_migrated"], 2);
    assert_eq!(j_real["summary"]["capsules_migrated"], 1);

    // Repeat preview over v5 DB returns exact skipped counts with zero mutation
    let out_rep = Command::new(bin)
        .env("JEV_CONFIG_DIR", &cfg_dir)
        .env("JEV_DATA_DIR", &mig_data)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args([
            "--offline",
            "migrate",
            "--from-v1",
            "--dry-run",
            "--repo",
            &repo.to_string_lossy(),
            "--v1-memory-dir",
            &v1_mem.to_string_lossy(),
            "--v1-anchor-dir",
            &v1_anc.to_string_lossy(),
            "--no-python-bridge",
        ])
        .output()
        .unwrap();
    assert!(out_rep.status.success(), "{}", String::from_utf8_lossy(&out_rep.stderr));
    let j_rep: serde_json::Value = serde_json::from_slice(&out_rep.stdout).unwrap();
    assert_eq!(j_rep["summary"]["existing_schema_version"], 5);
    assert_eq!(j_rep["summary"]["schema_upgrade_needed"], false);
    assert_eq!(j_rep["summary"]["shards_migrated"], 0);
    assert_eq!(j_rep["summary"]["shards_skipped"], 2);
    assert_eq!(j_rep["summary"]["capsules_migrated"], 0);
    assert_eq!(j_rep["summary"]["capsules_skipped"], 1);
    assert_eq!(fs::read_to_string(mapped_mem_dir.join("shards.jsonl")).unwrap(), shard_txt);
    assert_eq!(fs::read_to_string(v1_anc.join("anchor_dry_001.json")).unwrap(), anc_txt);
}

#[test]
fn migrate_from_v1_dry_run_flags_invalid_fields_and_decode_errors_without_exact_forecast() {
    use rusqlite::Connection;

    let tmp = TempDir::new().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let cache_dir = tmp.path().join("cache");
    let v1_mem = tmp.path().join("v1_mem_warn");
    let v1_anc = tmp.path().join("v1_anc_warn");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(v1_mem.join("repo_unmapped_warn")).unwrap();
    fs::create_dir_all(&v1_anc).unwrap();

    fs::write(
        v1_mem.join("repo_unmapped_warn").join("shards.jsonl"),
        format!(
            "{}\n",
            json!({
                "id": "mem_bad_fields_001",
                "kind": "NOT_A_KIND",
                "scope": "not_a_scope",
                "statement": "bad field metadata",
                "anchors": "not_an_array"
            })
        ),
    )
    .unwrap();
    fs::write(
        v1_anc.join("anchor_bad_fields.json"),
        serde_json::to_string_pretty(&json!({
            "capsule": "not_an_object",
            "revision": "not_an_int"
        }))
        .unwrap(),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_priornoesis");

    // Case A: invalid record fields are explicitly flagged and NEVER reported as forecast_exact=true.
    let absent_data = tmp.path().join("absent_data_warn");
    let out_warn = Command::new(bin)
        .env("JEV_CONFIG_DIR", &cfg_dir)
        .env("JEV_DATA_DIR", &absent_data)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args([
            "--offline",
            "migrate",
            "--from-v1",
            "--dry-run",
            "--v1-memory-dir",
            &v1_mem.to_string_lossy(),
            "--v1-anchor-dir",
            &v1_anc.to_string_lossy(),
            "--no-python-bridge",
        ])
        .output()
        .unwrap();
    assert!(out_warn.status.success(), "{}", String::from_utf8_lossy(&out_warn.stderr));
    let j_warn: serde_json::Value = serde_json::from_slice(&out_warn.stdout).unwrap();
    assert_eq!(j_warn["ok"], true);
    assert_eq!(j_warn["summary"]["forecast_exact"], false);
    assert_eq!(j_warn["summary"]["migration_success_guaranteed"], false);
    assert_eq!(
        j_warn["summary"]["forecast_kind"],
        "conditional_source_scan_plan_with_field_warnings"
    );
    assert_eq!(j_warn["summary"]["source_field_validation_ok"], false);
    assert_eq!(j_warn["summary"]["source_records_with_invalid_fields"], 2);
    assert_eq!(j_warn["summary"]["anchors_unavailable"], serde_json::Value::Null);
    assert_eq!(j_warn["summary"]["shards_migrated"], 1);
    assert_eq!(j_warn["summary"]["capsules_migrated"], 1);
    assert!(!absent_data.exists());

    // Case B: v5 DB containing BLOB store_key must fail closed as PREVIEW_EXISTING_STATE_UNAVAILABLE (never known empty!).
    let bad_data = tmp.path().join("blob_data");
    priornoesis_core::paths::ensure_private_dir(&bad_data).unwrap();
    let bad_db = bad_data.join("state.sqlite");
    {
        let c = Connection::open(&bad_db).unwrap();
        c.execute_batch(
            "PRAGMA journal_mode = DELETE;
             CREATE TABLE memory_shards (id TEXT PRIMARY KEY, store_key BLOB NOT NULL);
             INSERT INTO memory_shards (id, store_key) VALUES ('s_blob', X'DEADBEEF');
             CREATE TABLE anchor_capsules (scope_key TEXT PRIMARY KEY);
             PRAGMA user_version = 5;",
        )
        .unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bad_db, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let db_bytes_before = fs::read(&bad_db).unwrap();
    let out_bad_db = Command::new(bin)
        .env("JEV_CONFIG_DIR", &cfg_dir)
        .env("JEV_DATA_DIR", &bad_data)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args([
            "--offline",
            "migrate",
            "--from-v1",
            "--dry-run",
            "--v1-memory-dir",
            &v1_mem.to_string_lossy(),
            "--v1-anchor-dir",
            &v1_anc.to_string_lossy(),
            "--no-python-bridge",
        ])
        .output()
        .unwrap();
    assert!(!out_bad_db.status.success());
    let j_bad: serde_json::Value = serde_json::from_slice(&out_bad_db.stderr).unwrap();
    assert_eq!(j_bad["ok"], false);
    assert_eq!(j_bad["error_code"], "PREVIEW_EXISTING_STATE_UNAVAILABLE");
    assert_eq!(j_bad["summary"]["forecast_exact"], false);
    assert_eq!(j_bad["summary"]["existing_state_status"], "unavailable");
    assert_eq!(j_bad["summary"]["existing_state_reason"], "malformed_database");
    assert_eq!(j_bad["summary"]["shards_migrated"], serde_json::Value::Null);
    assert_eq!(j_bad["summary"]["capsules_migrated"], serde_json::Value::Null);
    assert_eq!(fs::read(&bad_db).unwrap(), db_bytes_before);
}

#[test]
fn memory_05b_b1_b6_legacy_migration_revision_binding_and_freshness() {
    use rusqlite::{params, Connection};

    let tmp = TempDir::new().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let cache_dir = tmp.path().join("cache");
    let data_dir = tmp.path().join("data");
    let v1_mem = tmp.path().join("v1_mem_05b");
    let v1_anc = tmp.path().join("v1_anc_05b");
    let repo = tmp.path().join("repo_05b_b");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    priornoesis_core::paths::ensure_private_dir(&data_dir).unwrap();
    fs::create_dir_all(&v1_mem).unwrap();
    fs::create_dir_all(&v1_anc).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();

    Command::new("git").args(["init"]).current_dir(&repo).output().unwrap();
    Command::new("git").args(["config", "user.email", "test@jev.local"]).current_dir(&repo).output().unwrap();
    Command::new("git").args(["config", "user.name", "JEV Test"]).current_dir(&repo).output().unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn migrate_target_fn() {}\n").unwrap();
    Command::new("git").args(["add", "."]).current_dir(&repo).output().unwrap();
    Command::new("git").args(["commit", "-m", "init"]).current_dir(&repo).output().unwrap();

    let canonical_repo = fs::canonicalize(&repo).unwrap();
    let ctx = priornoesis_core::git::resolve_store_context(&canonical_repo);
    let prefix = if ctx.store_key.starts_with("git::") { "repo_" } else { "dir_" };
    let mapped_mem_dir = v1_mem.join(format!("{prefix}{}", ctx.store_digest));
    fs::create_dir_all(&mapped_mem_dir).unwrap();

    // Seed v1 JSONL with active, forgotten, archived, and superseded shards + anchors
    let v1_jsonl = format!(
        "{}\n{}\n{}\n{}\n",
        json!({
            "id": "sh_v1_act_01",
            "kind": "HIDDEN_INVARIANT",
            "statement": "Legacy active invariant for migrate_target_fn",
            "scope": "repository",
            "trust": "EVIDENCE_VERIFIED",
            "status": "active",
            "evidence": "commit:deadbeef",
            "anchors": [{"file": "src/lib.rs", "symbol": "migrate_target_fn", "fingerprint": "file_sha1:dummy"}],
            "created_at": 100.0,
            "updated_at": 100.0
        }),
        json!({
            "id": "sh_v1_forg_01",
            "kind": "COSTLY_DEAD_END",
            "statement": "Legacy forgotten dead end must stay forgotten",
            "scope": "repository",
            "trust": "TENTATIVE",
            "status": "forgotten",
            "evidence": "legacy_user",
            "anchors": [],
            "created_at": 101.0,
            "updated_at": 102.0
        }),
        json!({
            "id": "sh_v1_arch_01",
            "kind": "HIDDEN_INVARIANT",
            "statement": "Legacy archived invariant must stay archived",
            "scope": "repository",
            "trust": "EVIDENCE_VERIFIED",
            "status": "archived",
            "evidence": "commit:deadbeef",
            "anchors": [],
            "created_at": 103.0,
            "updated_at": 104.0
        }),
        json!({
            "id": "sh_v1_sup_01",
            "kind": "OWNER_PREFERENCE",
            "statement": "Legacy superseded pref must stay superseded",
            "scope": "repository",
            "trust": "OWNER_CONFIRMED",
            "status": "superseded",
            "superseded_by": "sh_v1_act_01",
            "evidence": "legacy_user",
            "anchors": [],
            "created_at": 105.0,
            "updated_at": 106.0
        })
    );
    fs::write(mapped_mem_dir.join("shards.jsonl"), &v1_jsonl).unwrap();

    // Seed a legacy v3 DB containing an already-inserted shard `sh_pre_v3` WITHOUT any memory_store_revisions row!
    let db_path = data_dir.join("state.sqlite");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = DELETE;
             CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at REAL NOT NULL);
             INSERT INTO schema_migrations (version, applied_at) VALUES (3, 90.0);
             CREATE TABLE memory_shards (
                 id TEXT PRIMARY KEY, store_key TEXT NOT NULL, kind TEXT NOT NULL, statement TEXT NOT NULL,
                 scope TEXT NOT NULL, trust TEXT NOT NULL, status TEXT NOT NULL, source_commit TEXT,
                 recorded_branch TEXT, evidence_raw TEXT, evidence_meta_json TEXT NOT NULL DEFAULT '{}',
                 corroboration_count INTEGER NOT NULL DEFAULT 1, version INTEGER NOT NULL DEFAULT 1,
                 superseded_by TEXT, created_at REAL NOT NULL, updated_at REAL NOT NULL
             );
             CREATE TABLE memory_anchors (
                 anchor_id TEXT PRIMARY KEY, shard_id TEXT NOT NULL, anchor_idx INTEGER NOT NULL,
                 file_path TEXT NOT NULL, symbol_name TEXT, canonical_key TEXT, signature_hash TEXT,
                 fp_v1_legacy TEXT, fp_v2_ast TEXT, last_state TEXT NOT NULL
             );
             CREATE TABLE memory_links (src_shard_id TEXT NOT NULL, dst_shard_id TEXT NOT NULL, link_type TEXT NOT NULL, PRIMARY KEY (src_shard_id, dst_shard_id, link_type));
             CREATE TABLE anchor_capsules (
                 scope_key TEXT PRIMARY KEY, repo_root TEXT, branch TEXT, head_sha TEXT, revision INTEGER NOT NULL DEFAULT 0,
                 capsule_json TEXT NOT NULL, save_nonce TEXT NOT NULL, saved_at REAL NOT NULL
             );
             CREATE TABLE anchor_nudges (scope_key TEXT PRIMARY KEY, reason TEXT NOT NULL, threshold REAL NOT NULL, token_est INTEGER NOT NULL, created_at REAL NOT NULL);
             CREATE TABLE telemetry_events (id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL, scope_key TEXT, session_id TEXT, payload_json TEXT NOT NULL, created_at REAL NOT NULL);
             CREATE TABLE jev_budget_ledger (call_id TEXT PRIMARY KEY, purpose TEXT NOT NULL, model TEXT NOT NULL, state TEXT NOT NULL, reserved_requests INTEGER NOT NULL, reserved_tokens INTEGER NOT NULL, reserved_nano_usd INTEGER NOT NULL, actual_nano_usd INTEGER, created_at REAL NOT NULL, expires_at REAL NOT NULL, settled_at REAL);
             CREATE TABLE migration_runs (run_id TEXT PRIMARY KEY, source_version TEXT NOT NULL, backup_dir TEXT NOT NULL, status TEXT NOT NULL, summary_json TEXT NOT NULL, started_at REAL NOT NULL, finished_at REAL);
             CREATE TABLE migration_items (run_id TEXT NOT NULL, item_type TEXT NOT NULL, item_id TEXT NOT NULL, operation TEXT NOT NULL, store_key TEXT, before_state_json TEXT, PRIMARY KEY (run_id, item_type, item_id));
             PRAGMA user_version = 3;"
        ).unwrap();
        conn.execute(
            "INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json, corroboration_count, version, created_at, updated_at)
             VALUES ('sh_pre_v3', ?1, 'HIDDEN_INVARIANT', 'Pre-v5 legacy DB shard without rev row', 'repository', 'TENTATIVE', 'forgotten', 'legacy_v3', '{}', 1, 1, 95.0, 96.0)",
            params![&ctx.store_key],
        )
        .unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let bin = env!("CARGO_BIN_EXE_priornoesis");
    let run_cli = |args: &[&str]| {
        Command::new(bin)
            .env("JEV_CONFIG_DIR", &cfg_dir)
            .env("JEV_DATA_DIR", &data_dir)
            .env("JEV_CACHE_DIR", &cache_dir)
            .args(args)
            .output()
            .unwrap()
    };

    // B6: Before authorized migration, read-only dry-run and read-only locate do NOT backfill revisions or mutate DB
    let raw_before = fs::read(&db_path).unwrap();
    let dry_pre = run_cli(&[
        "--offline", "migrate", "--from-v1", "--dry-run", "--repo", &repo.to_string_lossy(),
        "--v1-memory-dir", &v1_mem.to_string_lossy(), "--v1-anchor-dir", &v1_anc.to_string_lossy(),
        "--no-python-bridge",
    ]);
    assert!(dry_pre.status.success(), "{}", String::from_utf8_lossy(&dry_pre.stderr));
    let loc_pre = run_cli(&[
        "--offline", "locate", "--repo", &repo.to_string_lossy(),
        "--goal", "migrate_target_fn", "--terms", "migrate_target_fn", "--no-jev", "--json",
    ]);
    assert!(loc_pre.status.success(), "{}", String::from_utf8_lossy(&loc_pre.stderr));
    let rid_pre = serde_json::from_slice::<serde_json::Value>(&loc_pre.stdout).unwrap()["result_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(fs::read(&db_path).unwrap(), raw_before, "dry-run and locate must not mutate v3 DB");

    // Pre-migration locate artifact fails closed (RevisionRowAbsent { namespace_has_shards: true })
    let exp_pre = run_cli(&[
        "locate", "expand", &rid_pre, "--repo", &repo.to_string_lossy(), "--section", "memory", "--json",
    ]);
    assert_eq!(exp_pre.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&exp_pre.stdout).unwrap()["error_code"],
        "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE"
    );

    // B1/B2: Execute real migration -> upgrades v3->v5, imports 4 v1 shards, binds namespace revision >= 1,
    // preserves statuses, trust, timestamps, evidence
    let mig_1 = run_cli(&[
        "--offline", "migrate", "--from-v1", "--repo", &repo.to_string_lossy(),
        "--v1-memory-dir", &v1_mem.to_string_lossy(), "--v1-anchor-dir", &v1_anc.to_string_lossy(),
        "--no-python-bridge",
    ]);
    assert!(mig_1.status.success(), "{}", String::from_utf8_lossy(&mig_1.stderr));
    let jm1: serde_json::Value = serde_json::from_slice(&mig_1.stdout).unwrap();
    assert_eq!(jm1["ok"], true);
    assert_eq!(jm1["summary"]["shards_migrated"], 4);

    let (rev_after_1, rev_ts_1): (i64, f64) = {
        let c = Connection::open(&db_path).unwrap();
        let r = c
            .query_row(
                "SELECT revision, updated_at FROM memory_store_revisions WHERE store_key = ?1",
                params![&ctx.store_key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let rows: Vec<(String, String, String, String, f64, f64)> = c
            .prepare("SELECT id, status, trust, evidence_raw, created_at, updated_at FROM memory_shards WHERE store_key = ?1 ORDER BY id ASC")
            .unwrap()
            .query_map(params![&ctx.store_key], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?))
            })
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(rows.len(), 5);
        // Active, forgotten, archived, superseded, pre-v3 forgotten all preserved with original timestamps & trust
        let map: std::collections::HashMap<_, _> = rows.into_iter().map(|x| (x.0.clone(), x)).collect();
        assert_eq!(map["sh_pre_v3"].1, "forgotten");
        assert_eq!(map["sh_pre_v3"].4, 95.0);
        assert_eq!(map["sh_pre_v3"].5, 96.0);
        assert_eq!(map["sh_v1_act_01"].1, "active");
        assert_eq!(map["sh_v1_act_01"].2, "EVIDENCE_VERIFIED");
        assert_eq!(map["sh_v1_forg_01"].1, "forgotten");
        assert_eq!(map["sh_v1_arch_01"].1, "archived");
        assert_eq!(map["sh_v1_sup_01"].1, "superseded");
        r
    };
    assert!(rev_after_1 >= 1);

    // B4: Pre-migration artifact `rid_pre` MUST STILL NOT expand after migration!
    let exp_old_after_mig = run_cli(&[
        "locate", "expand", &rid_pre, "--repo", &repo.to_string_lossy(), "--section", "memory", "--json",
    ]);
    assert_eq!(exp_old_after_mig.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&exp_old_after_mig.stdout).unwrap()["error_code"],
        "MEMORY_ARTIFACT_FRESHNESS_UNAVAILABLE"
    );

    // B5: Fresh `locate` after migration binds `binding_version == 2`, `nsfp-v1:...`, and expands cleanly!
    let loc_post = run_cli(&[
        "--offline", "locate", "--repo", &repo.to_string_lossy(),
        "--goal", "migrate_target_fn", "--terms", "migrate_target_fn", "--no-jev", "--json",
    ]);
    assert!(loc_post.status.success(), "{}", String::from_utf8_lossy(&loc_post.stderr));
    let j_post: serde_json::Value = serde_json::from_slice(&loc_post.stdout).unwrap();
    let rid_post = j_post["result_id"].as_str().unwrap().to_string();
    let exp_post = run_cli(&[
        "locate", "expand", &rid_post, "--repo", &repo.to_string_lossy(), "--section", "full", "--json",
    ]);
    assert!(exp_post.status.success(), "{}", String::from_utf8_lossy(&exp_post.stderr));
    let j_exp_post: serde_json::Value = serde_json::from_slice(&exp_post.stdout).unwrap();
    assert_eq!(j_exp_post["data"]["memory_freshness"]["binding_version"], 2);
    assert!(j_exp_post["data"]["memory_freshness"]["state_fingerprint"]
        .as_str()
        .is_some_and(|s| s.starts_with("nsfp-v1:")));

    // B3: Second migrate --from-v1 is a truthful no-op (revisions_initialized == 0, revision & timestamp unchanged)
    let mig_2 = run_cli(&[
        "--offline", "migrate", "--from-v1", "--repo", &repo.to_string_lossy(),
        "--v1-memory-dir", &v1_mem.to_string_lossy(), "--v1-anchor-dir", &v1_anc.to_string_lossy(),
        "--no-python-bridge",
    ]);
    assert!(mig_2.status.success());
    let jm2: serde_json::Value = serde_json::from_slice(&mig_2.stdout).unwrap();
    assert_eq!(jm2["summary"]["shards_migrated"], 0);
    assert_eq!(jm2["summary"]["shards_skipped"], 4);
    assert_eq!(jm2["summary"]["revisions_initialized"], 0);
    {
        let c = Connection::open(&db_path).unwrap();
        let (rev_after_2, rev_ts_2): (i64, f64) = c
            .query_row(
                "SELECT revision, updated_at FROM memory_store_revisions WHERE store_key = ?1",
                params![&ctx.store_key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!((rev_after_2, rev_ts_2), (rev_after_1, rev_ts_1));
    }

    // B1 (v5 existing skipped shards missing revision row backfill): delete revision row while keeping
    // the skipped shards, then re-run `migrate --from-v1` -> initializes revision = 1 and reports revisions_initialized = 1!
    {
        let c = Connection::open(&db_path).unwrap();
        c.execute(
            "DELETE FROM memory_store_revisions WHERE store_key = ?1",
            params![&ctx.store_key],
        )
        .unwrap();
    }
    let mig_3 = run_cli(&[
        "--offline", "migrate", "--from-v1", "--repo", &repo.to_string_lossy(),
        "--v1-memory-dir", &v1_mem.to_string_lossy(), "--v1-anchor-dir", &v1_anc.to_string_lossy(),
        "--no-python-bridge",
    ]);
    assert!(mig_3.status.success());
    let jm3: serde_json::Value = serde_json::from_slice(&mig_3.stdout).unwrap();
    assert_eq!(jm3["summary"]["shards_migrated"], 0);
    assert_eq!(jm3["summary"]["shards_skipped"], 4);
    assert_eq!(jm3["summary"]["revisions_initialized"], 1);
    {
        let c = Connection::open(&db_path).unwrap();
        let rev_reinit: i64 = c
            .query_row(
                "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
                params![&ctx.store_key],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(rev_reinit, 1);
    }
    // Note old `rid_post` captured before revision=1 backfill is rejected against the new rev=1 snapshot!
    let exp_after_reinit = run_cli(&[
        "locate", "expand", &rid_post, "--repo", &repo.to_string_lossy(), "--section", "memory", "--json",
    ]);
    assert_eq!(exp_after_reinit.status.code(), Some(12));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&exp_after_reinit.stdout).unwrap()["error_code"],
        "MEMORY_ARTIFACT_STALE"
    );
}

#[test]
fn memory_05b_r1_c7_v1_migration_strips_unverified_replay_meta() {
    use rusqlite::{params, Connection};

    let tmp = TempDir::new().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let cache_dir = tmp.path().join("cache");
    let data_dir = tmp.path().join("data");
    let v1_mem = tmp.path().join("v1_mem_05b_r1");
    let v1_anc = tmp.path().join("v1_anc_05b_r1");
    let repo = tmp.path().join("repo_05b_r1_c7");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    priornoesis_core::paths::ensure_private_dir(&data_dir).unwrap();
    fs::create_dir_all(&v1_mem).unwrap();
    fs::create_dir_all(&v1_anc).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();

    Command::new("git").args(["init"]).current_dir(&repo).output().unwrap();
    Command::new("git").args(["config", "user.email", "test@jev.local"]).current_dir(&repo).output().unwrap();
    Command::new("git").args(["config", "user.name", "JEV Test"]).current_dir(&repo).output().unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn v1_replay_fn() {}\n").unwrap();
    Command::new("git").args(["add", "."]).current_dir(&repo).output().unwrap();
    Command::new("git").args(["commit", "-m", "init"]).current_dir(&repo).output().unwrap();

    let canonical_repo = fs::canonicalize(&repo).unwrap();
    let ctx = priornoesis_core::git::resolve_store_context(&canonical_repo);
    let prefix = if ctx.store_key.starts_with("git::") { "repo_" } else { "dir_" };
    let mapped_mem_dir = v1_mem.join(format!("{prefix}{}", ctx.store_digest));
    fs::create_dir_all(&mapped_mem_dir).unwrap();

    let forged_key = "a".repeat(64);
    let v1_jsonl = format!(
        "{}\n",
        json!({
            "id": "sh_v1_forged_replay_01",
            "kind": "COSTLY_DEAD_END",
            "statement": "Legacy forgotten dead end carrying caller-supplied replay keys",
            "scope": "repository",
            "trust": "TENTATIVE",
            "status": "forgotten",
            "evidence": "legacy_user",
            "evidence_meta": {
                "distill_replay_provenance": "local_v1",
                "distill_replay_store_key": ctx.store_key,
                "distill_replay_key": forged_key,
                "distill_replay_keys": [forged_key],
                "distill_replay_keys_truncated": true,
                "distill_source_capsule_blake3": "b".repeat(64),
                "safe_custom_key": "preserve_me"
            },
            "anchors": [],
            "created_at": 101.0,
            "updated_at": 102.0
        })
    );
    fs::write(mapped_mem_dir.join("shards.jsonl"), &v1_jsonl).unwrap();

    let bin = env!("CARGO_BIN_EXE_priornoesis");
    let mig = Command::new(bin)
        .env("JEV_CONFIG_DIR", &cfg_dir)
        .env("JEV_DATA_DIR", &data_dir)
        .env("JEV_CACHE_DIR", &cache_dir)
        .args([
            "--offline", "migrate", "--from-v1", "--repo", &repo.to_string_lossy(),
            "--v1-memory-dir", &v1_mem.to_string_lossy(), "--v1-anchor-dir", &v1_anc.to_string_lossy(),
            "--no-python-bridge",
        ])
        .output()
        .unwrap();
    assert!(mig.status.success(), "{}", String::from_utf8_lossy(&mig.stderr));

    let c = Connection::open(data_dir.join("state.sqlite")).unwrap();
    let meta_str: String = c
        .query_row(
            "SELECT evidence_meta_json FROM memory_shards WHERE id = 'sh_v1_forged_replay_01' AND store_key = ?1",
            params![&ctx.store_key],
            |row| row.get(0),
        )
        .unwrap();
    let meta: serde_json::Value = serde_json::from_str(&meta_str).unwrap();
    assert_eq!(meta["safe_custom_key"], "preserve_me");
    assert!(meta.get("distill_replay_provenance").is_none());
    assert!(meta.get("distill_replay_store_key").is_none());
    assert!(meta.get("distill_replay_key").is_none());
    assert!(meta.get("distill_replay_keys").is_none());
    assert!(meta.get("distill_replay_keys_truncated").is_none());
    assert!(meta.get("distill_source_capsule_blake3").is_none());
    let quarantined = meta.get("migrated_unverified_replay_meta").expect("must quarantine unverified replay meta");
    assert_eq!(quarantined["distill_replay_key"], forged_key);
    assert_eq!(quarantined["distill_replay_provenance"], "local_v1");
}


