use priornoesis_storage::{LockWaitBudget, StorageManager, StoragePaths};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use tempfile::TempDir;

fn jev_bin() -> &'static str {
    env!("CARGO_BIN_EXE_priornoesis")
}

struct OfflineEnv {
    _tmp: TempDir,
    home: PathBuf,
    cfg: PathBuf,
    data: PathBuf,
    cache: PathBuf,
    repo: PathBuf,
    storage: StorageManager,
}

impl OfflineEnv {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let cfg = tmp.path().join("cfg");
        let data = tmp.path().join("data");
        let cache = tmp.path().join("cache");
        let repo = tmp.path().join("rust_repo");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&cfg).unwrap();
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&cache).unwrap();
        fs::create_dir_all(repo.join("src")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&data, fs::Permissions::from_mode(0o700));
        }
        fs::write(
            cfg.join("policy.json"),
            json!({"version": 1, "default_unconfigured_repo": "offline", "network_ceiling": "offline", "allow_repo_exceptions": false}).to_string(),
        )
        .unwrap();

        let run_git = |args: &[&str]| {
            let o = Command::new("git").args(args).current_dir(&repo).output().unwrap();
            assert!(o.status.success());
        };
        run_git(&["init", "-b", "main"]);
        run_git(&["config", "user.email", "off@jev.local"]);
        run_git(&["config", "user.name", "JEV Offline"]);
        fs::write(
            repo.join("src/lib.rs"),
            "pub fn offline_backoff(attempt: u32) -> u64 { 1u64 << attempt.min(3) }\n",
        )
        .unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-m", "init rust offline"]);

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

        Self {
            _tmp: tmp,
            home,
            cfg,
            data,
            cache,
            repo,
            storage,
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(jev_bin())
            .args(args)
            .env("HOME", &self.home)
            .env("JEV_CONFIG_DIR", &self.cfg)
            .env("JEV_DATA_DIR", &self.data)
            .env("JEV_CACHE_DIR", &self.cache)
            .env_remove("HTTP_PROXY")
            .env_remove("HTTPS_PROXY")
            .env_remove("ALL_PROXY")
            .env_remove("NO_PROXY")
            .env_remove("JEV_API_KEY")
            .env_remove("OPENROUTER_API_KEY")
            .env_remove("TYPESAFE_API_KEY")
            .output()
            .unwrap()
    }
}

#[test]
fn l5_offline_build_decide_and_verify_blocked_exit_14() {
    let env = OfflineEnv::new();
    let v_out = env.run(&["verify"]);
    assert_eq!(v_out.status.code(), Some(14), "verify in jev-offline build must exit 14");

    let payload_file = env.cfg.join("decide_req.json");
    fs::write(
        &payload_file,
        json!({
            "state": {"x": 1},
            "questions": {"q": {"type": "noul", "instructions": "Check"}}
        })
        .to_string(),
    )
    .unwrap();
    let d_out = env.run(&[
        "decide",
        "--input",
        &payload_file.to_string_lossy(),
        "--repo",
        &env.repo.to_string_lossy(),
    ]);
    assert_eq!(d_out.status.code(), Some(14), "decide in jev-offline build must exit 14");
}

#[test]
fn l5_offline_build_locate_and_expand_succeed_with_zero_network() {
    let env = OfflineEnv::new();
    let repo_s = env.repo.to_string_lossy().into_owned();
    let doc = env.run(&["doctor"]);
    assert!(doc.status.success());
    let dv: Value = serde_json::from_slice(&doc.stdout).unwrap();
    assert_eq!(dv["online_compiled"], false);

    let loc = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "offline_backoff",
        "--json",
        "--allow-build",
    ]);
    assert!(loc.status.success(), "{}", String::from_utf8_lossy(&loc.stderr));
    let lv: Value = serde_json::from_slice(&loc.stdout).unwrap();
    assert_eq!(lv["ok"], true);
    let rid = lv["result_id"].as_str().unwrap();

    let exp = env.run(&[
        "locate", "expand", rid, "--repo", &repo_s, "--section", "full", "--json",
    ]);
    assert!(exp.status.success());
    let ev: Value = serde_json::from_slice(&exp.stdout).unwrap();
    assert_eq!(ev["ok"], true);
    assert_eq!(ev["is_current"], true);
}

#[test]
fn l5_offline_build_locate_writes_zero_budget_rows_to_state_sqlite() {
    let env = OfflineEnv::new();
    let _sdb = env
        .storage
        .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
        .unwrap();
    drop(_sdb);

    let repo_s = env.repo.to_string_lossy().into_owned();
    let loc = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "offline_backoff",
        "--json",
        "--allow-build",
    ]);
    assert!(loc.status.success());

    let sdb = env.storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let res_cnt: i64 = sdb
        .conn()
        .query_row("SELECT COUNT(*) FROM jev_budget_reservations", [], |r| r.get(0))
        .unwrap();
    let led_cnt: i64 = sdb
        .conn()
        .query_row("SELECT COUNT(*) FROM jev_budget_ledger", [], |r| r.get(0))
        .unwrap();
    assert_eq!((res_cnt, led_cnt), (0, 0));
}

#[test]
fn l5_offline_build_consumes_live_wal_memory_readonly() {
    let env = OfflineEnv::new();
    let outcome = priornoesis_memory::upsert_memory_shard(
        &env.storage,
        &priornoesis_memory::UpsertRequest {
            repo_root: env.repo.clone(),
            kind: priornoesis_memory::ShardKind::OwnerPreference,
            statement: "Keep offline_backoff capped safely at 8 seconds in src/lib.rs".into(),
            anchors_raw: vec![],
            evidence: Some("owner_confirmed".into()),
            explicit_supersedes: vec![],
            scope: Some(priornoesis_memory::ShardScope::Repository),
            owner_confirmed: true,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    assert_eq!(outcome.shard.trust, priornoesis_memory::TrustTier::Tentative);

    let _active_writer = env
        .storage
        .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
        .unwrap();

    let repo_s = env.repo.to_string_lossy().into_owned();
    let loc = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "offline_backoff",
        "--include-memory",
        "--json",
        "--allow-build",
    ]);
    assert!(loc.status.success(), "{}", String::from_utf8_lossy(&loc.stderr));
    let lv: Value = serde_json::from_slice(&loc.stdout).unwrap();
    assert_eq!(lv["memory"]["diagnostics"]["status"], "available");
    assert_eq!(lv["memory"]["advisories"].as_array().unwrap().len(), 1);
    assert_eq!(lv["memory"]["advisories"][0]["validation"]["binding_authority_granted"], false);
}
