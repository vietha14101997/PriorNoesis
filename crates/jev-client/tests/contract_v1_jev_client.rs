use jev_client::{
    BudgetLimits, BudgetManager, ClientConfig, HttpMethod, HttpResponse, JevClient, MockTransport,
    NanoUsd, RecordingSleeper,
};
use jev_core::ExitCode;
use jev_judgment::{read_noul, DecisionBackend, DecisionRequest, JudgmentError};
use jev_storage::{LockWaitBudget, StorageManager, StoragePaths};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn setup_test_env(tmp: &TempDir) -> (StorageManager, std::path::PathBuf, std::path::PathBuf) {
    let cfg_dir = tmp.path().join("cfg");
    let data_dir = tmp.path().join("data");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();

    let key_file = cfg_dir.join("api_key");
    fs::write(&key_file, "sk-or-v1-dummy-test-secret-999\n").unwrap();
    let policy_file = cfg_dir.join("policy.json");
    fs::write(
        &policy_file,
        json!({"version": 1, "default_unconfigured_repo": "online"}).to_string(),
    )
    .unwrap();

    std::env::set_var("JEV_CONFIG_DIR", &cfg_dir);
    std::env::set_var("JEV_DATA_DIR", &data_dir);
    std::env::set_var("JEV_CACHE_DIR", &cache_dir);
    std::env::set_var("JEV_API_KEY_FILE", &key_file);
    std::env::set_var("JEV_POLICY_FILE", &policy_file);

    let storage = StorageManager::from_paths(StoragePaths {
        config_dir: cfg_dir,
        data_dir: data_dir.clone(),
        cache_dir: cache_dir.clone(),
        state_db_file: data_dir.join("state.sqlite"),
        cache_db_file: cache_dir.join("cache.sqlite"),
        backups_dir: data_dir.join("backups"),
        migrations_dir: data_dir.join("migrations"),
        graphs_dir: cache_dir.join("graphs"),
    });
    (storage, key_file, policy_file)
}

fn simple_req(repo: Option<std::path::PathBuf>, data_classes: Vec<String>) -> DecisionRequest {
    let mut q = serde_json::Map::new();
    q.insert(
        "q1".to_string(),
        json!({"type": "noul", "instructions": "Is it ok?"}),
    );
    DecisionRequest {
        state: json!({"x": "sk-or-v1-secret-12345678901234567890"}),
        questions: q,
        model: None,
        assets: None,
        long_context: false,
        repo_paths: repo.into_iter().collect(),
        data_classes,
    }
}

#[test]
fn circuit_breaker_trips_redacts_secret_and_resets_on_verify() {
    let _g = ENV_LOCK.lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let (storage, key_file, _) = setup_test_env(&tmp);
    let transport = Arc::new(MockTransport::default());
    let sleeper = Arc::new(RecordingSleeper::default());

    transport.push_response(Ok(HttpResponse {
        status: 402,
        headers: BTreeMap::new(),
        body: br#"{"error":{"message":"Insufficient credits sk-or-v1-dummy-test-secret-999"}}"#.to_vec(),
    }));

    let cfg = ClientConfig {
        key_file: Some(key_file.clone()),
        max_retries: 0,
        use_cache: false,
        ..Default::default()
    };
    let client = JevClient::with_transport(cfg.clone(), storage.clone(), transport.clone(), sleeper.clone()).unwrap();
    let err = client.decide(&simple_req(None, vec![])).unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::KeyUnavailable);
    assert!(!err.to_string().contains("sk-or-v1-dummy-test-secret-999"));

    // Second client short-circuits without hitting transport
    let client2 = JevClient::with_transport(cfg, storage, transport.clone(), sleeper).unwrap();
    let err2 = client2.decide(&simple_req(None, vec![])).unwrap_err();
    assert_eq!(err2.exit_code(), ExitCode::KeyUnavailable);
    assert!(err2.to_string().contains("Circuit breaker active"));
    assert_eq!(transport.call_count(), 1);

    // verify() clears breaker
    transport.push_response(Ok(HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: br#"{"data":{"limit_remaining":10.5,"disabled":false}}"#.to_vec(),
    }));
    let v = client2.verify().unwrap();
    assert_eq!(v["ok"], true);

    transport.push_response(Ok(HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: br#"{"answers":{"q1":{"type":"noul","noul":0.8}}}"#.to_vec(),
    }));
    let ans = client2.decide(&simple_req(None, vec![])).unwrap();
    assert_eq!(read_noul(ans.as_value(), "q1"), Some(0.8));
}

#[test]
fn retry_after_above_five_seconds_honored_up_to_cap() {
    let _g = ENV_LOCK.lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let (storage, key_file, _) = setup_test_env(&tmp);
    let transport = Arc::new(MockTransport::default());
    let sleeper = Arc::new(RecordingSleeper::default());

    let mut hdrs = BTreeMap::new();
    hdrs.insert("retry-after".to_string(), "8".to_string());
    transport.push_response(Ok(HttpResponse {
        status: 429,
        headers: hdrs,
        body: br#"{"error":{"message":"Temporarily rate limited"}}"#.to_vec(),
    }));
    transport.push_response(Ok(HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: br#"{"answers":{"q1":{"type":"noul","noul":0.5}}}"#.to_vec(),
    }));

    let cfg = ClientConfig {
        key_file: Some(key_file),
        max_retries: 1,
        use_cache: false,
        ..Default::default()
    };
    let client = JevClient::with_transport(cfg, storage, transport, sleeper.clone()).unwrap();
    let out = client.decide(&simple_req(None, vec![])).unwrap();
    assert_eq!(read_noul(out.as_value(), "q1"), Some(0.5));
    assert_eq!(*sleeper.durations.lock().unwrap(), vec![Duration::from_secs(8)]);
}

#[test]
fn policy_before_cache_blocks_even_warm_cache_and_scrubs_secrets() {
    let _g = ENV_LOCK.lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let (storage, key_file, policy_file) = setup_test_env(&tmp);
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".git")).unwrap();

    let transport = Arc::new(MockTransport::default());
    let sleeper = Arc::new(RecordingSleeper::default());
    transport.push_response(Ok(HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: br#"{"answers":{"q1":{"type":"noul","noul":0.9}}}"#.to_vec(),
    }));

    let cfg = ClientConfig {
        key_file: Some(key_file),
        max_retries: 0,
        use_cache: true,
        ..Default::default()
    };
    let client = JevClient::with_transport(cfg, storage, transport.clone(), sleeper).unwrap();
    let req = simple_req(Some(repo.clone()), vec!["source_code".to_string()]);
    let res = client.decide(&req).unwrap();
    assert_eq!(read_noul(res.as_value(), "q1"), Some(0.9));
    assert_eq!(transport.call_count(), 1);
    let sent_body = String::from_utf8_lossy(
        transport.recorded_requests.lock().unwrap()[0]
            .body
            .as_ref()
            .unwrap(),
    )
    .to_string();
    assert!(!sent_body.contains("sk-or-v1-secret-12345678901234567890"));

    // Now flip policy to offline -> MUST block BEFORE hitting warm cache!
    fs::write(
        &policy_file,
        json!({"version": 1, "default_unconfigured_repo": "offline"}).to_string(),
    )
    .unwrap();
    let err = client.decide(&req).unwrap_err();
    assert!(matches!(err, JudgmentError::PolicyBlocked(_)));
    assert_eq!(transport.call_count(), 1);
}

#[test]
fn budget_in_flight_ttl_expiry_transitions_to_unknown_and_settle_is_idempotent() {
    let _g = ENV_LOCK.lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let (storage, _, _) = setup_test_env(&tmp);
    let mut sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    let limits = BudgetLimits {
        max_requests: Some(2),
        max_input_tokens: None,
        max_cost_nano_usd: Some(NanoUsd(10_000_000)),
    };

    // Reserve with short TTL, mark IN_FLIGHT, simulate crash + expiry
    let tok = BudgetManager::reserve(&mut sdb, "task_1", &limits, 1, 100, NanoUsd(6_000_000), -1.0).unwrap();
    BudgetManager::mark_in_flight(&sdb, &tok.reservation_id).unwrap();
    BudgetManager::sweep_expired(&mut sdb, jev_core::now_unix_secs() + 10.0).unwrap();

    // Another reserve of 6_000_000 MUST fail because IN_FLIGHT -> UNKNOWN holds 6_000_000!
    let over = BudgetManager::reserve(&mut sdb, "task_1", &limits, 1, 100, NanoUsd(6_000_000), 60.0);
    assert!(matches!(over, Err(JudgmentError::PolicyBlocked(_))));

    // Idempotent settle: first succeeds, second returns false without double-counting
    assert!(BudgetManager::settle(&mut sdb, &tok.reservation_id, 1, 100, NanoUsd(4_500_000)).unwrap());
    assert!(!BudgetManager::settle(&mut sdb, &tok.reservation_id, 1, 100, NanoUsd(4_500_000)).unwrap());
    let (reqs, toks, nano) = BudgetManager::ledger_totals(&sdb, "task_1");
    assert_eq!((reqs, toks, nano), (1, 100, 4_500_000));
    let _ = HttpMethod::Get;
}
