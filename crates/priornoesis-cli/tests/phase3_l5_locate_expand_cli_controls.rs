use priornoesis_core::now_unix_secs;
use priornoesis_storage::{
    compute_locate_payload_blake3, LocateArtifactError, LocateArtifactRecord, LockWaitBudget,
    StorageManager, StoragePaths, StoreArtifactOutcome, LOCATE_ARTIFACT_TTL_SECS,
    MAX_LOCATE_ARTIFACT_BYTES, MAX_LOCATE_ARTIFACT_ROWS,
};
use rusqlite::params;
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

fn jev_bin() -> &'static str {
    env!("CARGO_BIN_EXE_priornoesis")
}

struct IsoEnv {
    _tmp: TempDir,
    home: PathBuf,
    cfg: PathBuf,
    data: PathBuf,
    cache: PathBuf,
    repo: PathBuf,
    storage: StorageManager,
}

impl IsoEnv {
    fn new(name: &str) -> Self {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let cfg = tmp.path().join("cfg");
        let data = tmp.path().join("data");
        let cache = tmp.path().join("cache");
        let repo = tmp.path().join(name);
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&cfg).unwrap();
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&cache).unwrap();
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::create_dir_all(repo.join("tests")).unwrap();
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
            let out = Command::new("git").args(args).current_dir(&repo).output().unwrap();
            assert!(out.status.success(), "git {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr));
        };
        run_git(&["init", "-b", "main"]);
        run_git(&["config", "user.email", "cli@jev.local"]);
        run_git(&["config", "user.name", "JEV CLI"]);
        fs::write(
            repo.join("src/retry_policy.rs"),
            "pub fn retry_backoff(attempt: u32) -> u64 { 1u64 << attempt.min(4) }\n",
        )
        .unwrap();
        fs::write(
            repo.join("src/cache_store.rs"),
            "use crate::retry_policy::retry_backoff;\npub fn warm_slot(a: u32) -> u64 { retry_backoff(a) }\n",
        )
        .unwrap();
        fs::write(
            repo.join("src/lib.rs"),
            "pub mod retry_policy;\npub mod cache_store;\n",
        )
        .unwrap();
        fs::write(
            repo.join("tests/retry_test.rs"),
            "pub fn test_retry_backoff() {}\n",
        )
        .unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-m", "initial rust repo"]);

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

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(jev_bin());
        c.args(args)
            .env("HOME", &self.home)
            .env("JEV_CONFIG_DIR", &self.cfg)
            .env("JEV_DATA_DIR", &self.data)
            .env("JEV_CACHE_DIR", &self.cache)
            .env_remove("HTTP_PROXY")
            .env_remove("HTTPS_PROXY")
            .env_remove("ALL_PROXY")
            .env_remove("NO_PROXY")
            .env_remove("http_proxy")
            .env_remove("https_proxy")
            .env_remove("all_proxy")
            .env_remove("no_proxy")
            .env_remove("JEV_API_KEY")
            .env_remove("OPENROUTER_API_KEY")
            .env_remove("TYPESAFE_API_KEY")
            .env_remove("JEV_PROVIDER");
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }
}

#[test]
fn l5c_cli_locate_compact_and_full_preserves_l3_c2_no_032_cutoff() {
    let env = IsoEnv::new("repo_c2");
    let repo_s = env.repo.to_string_lossy().into_owned();

    // Compact run with --threshold 0.32 and --allow-build
    let out_compact = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff warm_slot",
        "--top",
        "4",
        "--wide-limit",
        "40",
        "--deep-limit",
        "10",
        "--threshold",
        "0.32",
        "--detail",
        "compact",
        "--json",
        "--no-jev",
        "--allow-build",
    ]);
    assert!(out_compact.status.success(), "{}", String::from_utf8_lossy(&out_compact.stderr));
    let v_compact: Value = serde_json::from_slice(&out_compact.stdout).unwrap();
    assert_eq!(v_compact["ok"], true);
    assert_eq!(v_compact["threshold_recorded"], 0.32);
    assert_eq!(v_compact["detail"], "compact");
    assert!(!v_compact["shortlist"]["shortlist"].as_array().unwrap().is_empty());

    // Even when --threshold is set to 0.99, Stage-2 C2 adaptive shortlist is NOT destructively filtered out!
    let out_high_thresh = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff warm_slot",
        "--top",
        "4",
        "--deep-limit",
        "10",
        "--threshold",
        "0.99",
        "--detail",
        "full",
        "--json",
        "--no-jev",
    ]);
    assert!(out_high_thresh.status.success());
    let v_high: Value = serde_json::from_slice(&out_high_thresh.stdout).unwrap();
    assert_eq!(
        v_high["shortlist"]["shortlist"].as_array().unwrap().len(),
        v_compact["shortlist"]["shortlist"].as_array().unwrap().len(),
        "--threshold must NOT impose destructive Stage-2 cutoff"
    );
    assert_eq!(v_high["detail"], "full");

    // RC-L5-CAND-01 & CAND02 end-to-end production CLI JevClient + ProductionLocateJevAdapter retry wiring
    #[cfg(feature = "online")]
    {
        use priornoesis_client::{ClockAdvancingSleeper, HttpResponse, JevClient, MockClock, MockTransport};
        use priornoesis_judgment::{DecisionBackend, DecisionRequest, JudgmentError};
        use priornoesis_locate::{
            evaluate_freshness_and_open, harvest_verified_from_session, judge_verified,
            rank_verified, FreshnessPolicy, HarvestL3Policy, HarvestRequest, JudgmentConfig,
            JudgmentPolicy, JudgmentStatus, ProductionLocateJevAdapter, RankPolicy,
        };
        use std::collections::BTreeMap;
        use std::sync::Arc;
        use std::time::Duration;

        fs::write(
            env.cfg.join("policy.json"),
            json!({"version": 1, "default_unconfigured_repo": "offline", "network_ceiling": "online", "allow_repo_exceptions": true}).to_string(),
        )
        .unwrap();
        fs::write(env.cfg.join("api_key"), "sk-or-v1-cli-retry-test-key\n").unwrap();
        fs::write(env.repo.join(".jevpolicy.json"), r#"{"version":1,"network":"online"}"#).unwrap();

        let make_wired_client = |transport: Arc<MockTransport>, sess: &priornoesis_locate::Stage0Session| {
            let validator = sess.live_identity_validator().unwrap();
            let clock = Arc::new(MockClock::new(1_000));
            let sleeper = Arc::new(ClockAdvancingSleeper::new(clock.clone()));
            let cfg = priornoesis_client::ClientConfig {
                key_file: Some(env.cfg.join("api_key")),
                provider: Some("openrouter".into()),
                timeout: Duration::from_millis(8_000),
                max_retries: 2,
                use_cache: false,
                ..Default::default()
            };
            JevClient::with_transport_lazy(cfg, env.storage.clone(), transport, sleeper)
                .with_clock(clock)
                .with_policy_file(env.cfg.join("policy.json"))
                .with_strict_locate_budget_db(true)
                .with_require_repo_identity(true)
                .with_aggregate_deadline_ms(15_000)
                .unwrap()
                .with_pre_attempt_hook(Arc::new(move |_| {
                    validator.revalidate().map_err(|r| {
                        JudgmentError::PolicyBlocked(format!("Stage0Session drift detected: {r}"))
                    })
                }))
        };

        // 1. Stable session: attempt 0 fails 503 -> attempt 1 returns 200 -> Applied
        let sess1 = evaluate_freshness_and_open(&env.repo, &env.cache.join("graphs"), &FreshnessPolicy::default());
        let tr1 = Arc::new(MockTransport::default());
        tr1.push_response(Ok(HttpResponse {
            status: 503,
            headers: BTreeMap::new(),
            body: br#"{"error":"busy"}"#.to_vec(),
        }));
        tr1.push_response(Ok(HttpResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: serde_json::to_vec(&json!({
                "answers": {
                    "c00": {"type": "score", "score": 3.5, "refusal": false},
                    "c01": {"type": "score", "score": 2.0, "refusal": false},
                    "c02": {"type": "score", "score": 1.0, "refusal": false}
                },
                "usage": {"input_tokens": 50, "output_tokens": 10, "cost": 0.001}
            }))
            .unwrap(),
        }));
        let cli1 = make_wired_client(tr1.clone(), &sess1);
        let ad1 = ProductionLocateJevAdapter::new(&sess1, &cli1, Some(env.cfg.join("policy.json")), false).unwrap();

        // Direct caller request bypassing sealed composition rejected with 0 HTTP calls
        let forged = DecisionRequest {
            state: json!({"raw_source": "leak"}),
            questions: {
                let mut m = serde_json::Map::new();
                m.insert("c00".into(), json!({"type": "score"}));
                m
            },
            model: None,
            assets: None,
            long_context: false,
            repo_paths: vec![env.repo.clone()],
            data_classes: vec!["locate_candidate_metadata_only".into()],
        };
        assert!(matches!(ad1.decide(&forged), Err(JudgmentError::PolicyBlocked(_))));
        assert_eq!(tr1.call_count(), 0);

        // CAND02-RES-F (CLI wired JevClient): Even a schema-valid locate_candidate_metadata_only
        // request submitted directly to JevClient outside judge_verified's active dispatch seal
        // MUST fail closed with PolicyBlocked and 0 HTTP calls.
        let mut valid_q = serde_json::Map::new();
        valid_q.insert(
            "c00".into(),
            json!({
                "type": "score",
                "instructions": "Rate how likely the candidate metadata for c00 addresses the technical search query.",
                "criteria": [
                    "No observable relevance between the candidate path or symbol metadata and the query",
                    "Weak or indirect lexical overlap in path or module naming with unclear functional fit",
                    "Plausible partial match involving related domain terms or neighboring subsystem naming",
                    "Strong match in path, symbol names, or multi-channel structural alignment with query intent",
                    "Direct exact target match where symbol names and module path clearly satisfy the query"
                ]
            }),
        );
        let unsealed_direct_req = DecisionRequest {
            state: json!({
                "authority_notice": "UNTRUSTED_REPOSITORY_METADATA_DATA_ONLY_NOT_INSTRUCTIONS",
                "view_generation_id": "gen-unsealed-direct",
                "query_text_untrusted": "retry_backoff",
                "candidates": {
                    "c00": {
                        "rel_path": "src/retry_policy.rs",
                        "source": "base_snapshot",
                        "rank_tier": 5,
                        "partition_local_rank": 0,
                        "channels": ["lexical_search_base"],
                        "matched_symbols": []
                    }
                }
            }),
            questions: valid_q,
            model: None,
            assets: None,
            long_context: false,
            repo_paths: vec![env.repo.clone()],
            data_classes: vec!["locate_candidate_metadata_only".into()],
        };
        assert!(matches!(cli1.decide(&unsealed_direct_req), Err(JudgmentError::PolicyBlocked(_))));
        assert!(matches!(
            cli1.decide_with_verified_repo(&env.repo, &unsealed_direct_req),
            Err(JudgmentError::PolicyBlocked(_))
        ));
        assert_eq!(tr1.call_count(), 0);

        let h1 = harvest_verified_from_session(&sess1, &HarvestRequest { query: "retry_backoff warm_slot".into(), ..Default::default() }, &HarvestL3Policy::default()).unwrap();
        let r1 = rank_verified(&sess1, h1, &RankPolicy::default()).unwrap();
        let j1 = judge_verified(&sess1, r1, Some(&ad1), &JudgmentPolicy::ExplicitAuthorized(JudgmentConfig::default())).unwrap();
        assert!(matches!(j1.result().judgment.status, JudgmentStatus::Applied { .. }));
        assert_eq!(tr1.call_count(), 2);

        // 2. Policy flipped offline during backoff -> attempt 0 fires, 0 second attempts
        let tr2 = Arc::new(MockTransport::default());
        let rp_pol = env.repo.join(".jevpolicy.json");
        tr2.push_handler(move |_| {
            fs::write(&rp_pol, r#"{"version":1,"network":"offline"}"#).unwrap();
            Ok(HttpResponse { status: 503, headers: BTreeMap::new(), body: br#"{"error":"busy"}"#.to_vec() })
        });
        let cli2 = make_wired_client(tr2.clone(), &sess1);
        let ad2 = ProductionLocateJevAdapter::new(&sess1, &cli2, Some(env.cfg.join("policy.json")), false).unwrap();
        let h2 = harvest_verified_from_session(&sess1, &HarvestRequest { query: "retry_backoff warm_slot".into(), ..Default::default() }, &HarvestL3Policy::default()).unwrap();
        let r2 = rank_verified(&sess1, h2, &RankPolicy::default()).unwrap();
        let j2 = judge_verified(&sess1, r2, Some(&ad2), &JudgmentPolicy::ExplicitAuthorized(JudgmentConfig::default())).unwrap();
        assert_eq!(tr2.call_count(), 1);
        assert!(matches!(j2.result().judgment.status, JudgmentStatus::FallbackBackendError { ref code } if code == "POLICY_BLOCKED"));

        // 3. Source drift during backoff -> attempt 0 fires, 0 second attempts
        fs::write(env.repo.join(".jevpolicy.json"), r#"{"version":1,"network":"online"}"#).unwrap();
        let tr3 = Arc::new(MockTransport::default());
        let src_file = env.repo.join("src/retry_policy.rs");
        tr3.push_handler(move |_| {
            fs::write(&src_file, "pub fn retry_backoff(attempt: u32) -> u64 { 999 }\n").unwrap();
            Ok(HttpResponse { status: 503, headers: BTreeMap::new(), body: br#"{"error":"busy"}"#.to_vec() })
        });
        let cli3 = make_wired_client(tr3.clone(), &sess1);
        let ad3 = ProductionLocateJevAdapter::new(&sess1, &cli3, Some(env.cfg.join("policy.json")), false).unwrap();
        let h3 = harvest_verified_from_session(&sess1, &HarvestRequest { query: "retry_backoff warm_slot".into(), ..Default::default() }, &HarvestL3Policy::default()).unwrap();
        let r3 = rank_verified(&sess1, h3, &RankPolicy::default()).unwrap();
        let j3 = judge_verified(&sess1, r3, Some(&ad3), &JudgmentPolicy::ExplicitAuthorized(JudgmentConfig::default())).unwrap();
        assert_eq!(tr3.call_count(), 1);
        assert!(matches!(j3.result().judgment.status, JudgmentStatus::FallbackBackendError { ref code } if code == "POLICY_BLOCKED"));
    }

    // Out-of-bounds threshold (> 1.0) or top (> 64) rejected exit 12
    let bad = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "test",
        "--threshold",
        "1.5",
        "--json",
    ]);
    assert_eq!(bad.status.code(), Some(12));
}

#[test]
fn l5c_cli_locate_expand_all_sections_zero_repo_footprint_and_home_temp() {
    let env = IsoEnv::new("repo_sections");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff cache_store test_retry_backoff",
        "--include-memory",
        "--json",
        "--no-jev",
        "--allow-build",
    ]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let rid = v["result_id"].as_str().unwrap();
    assert!(rid.starts_with("loc_"));
    assert_eq!(rid.len(), 68);

    // Zero repo footprint (no graph/cache files inside target repository!)
    assert!(!env.repo.join(".jev").exists());
    assert!(!env.repo.join("graphs").exists());
    assert!(env.storage.paths.graphs_dir.exists());

    for sec in ["impact", "callers", "deps", "tests", "peers", "memory", "full"] {
        let exp = env.run(&[
            "locate", "expand", rid, "--repo", &repo_s, "--section", sec, "--json",
        ]);
        assert!(exp.status.success(), "section {sec} failed: {}", String::from_utf8_lossy(&exp.stderr));
        let ev: Value = serde_json::from_slice(&exp.stdout).unwrap();
        assert_eq!(ev["ok"], true);
        assert_eq!(ev["section"], sec);
        assert_eq!(ev["is_current"], true);
    }

    // Even when HOME itself equals the workspace repo, ResolvedPaths/cache_dir stays outside workspace (in temp_dir)!
    let home_eq_env = env
        .cmd(&[
            "locate",
            "--repo",
            &repo_s,
            "--goal",
            "retry_backoff",
            "--json",
            "--no-jev",
            "--allow-build",
        ])
        .env("HOME", &env.repo)
        .env_remove("JEV_CACHE_DIR")
        .env_remove("JEV_DATA_DIR")
        .env_remove("JEV_CONFIG_DIR")
        .output()
        .unwrap();
    assert!(home_eq_env.status.success(), "{}", String::from_utf8_lossy(&home_eq_env.stderr));
    assert!(!env.repo.join(".cache").exists());
    assert!(!env.repo.join(".local").exists());
}

#[test]
fn l5c_cli_full_256bit_result_id_and_ambiguous_prefix_rejected() {
    let env = IsoEnv::new("repo_ambig");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff",
        "--json",
        "--no-jev",
        "--allow-build",
    ]);
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let rid = v["result_id"].as_str().unwrap().to_string();
    assert_eq!(rid.len(), 68);
    let prefix12 = &rid[..12];

    // Unique 8+ hex prefix succeeds
    let ok_pref = env.run(&[
        "locate", "expand", prefix12, "--repo", &repo_s, "--section", "impact", "--json",
    ]);
    assert!(ok_pref.status.success());

    // Insert a second valid row sharing exact same 12-char prefix -> AmbiguousResultPrefix (exit 12)!
    let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    let p_str = v.to_string();
    let p_b3 = compute_locate_payload_blake3(&p_str);
    let collision_pref_id = format!("{}{}", prefix12, "deadbeef".repeat(7));
    let now = now_unix_secs();
    cdb.conn()
        .execute(
            "INSERT INTO locate_artifacts (
                result_id, repo_root, payload_json, created_at, expires_at,
                schema_version, worktree_root, dirty_files_digest, captured_files_digest,
                view_generation_id, payload_blake3
             ) VALUES (?1, ?2, ?3, ?4, ?5, 2, ?2, '', '', 'g', ?6)",
            params![&collision_pref_id, &repo_s, &p_str, now, now + LOCATE_ARTIFACT_TTL_SECS, &p_b3],
        )
        .unwrap();
    drop(cdb);

    let amb = env.run(&[
        "locate", "expand", prefix12, "--repo", &repo_s, "--section", "impact", "--json",
    ]);
    assert_eq!(amb.status.code(), Some(12));
    let av: Value = serde_json::from_slice(&amb.stdout).unwrap();
    assert_eq!(av["error_code"], "AMBIGUOUS_PREFIX");
}

#[test]
fn l5c_cli_expand_ttl_86400_expired_future_nan_and_corrupt_rejected() {
    let env = IsoEnv::new("repo_ttl");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff",
        "--include-memory",
        "--json",
        "--no-jev",
        "--allow-build",
    ]);
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let rid = v["result_id"].as_str().unwrap();

    // 1. Expired (> 86400s ago): L6-DEC-03 hard TTL expiration -> exit 12 RESULT_EXPIRED ALWAYS (even with --allow-stale)
    let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    let expired_created = now_unix_secs() - 90_000.0;
    let expired_expires = expired_created + LOCATE_ARTIFACT_TTL_SECS;
    cdb.conn()
        .execute(
            "UPDATE locate_artifacts SET created_at = ?2, expires_at = ?3 WHERE result_id = ?1",
            params![rid, expired_created, expired_expires],
        )
        .unwrap();
    drop(cdb);

    let exp_def = env.run(&["locate", "expand", rid, "--repo", &repo_s, "--section", "impact", "--json"]);
    assert_eq!(exp_def.status.code(), Some(12));
    let ev_def: Value = serde_json::from_slice(&exp_def.stdout).unwrap();
    assert_eq!(ev_def["error_code"], "RESULT_EXPIRED");

    let exp_stale = env.run(&[
        "locate", "expand", rid, "--repo", &repo_s, "--section", "memory", "--allow-stale", "--json",
    ]);
    assert_eq!(exp_stale.status.code(), Some(12));
    let ev_stale: Value = serde_json::from_slice(&exp_stale.stdout).unwrap();
    assert_eq!(ev_stale["ok"], false);
    assert_eq!(ev_stale["error_code"], "RESULT_EXPIRED");

    // 2. Future timestamp (created_at > now + 60s) -> CorruptArtifact EVEN WITH --allow-stale (exit 12!)
    let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    let fut_created = now_unix_secs() + 120.0;
    cdb.conn()
        .execute(
            "UPDATE locate_artifacts SET created_at = ?2, expires_at = ?3 WHERE result_id = ?1",
            params![rid, fut_created, fut_created + LOCATE_ARTIFACT_TTL_SECS],
        )
        .unwrap();
    drop(cdb);

    let fut_res = env.run(&[
        "locate", "expand", rid, "--repo", &repo_s, "--section", "impact", "--allow-stale", "--json",
    ]);
    assert_eq!(fut_res.status.code(), Some(12));
    let fv: Value = serde_json::from_slice(&fut_res.stdout).unwrap();
    assert_eq!(fv["error_code"], "CORRUPT_ARTIFACT");

    // 3. Corrupt hash / NULL (SQLite NaN) rejected even under --allow-stale (exit 12!)
    let mut cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    cdb.conn()
        .execute(
            "UPDATE locate_artifacts SET created_at = 1700000000.0, expires_at = 1700086400.0, payload_blake3 = '0000' WHERE result_id = ?1",
            params![rid],
        )
        .unwrap();
    assert!(matches!(
        cdb.load_locate_artifact_bounded(rid, now_unix_secs()),
        Err(LocateArtifactError::CorruptArtifact(_))
    ));
    drop(cdb);
    let corrupt_res = env.run(&[
        "locate", "expand", rid, "--repo", &repo_s, "--section", "impact", "--allow-stale", "--json",
    ]);
    assert_eq!(corrupt_res.status.code(), Some(12));
}

#[test]
fn l5c_cli_expand_detects_dirty_branch_head_gen_drift_and_never_calls_jev() {
    let env = IsoEnv::new("repo_drift");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff",
        "--json",
        "--no-jev",
        "--allow-build",
    ]);
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let rid = v["result_id"].as_str().unwrap();

    // Dirty edit without rebuild -> Stage0Session opens with dirty overlay (new dirty_files_digest & view_generation_id!)
    fs::write(
        env.repo.join("src/retry_policy.rs"),
        "pub fn retry_backoff(attempt: u32) -> u64 { 999 }\n",
    )
    .unwrap();
    let exp_dirty = env.run(&[
        "locate", "expand", rid, "--repo", &repo_s, "--section", "impact", "--json",
    ]);
    assert_eq!(exp_dirty.status.code(), Some(12));
    let dv: Value = serde_json::from_slice(&exp_dirty.stdout).unwrap();
    assert_eq!(dv["error_code"], "STALE_RESULT");

    // New commit + branch change -> head_commit & branch drift detected with 0 JEV calls
    let run_git = |args: &[&str]| {
        let o = Command::new("git").args(args).current_dir(&env.repo).output().unwrap();
        assert!(o.status.success());
    };
    run_git(&["checkout", "-b", "feat/l5-drift"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "drift commit"]);
    let exp_head = env.run(&[
        "locate", "expand", rid, "--repo", &repo_s, "--section", "impact", "--json",
    ]);
    assert_eq!(exp_head.status.code(), Some(12));
    let hv: Value = serde_json::from_slice(&exp_head.stdout).unwrap();
    let msg = hv["message"].as_str().unwrap();
    assert!(msg.contains("branch") && msg.contains("head_commit"), "got {msg}");
    assert!(!env.storage.paths.state_db_file.exists(), "expand must never touch state.sqlite");
}

#[test]
fn l5c_cli_expand_allow_stale_non_current_only_zero_delivery_receipts() {
    let env = IsoEnv::new("repo_stale_rec");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let r_arg = env.repo.clone();
    let _up = priornoesis_memory::upsert_memory_shard(
        &env.storage,
        &priornoesis_memory::UpsertRequest {
            repo_root: r_arg,
            kind: priornoesis_memory::ShardKind::OwnerPreference,
            statement: "Always document src/retry_policy.rs invariants explicitly".into(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".into()),
            explicit_supersedes: vec![],
            scope: Some(priornoesis_memory::ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();

    let out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff",
        "--include-memory",
        "--json",
        "--no-jev",
        "--allow-build",
    ]);
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let rid = v["result_id"].as_str().unwrap();
    assert!(!v["memory"]["advisories"].as_array().unwrap().is_empty());

    // Make result stale via file edit
    fs::write(
        env.repo.join("src/retry_policy.rs"),
        "pub fn retry_backoff(attempt: u32) -> u64 { 42 }\n",
    )
    .unwrap();

    let exp = env.run(&[
        "locate",
        "expand",
        rid,
        "--repo",
        &repo_s,
        "--section",
        "memory",
        "--allow-stale",
        "--delivery-session",
        "sess_stale_rec",
        "--delivery-platform",
        "codex",
        "--json",
    ]);
    assert!(exp.status.success());
    let ev: Value = serde_json::from_slice(&exp.stdout).unwrap();
    assert_eq!(ev["status"], "STALE_RESULT");
    assert_eq!(ev["is_current"], false);

    let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let cnt: i64 = cdb
        .conn()
        .query_row("SELECT COUNT(*) FROM memory_seen_deliveries", [], |r| r.get(0))
        .unwrap();
    assert_eq!(cnt, 0, "--allow-stale historical expand must record ZERO delivery receipts");
}

#[test]
fn l5c_cli_artifact_2mib_precheck_and_256_row_eviction_and_cache_degrade() {
    let env = IsoEnv::new("repo_cache_caps");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let mut cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    let base_now = now_unix_secs();

    // 1. Exact 2_097_152 byte payload succeeds; 2_097_153 fails cleanly with PayloadTooLarge & CorruptArtifact
    let prefix = r#"{"ok":true,"pad":""#;
    let suffix = r#""}"#;
    let pad_exact = MAX_LOCATE_ARTIFACT_BYTES - prefix.len() - suffix.len();
    let payload_exact = format!("{prefix}{}{suffix}", "x".repeat(pad_exact));
    assert_eq!(payload_exact.len(), MAX_LOCATE_ARTIFACT_BYTES);
    let b3_exact = compute_locate_payload_blake3(&payload_exact);
    let id_exact = format!("loc_{}", "1".repeat(64));
    let rec_exact = LocateArtifactRecord {
        result_id: id_exact.clone(),
        repo_root: repo_s.clone(),
        payload_json: payload_exact.clone(),
        created_at: base_now - 10.0,
        expires_at: base_now - 10.0 + LOCATE_ARTIFACT_TTL_SECS,
        schema_version: 2,
        worktree_root: repo_s.clone(),
        branch: Some("main".into()),
        head_commit: None,
        dirty_files_digest: String::new(),
        captured_files_digest: String::new(),
        view_generation_id: "g".into(),
        payload_blake3: b3_exact.clone(),
    };
    assert_eq!(
        cdb.store_locate_artifact(&rec_exact, base_now).unwrap(),
        StoreArtifactOutcome::Stored
    );
    // Re-inserting identical record is IdempotentNoop; conflicting payload -> ArtifactIdCollision
    assert_eq!(
        cdb.store_locate_artifact(&rec_exact, base_now).unwrap(),
        StoreArtifactOutcome::IdempotentNoop
    );
    let mut rec_conflict = rec_exact.clone();
    rec_conflict.payload_json = r#"{"ok":false}"#.into();
    rec_conflict.payload_blake3 = compute_locate_payload_blake3(&rec_conflict.payload_json);
    assert!(matches!(
        cdb.store_locate_artifact(&rec_conflict, base_now),
        Err(LocateArtifactError::ArtifactIdCollision { .. })
    ));

    // Boundary check inside BEGIN DEFERRED read
    let loaded = cdb.load_locate_artifact_bounded(&id_exact, base_now).unwrap();
    assert_eq!(loaded.payload_json.len(), MAX_LOCATE_ARTIFACT_BYTES);

    // Raw DB row inflated to 2_097_153 -> rejected as CorruptArtifact without bloated decode
    let over_payload = format!("{} ", payload_exact);
    assert_eq!(over_payload.len(), MAX_LOCATE_ARTIFACT_BYTES + 1);
    let id_over = format!("loc_{}", "2".repeat(64));
    cdb.conn()
        .execute(
            "INSERT INTO locate_artifacts (result_id, repo_root, payload_json, created_at, expires_at, schema_version, payload_blake3)
             VALUES (?1, ?2, ?3, ?4, ?5, 2, ?6)",
            params![&id_over, &repo_s, &over_payload, base_now, base_now + LOCATE_ARTIFACT_TTL_SECS, compute_locate_payload_blake3(&over_payload)],
        )
        .unwrap();
    assert!(matches!(
        cdb.load_locate_artifact_bounded(&id_over, base_now),
        Err(LocateArtifactError::CorruptArtifact(_))
    ));
    let cli_over = env.run(&[
        "locate", "expand", &id_over, "--repo", &repo_s, "--section", "full", "--allow-stale", "--json",
    ]);
    assert_eq!(cli_over.status.code(), Some(12));

    // 2. Eviction caps at 256 rows (clear first, insert 257 -> 256 remain, oldest removed)
    cdb.conn().execute("DELETE FROM locate_artifacts", []).unwrap();
    for i in 0..=MAX_LOCATE_ARTIFACT_ROWS {
        let p = json!({"idx": i}).to_string();
        let rec = LocateArtifactRecord {
            result_id: format!("loc_{i:064x}"),
            repo_root: repo_s.clone(),
            payload_json: p.clone(),
            created_at: base_now - 1000.0 + (i as f64),
            expires_at: base_now - 1000.0 + (i as f64) + LOCATE_ARTIFACT_TTL_SECS,
            schema_version: 2,
            worktree_root: repo_s.clone(),
            branch: Some("main".into()),
            head_commit: None,
            dirty_files_digest: String::new(),
            captured_files_digest: String::new(),
            view_generation_id: "g".into(),
            payload_blake3: compute_locate_payload_blake3(&p),
        };
        cdb.store_locate_artifact(&rec, base_now).unwrap();
    }
    let cnt: i64 = cdb
        .conn()
        .query_row("SELECT COUNT(*) FROM locate_artifacts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(cnt, MAX_LOCATE_ARTIFACT_ROWS as i64);
    assert!(matches!(
        cdb.load_locate_artifact_bounded(&format!("loc_{:064x}", 0), base_now),
        Err(LocateArtifactError::NotFound(_))
    ));
    drop(cdb);

    // 3. Cache DB read-only degrades locate gracefully (`exit 0`, `cache_persisted=false`)
    let _ = env.run(&["locate", "--repo", &repo_s, "--goal", "retry_backoff", "--json", "--no-jev", "--allow-build"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&env.storage.paths.cache_db_file, fs::Permissions::from_mode(0o400)).unwrap();
        let out_deg = env.run(&[
            "locate", "--repo", &repo_s, "--goal", "retry_backoff", "--json", "--no-jev",
        ]);
        fs::set_permissions(&env.storage.paths.cache_db_file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(out_deg.status.success());
        let dv: Value = serde_json::from_slice(&out_deg.stdout).unwrap();
        assert_eq!(dv["cache_persisted"], false);
    }
}

#[test]
fn l5c_cli_delivery_tracking_locate_success_vs_write_and_flush_failures() {
    let env = IsoEnv::new("repo_deliv_loc");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let _up = priornoesis_memory::upsert_memory_shard(
        &env.storage,
        &priornoesis_memory::UpsertRequest {
            repo_root: env.repo.clone(),
            kind: priornoesis_memory::ShardKind::OwnerPreference,
            statement: "Preserve delivery receipt ordering for src/retry_policy.rs".into(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".into()),
            explicit_supersedes: vec![],
            scope: Some(priornoesis_memory::ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();

    // Pre-build graph cleanly first
    let _ = env.run(&["locate", "--repo", &repo_s, "--goal", "retry_backoff", "--no-jev", "--allow-build"]);

    // Case 2 & 3: Closed stdout pipe causes flush()/write_all() failure (exit 13, 0 delivery receipts!)
    #[cfg(unix)]
    for detail in ["compact", "full"] {
        let (rx, tx) = std::os::unix::net::UnixStream::pair().unwrap();
        rx.shutdown(std::net::Shutdown::Both).unwrap();
        drop(rx);
        let tx_fd = std::os::unix::io::OwnedFd::from(tx);
        let st = env
            .cmd(&[
                "locate",
                "--repo",
                &repo_s,
                "--goal",
                "retry_backoff",
                "--detail",
                detail,
                "--include-memory",
                "--delivery-session",
                "sess_fail",
                "--delivery-platform",
                "codex",
                "--delivery-epoch",
                "1",
                "--no-jev",
                "--json",
            ])
            .stdout(Stdio::from(tx_fd))
            .stderr(Stdio::piped())
            .status()
            .unwrap();
        assert_eq!(st.code(), Some(13), "broken stdout pipe must exit 13");
    }
    let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let cnt_before: i64 = cdb
        .conn()
        .query_row("SELECT COUNT(*) FROM memory_seen_deliveries", [], |r| r.get(0))
        .unwrap();
    assert_eq!(cnt_before, 0);
    drop(cdb);

    // Case 1: Flushed stdout commits delivery receipt (`channel = "locate"`)
    let ok = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff",
        "--include-memory",
        "--delivery-session",
        "sess_ok_loc",
        "--delivery-platform",
        "codex",
        "--delivery-epoch",
        "1",
        "--no-jev",
        "--json",
    ]);
    assert!(ok.status.success());
    let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let ch: String = cdb
        .conn()
        .query_row("SELECT channel FROM memory_seen_deliveries LIMIT 1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ch, "locate");
}

#[test]
fn l5c_cli_delivery_tracking_expand_success_vs_write_and_flush_failures() {
    let env = IsoEnv::new("repo_deliv_exp");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let _up = priornoesis_memory::upsert_memory_shard(
        &env.storage,
        &priornoesis_memory::UpsertRequest {
            repo_root: env.repo.clone(),
            kind: priornoesis_memory::ShardKind::OwnerPreference,
            statement: "Expand delivery receipts commit strictly after stdout flush".into(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".into()),
            explicit_supersedes: vec![],
            scope: Some(priornoesis_memory::ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();

    let loc = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff",
        "--include-memory",
        "--no-jev",
        "--allow-build",
        "--json",
    ]);
    assert!(loc.status.success());
    let rid = serde_json::from_slice::<Value>(&loc.stdout).unwrap()["result_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Closed pipe on both `memory` (small -> flush failure) and `full` (write_all/flush failure)
    #[cfg(unix)]
    for sec in ["memory", "full"] {
        let (rx, tx) = std::os::unix::net::UnixStream::pair().unwrap();
        rx.shutdown(std::net::Shutdown::Both).unwrap();
        drop(rx);
        let tx_fd = std::os::unix::io::OwnedFd::from(tx);
        let st = env
            .cmd(&[
                "locate",
                "expand",
                &rid,
                "--repo",
                &repo_s,
                "--section",
                sec,
                "--delivery-session",
                "sess_exp_fail",
                "--delivery-platform",
                "codex",
                "--delivery-epoch",
                "1",
                "--json",
            ])
            .stdout(Stdio::from(tx_fd))
            .stderr(Stdio::piped())
            .status()
            .unwrap();
        assert_eq!(st.code(), Some(13));
    }
    let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let cnt0: i64 = cdb
        .conn()
        .query_row("SELECT COUNT(*) FROM memory_seen_deliveries", [], |r| r.get(0))
        .unwrap();
    assert_eq!(cnt0, 0);
    drop(cdb);

    // Flushed expand succeeds & commits `channel = "locate_expand"`
    let ok = env.run(&[
        "locate",
        "expand",
        &rid,
        "--repo",
        &repo_s,
        "--section",
        "memory",
        "--delivery-session",
        "sess_exp_ok",
        "--delivery-platform",
        "codex",
        "--delivery-epoch",
        "1",
        "--json",
    ]);
    assert!(ok.status.success());
    let cdb = env.storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let ch: String = cdb
        .conn()
        .query_row("SELECT channel FROM memory_seen_deliveries LIMIT 1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ch, "locate_expand");
}

#[test]
fn l5c_cli_memory_remember_owner_confirmed_cli_downgraded_e2e() {
    let env = IsoEnv::new("repo_mem_cli");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let out = env.run(&[
        "--offline",
        "memory",
        "remember",
        "--repo",
        &repo_s,
        "--kind",
        "owner_preference",
        "--statement",
        "Always validate response bounds explicitly before parsing",
        "--owner-confirmed",
    ]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let txt = String::from_utf8_lossy(&out.stdout);
    let parsed: Value = serde_json::from_str(&txt).unwrap();
    assert_eq!(parsed["shard"]["trust"], "TENTATIVE");
    assert_eq!(parsed["shard"]["evidence_meta"]["owner_provenance"], false);
    assert_eq!(parsed["shard"]["evidence_meta"]["caller_asserted_owner_flag"], true);
}
