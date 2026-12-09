use priornoesis_storage::{LockWaitBudget, StorageManager, StoragePaths};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

fn jev_bin() -> &'static str {
    env!("CARGO_BIN_EXE_priornoesis")
}

#[cfg(unix)]
struct PermRestoreGuard {
    path: PathBuf,
    mode: u32,
}

#[cfg(unix)]
impl Drop for PermRestoreGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
    }
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

struct V42Env {
    _tmp: TempDir,
    home: PathBuf,
    tmpdir: PathBuf,
    cfg: PathBuf,
    data: PathBuf,
    cache: PathBuf,
    repo: PathBuf,
    key_file: PathBuf,
    storage: StorageManager,
}

impl V42Env {
    fn new(name: &str, machine_default: &str, repo_policy_net: &str) -> Self {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let tmpdir = tmp.path().join("tmp");
        let cfg = tmp.path().join("cfg");
        let data = tmp.path().join("data");
        let cache = tmp.path().join("cache");
        let repo = tmp.path().join(name);
        for d in [&home, &tmpdir, &cfg, &data, &cache] {
            fs::create_dir_all(d).unwrap();
        }
        fs::create_dir_all(repo.join("src")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&data, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(&tmpdir, fs::Permissions::from_mode(0o700));
        }
        fs::write(
            cfg.join("policy.json"),
            json!({
                "version": 1,
                "default_unconfigured_repo": machine_default,
                "network_ceiling": "online",
                "allow_repo_exceptions": true
            })
            .to_string(),
        )
        .unwrap();

        let key_file = cfg.join("dummy_loopback.key");
        fs::write(&key_file, "sk-or-dummy-loopback-only-test\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600));
        }

        run_git(&repo, &["init", "-b", "main"]);
        run_git(&repo, &["config", "user.email", "v42@jev.local"]);
        run_git(&repo, &["config", "user.name", "JEV V42"]);
        fs::write(
            repo.join(".jevpolicy.json"),
            json!({"version": 1, "network": repo_policy_net}).to_string(),
        )
        .unwrap();
        fs::write(
            repo.join("src/alpha_engine.rs"),
            "pub fn alpha_handler_token(step: u32) -> u64 { (step as u64) * 3 }\n",
        )
        .unwrap();
        fs::write(
            repo.join("src/beta_session.rs"),
            "pub fn beta_handler_token(step: u32) -> u64 { (step as u64) * 5 }\n",
        )
        .unwrap();
        fs::write(
            repo.join("src/gamma_limiter.rs"),
            "pub fn gamma_handler_token(step: u32) -> u64 { (step as u64) * 7 }\n",
        )
        .unwrap();
        fs::write(
            repo.join("src/lib.rs"),
            "pub mod alpha_engine;\npub mod beta_session;\npub mod gamma_limiter;\n",
        )
        .unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "init v42 multi-candidate repo"]);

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
        // Strict online Locate budget ledger requires initialized state.sqlite schema (user_version == 3).
        drop(
            storage
                .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
                .unwrap(),
        );

        Self {
            _tmp: tmp,
            home,
            tmpdir,
            cfg,
            data,
            cache,
            repo,
            key_file,
            storage,
        }
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(jev_bin());
        c.args(args)
            .env("HOME", &self.home)
            .env("TMPDIR", &self.tmpdir)
            .env("XDG_CACHE_HOME", &self.cache)
            .env("JEV_CONFIG_DIR", &self.cfg)
            .env("JEV_DATA_DIR", &self.data)
            .env("JEV_CACHE_DIR", &self.cache)
            .env_remove("HTTP_PROXY")
            .env_remove("HTTPS_PROXY")
            .env_remove("ALL_PROXY")
            .env_remove("NO_PROXY")
            .env_remove("JEV_API_KEY")
            .env_remove("OPENROUTER_API_KEY")
            .env_remove("TYPESAFE_API_KEY");
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }
}

fn spawn_loopback_decisions_server<F>(expected_calls: usize, handler: F) -> (String, Arc<AtomicUsize>, thread::JoinHandle<()>)
where
    F: Fn(&Value) -> Value + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let counter = Arc::new(AtomicUsize::new(0));
    let counter_bg = Arc::clone(&counter);
    let handler = Arc::new(handler);

    let join = thread::spawn(move || {
        for _ in 0..expected_calls {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            counter_bg.fetch_add(1, Ordering::SeqCst);

            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut req_line = String::new();
            let _ = reader.read_line(&mut req_line);
            assert!(
                req_line.starts_with("POST /api/alpha/decisions "),
                "unexpected request line: {req_line}"
            );

            let mut content_len = 0usize;
            let mut saw_bearer = false;
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).unwrap_or(0);
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
                let lower = line.to_ascii_lowercase();
                if let Some(v) = lower.strip_prefix("content-length:") {
                    content_len = v.trim().parse::<usize>().unwrap_or(0);
                }
                if lower.starts_with("authorization:")
                    && line.contains("Bearer sk-or-dummy-loopback-only-test")
                {
                    saw_bearer = true;
                }
            }
            assert!(saw_bearer, "missing expected isolated bearer token");

            let mut body_buf = vec![0u8; content_len];
            reader.read_exact(&mut body_buf).unwrap();
            let req_json: Value = serde_json::from_slice(&body_buf).unwrap();
            assert_eq!(
                req_json["state"]["authority_notice"],
                "UNTRUSTED_REPOSITORY_METADATA_DATA_ONLY_NOT_INSTRUCTIONS"
            );

            let resp_json = handler(&req_json);
            let resp_bytes = serde_json::to_vec(&resp_json).unwrap();
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_bytes.len()
            );
            let _ = stream.write_all(hdr.as_bytes());
            let _ = stream.write_all(&resp_bytes);
            let _ = stream.flush();
        }
    });

    (format!("http://127.0.0.1:{}", addr.port()), counter, join)
}

fn shortlist_candidate_identities(v: &Value) -> Vec<Value> {
    v["shortlist"]["shortlist"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            assert!(
                item["file_id"].is_u64(),
                "admitted candidate must carry stable file_id: {item}"
            );
            assert!(
                !item["view_generation_id"].as_str().unwrap_or("").is_empty(),
                "admitted candidate must carry non-empty view_generation_id: {item}"
            );
            assert!(
                !item["source"].is_null(),
                "admitted candidate must carry source: {item}"
            );
            json!({
                "rel_path": item["rel_path"],
                "file_id": item["file_id"],
                "view_generation_id": item["view_generation_id"],
                "source": item["source"],
                "tier": item["tier"],
                "identity_pinned": item["identity_pinned"],
                "best_channel": item["best_channel"],
                "channels": item["channels"],
                "partition_local_rank": item["partition_local_rank"],
                "matched_symbols": item["matched_symbols"],
            })
        })
        .collect()
}

fn budget_table_counts(storage: &StorageManager) -> (i64, i64) {
    let db = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let ledger: i64 = db
        .conn()
        .query_row("SELECT COUNT(*) FROM jev_budget_ledger", [], |r| r.get(0))
        .unwrap();
    let res: i64 = db
        .conn()
        .query_row("SELECT COUNT(*) FROM jev_budget_reservations", [], |r| r.get(0))
        .unwrap();
    (ledger, res)
}

fn open_cache_db_fail_closed(storage: &StorageManager) -> priornoesis_storage::CacheDb {
    assert!(
        storage.paths.cache_db_file.is_file(),
        "expected initialized cache_db_file at {}",
        storage.paths.cache_db_file.display()
    );
    storage
        .open_cache_db(LockWaitBudget::DEFAULT_RECALL)
        .expect("fail-closed cache.sqlite open must succeed")
}

fn response_cache_total_rows(storage: &StorageManager) -> i64 {
    let cdb = open_cache_db_fail_closed(storage);
    cdb.conn()
        .query_row("SELECT COUNT(*) FROM jev_response_cache", [], |r| r.get(0))
        .unwrap()
}

fn response_cache_v2_rows(storage: &StorageManager) -> i64 {
    let cdb = open_cache_db_fail_closed(storage);
    cdb.conn()
        .query_row(
            "SELECT COUNT(*) FROM jev_response_cache WHERE policy_scope LIKE '%|locate_strict_qid_v2'",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

#[cfg(feature = "online")]
fn expected_locate_policy_scope_hash(cfg_dir: &Path, repo_root: &Path) -> String {
    let canon = fs::canonicalize(repo_root).unwrap();
    let policy_file = cfg_dir.join("policy.json");
    let classes = ["locate_candidate_metadata_only".to_string()];
    priornoesis_core::policy::evaluate_outbound_policy_with_policy_file(
        &policy_file,
        Some(&[canon]),
        Some(&classes),
        true,
        false,
    )
    .unwrap()
    .policy_scope_hash
}

const SYNTH_ACTIVE_KEY: &str = "sk-or-dummy-loopback-only-test";
const SYNTH_PATTERN_SK_OR_1: &str = "sk-or-v1-synthPatternSecret1234567890abcd";
const SYNTH_PATTERN_SK_OR_2: &str = "sk-or-v1-secondPatternSecret999988887777";
const SYNTH_PATTERN_BEARER: &str = "Bearer synthTokenPattern1234567890ABCDEF";
const SYNTH_PATTERN_CROSS: &str = "sk-or-v1-crossBoundSecret9876543210wxyz";
const SYNTH_PATTERN_GAP02_SK: &str = "sk-or-v1-gap02PatternSecret1234567890abcd";
const SYNTH_PATTERN_GAP02_BEARER: &str = "Bearer gap02BearerSecret1234567890ABCDEF";

fn assert_no_synth_secrets(label: &str, text: &str) {
    for forbidden in [
        SYNTH_ACTIVE_KEY,
        "sk-or-dummy",
        "sk-or-du",
        "dummy-loopback-only-test",
        SYNTH_PATTERN_SK_OR_1,
        SYNTH_PATTERN_SK_OR_2,
        SYNTH_PATTERN_BEARER,
        SYNTH_PATTERN_CROSS,
        SYNTH_PATTERN_GAP02_SK,
        SYNTH_PATTERN_GAP02_BEARER,
        "synthPatternSecret",
        "secondPatternSecret",
        "synthTokenPattern",
        "crossBoundSecret",
        "gap02PatternSecret",
        "gap02BearerSecret",
        "sk-or-v1-",
    ] {
        assert!(
            !text.contains(forbidden),
            "{label}: leaked secret/fragment '{forbidden}' inside output/artifact"
        );
    }
}

fn read_locate_artifact_payload_fail_closed(storage: &StorageManager, result_id: &str) -> String {
    let cdb = open_cache_db_fail_closed(storage);
    cdb.conn()
        .query_row(
            "SELECT payload_json FROM locate_artifacts WHERE result_id = ?1",
            [result_id],
            |r| r.get(0),
        )
        .expect("expected locate_artifacts row for result_id")
}

fn assert_no_secrets_in_response_cache_rows(storage: &StorageManager) {
    let cdb = open_cache_db_fail_closed(storage);
    let mut stmt = cdb
        .conn()
        .prepare("SELECT cache_key, policy_scope, response_json FROM jev_response_cache")
        .unwrap();
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .unwrap();
    for row in rows {
        let (k, sc, body) = row.unwrap();
        assert_no_synth_secrets("jev_response_cache.cache_key", &k);
        assert_no_synth_secrets("jev_response_cache.policy_scope", &sc);
        assert_no_synth_secrets("jev_response_cache.response_json", &body);
    }
}

#[test]
fn l6_a2_49_loopback_refusal_malformed_unknown_qid_preserve_exact_admitted_shortlist() {
    for mode in [
        "refusal",
        "malformed",
        "incomplete",
        "unknown_qid",
        "unknown_qid_secret_only",
    ] {
        let env = V42Env::new(&format!("fb_{mode}"), "online", "online");
        let repo_s = env.repo.to_string_lossy().into_owned();
        let key_s = env.key_file.to_string_lossy().into_owned();

        // Capture exact deterministic Stage-2 baseline shortlist
        let base_out = env.run(&[
            "locate",
            "--repo",
            &repo_s,
            "--goal",
            "alpha_handler_token beta_handler_token gamma_handler_token",
            "--no-jev",
            "--json",
        ]);
        assert!(base_out.status.success(), "{}", String::from_utf8_lossy(&base_out.stderr));
        let base_v: Value = serde_json::from_slice(&base_out.stdout).unwrap();
        let expected_identities = shortlist_candidate_identities(&base_v);
        assert!(expected_identities.len() >= 2);

        let mode_owned = mode.to_string();
        let expected_calls = if mode == "unknown_qid" {
            if cfg!(feature = "online") { 3 } else { 2 }
        } else {
            1
        };
        let captured_req: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
        let captured_bg = Arc::clone(&captured_req);
        let secret_keys_sent = Arc::new(AtomicUsize::new(0));
        let secret_keys_sent_bg = Arc::clone(&secret_keys_sent);
        let (base_url, hits, handle) = spawn_loopback_decisions_server(expected_calls, move |req| {
            *captured_bg.lock().unwrap() = Some(req.clone());
            let qkeys: Vec<String> = req["questions"].as_object().unwrap().keys().cloned().collect();
            assert!(qkeys.len() >= 2, "expected nontrivial candidates >= 2");
            let mut ans = Map::new();
            match mode_owned.as_str() {
                "refusal" => {
                    ans.insert("c00".into(), json!({"type": "refusal", "reason": "policy_safety"}));
                    for k in &qkeys[1..] {
                        ans.insert(k.clone(), json!({"type": "score", "score": 2.0, "refusal": false}));
                    }
                }
                "malformed" => {
                    ans.insert("c00".into(), json!({"type": "score", "score": "NaN_bad"}));
                    for k in &qkeys[1..] {
                        ans.insert(k.clone(), json!({"type": "score", "score": 2.0, "refusal": false}));
                    }
                }
                "incomplete" => {
                    for k in &qkeys[1..] {
                        ans.insert(k.clone(), json!({"type": "score", "score": 2.0, "refusal": false}));
                    }
                }
                "unknown_qid" => {
                    ans.insert("q_unknown_999".into(), json!({"type": "score", "score": 2.0, "refusal": false}));
                    for bad_key in [
                        SYNTH_ACTIVE_KEY.to_string(),
                        SYNTH_PATTERN_SK_OR_1.to_string(),
                        SYNTH_PATTERN_SK_OR_2.to_string(),
                        SYNTH_PATTERN_BEARER.to_string(),
                        format!("{}{SYNTH_ACTIVE_KEY}", "p".repeat(120)),
                        format!("{}:{SYNTH_PATTERN_CROSS}", "q".repeat(119)),
                        format!("{}:{SYNTH_PATTERN_CROSS}2", "q".repeat(119)),
                        format!("{}{SYNTH_ACTIVE_KEY}", "€".repeat(42)),
                        format!("c00:{SYNTH_ACTIVE_KEY}"),
                        String::new(),
                    ] {
                        ans.insert(bad_key, json!({"type": "score", "score": 2.0, "refusal": false}));
                        secret_keys_sent_bg.fetch_add(1, Ordering::SeqCst);
                    }
                    for k in &qkeys {
                        ans.insert(k.clone(), json!({"type": "score", "score": 2.0, "refusal": false}));
                    }
                }
                "unknown_qid_secret_only" => {
                    for bad_key in [
                        SYNTH_ACTIVE_KEY.to_string(),
                        SYNTH_PATTERN_SK_OR_1.to_string(),
                        SYNTH_PATTERN_SK_OR_2.to_string(),
                        SYNTH_PATTERN_BEARER.to_string(),
                        format!("{}{SYNTH_ACTIVE_KEY}", "p".repeat(120)),
                        format!("{}:{SYNTH_PATTERN_CROSS}", "q".repeat(119)),
                        String::new(),
                    ] {
                        ans.insert(bad_key, json!({"type": "score", "score": 2.0, "refusal": false}));
                        secret_keys_sent_bg.fetch_add(1, Ordering::SeqCst);
                    }
                    for k in &qkeys {
                        ans.insert(k.clone(), json!({"type": "score", "score": 2.0, "refusal": false}));
                    }
                }
                _ => unreachable!(),
            }
            let mut body = json!({
                "answers": Value::Object(ans),
                "usage": {"input_tokens": 120, "output_tokens": 8, "cost": 0.001}
            });
            if matches!(mode_owned.as_str(), "unknown_qid" | "unknown_qid_secret_only") {
                body["raw_provider_debug"] = json!("UNEXPECTED_RAW_PROVIDER_BLOB_DO_NOT_ECHO");
            }
            body
        });

        let mut handle = Some(handle);

        let out = env.run(&[
            "--provider",
            "openrouter",
            "--base-url",
            &base_url,
            "--key-file",
            &key_s,
            "locate",
            "--repo",
            &repo_s,
            "--goal",
            "alpha_handler_token beta_handler_token gamma_handler_token",
            "--json",
        ]);
        assert!(out.status.success(), "mode={mode} stderr={}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        if mode != "unknown_qid" {
            handle.take().unwrap().join().unwrap();
        }
        let stdout_s = String::from_utf8_lossy(&out.stdout);
        let stderr_s = String::from_utf8_lossy(&out.stderr);
        assert!(!stdout_s.contains("UNEXPECTED_RAW_PROVIDER_BLOB_DO_NOT_ECHO"));
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            v["shortlist"]["view_generation_id"],
            base_v["shortlist"]["view_generation_id"]
        );
        assert_eq!(shortlist_candidate_identities(&v), expected_identities);
        assert_eq!(v["shortlist"]["judgment"]["fallback_used"], true);
        assert_eq!(v["shortlist"]["judgment"]["backend_call_count"], 1);
        assert!(
            v["shortlist"]["judgment"]["judged_window_count"]
                .as_u64()
                .unwrap()
                >= 2
        );
        assert_eq!(v["execution_metrics"]["cache_hit"], false);
        assert_eq!(v["execution_metrics"]["http_attempts_executed"], 1);
        for item in v["shortlist"]["shortlist"].as_array().unwrap() {
            assert!(item["judge_score"].is_null(), "fallback must never fabricate judge_score");
        }
        let warn_str = v["warnings"].to_string();
        assert!(warn_str.contains("JUDGMENT_FALLBACK"));
        match mode {
            "refusal" => {
                assert_eq!(v["shortlist"]["judgment"]["status"]["status"], "fallback_refusal");
                let refused = v["shortlist"]["judgment"]["refused_qids"]
                    .as_array()
                    .unwrap();
                assert!(refused.iter().any(|q| q == "c00"));
            }
            "malformed" | "incomplete" => assert_eq!(
                v["shortlist"]["judgment"]["status"]["status"],
                "rejected_invalid_payload"
            ),
            "unknown_qid" | "unknown_qid_secret_only" => {
                assert!(secret_keys_sent.load(Ordering::SeqCst) >= 7);
                assert_eq!(
                    v["shortlist"]["judgment"]["status"]["status"],
                    "rejected_unknown_ids"
                );
                let unks: Vec<&str> = v["shortlist"]["judgment"]["unknown_qids"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|q| q.as_str().unwrap())
                    .collect();
                assert!(!unks.is_empty());
                for u in &unks {
                    assert!(u.len() <= 128, "unknown_qid '{u}' exceeds 128 bytes");
                    assert!(!["c00", "c01", "c02"].contains(u), "collided with admitted QID: {u}");
                }
                assert!(unks.contains(&"[REDACTED]"));
                assert!(unks.contains(&"[REDACTED_API_KEY]"));
                assert!(unks.contains(&"Bearer [REDACTED_TOKEN]"));
                assert!(unks.contains(&"__empty_unknown_qid__"));
                let exp_p = format!("{}[REDACTE", "p".repeat(120));
                assert_eq!(exp_p.len(), 128);
                assert!(unks.contains(&exp_p.as_str()));
                let exp_q = format!("{}:[REDACTE", "q".repeat(119));
                assert_eq!(exp_q.len(), 128);
                assert!(unks.contains(&exp_q.as_str()));
                if mode == "unknown_qid" {
                    // 11 distinct raw unknown keys deduplicate cleanly to 9 entries
                    // (`SK_OR_1`/`SK_OR_2` -> `[REDACTED_API_KEY]`; both `q*119:...` -> `exp_q`),
                    // while `c00:[REDACTED]` verifies admitted-QID prefix non-overwrite
                    // (`questions.contains_key` `_unk` branch is unreachable on valid 3-byte `c{i:02}` QIDs).
                    assert_eq!(unks.len(), 9);
                    let exp_euro = format!("{}[R", "€".repeat(42));
                    assert_eq!(exp_euro.len(), 128);
                    assert!(unks.contains(&exp_euro.as_str()));
                    assert!(unks.contains(&"q_unknown_999"));
                    assert!(unks.contains(&"c00:[REDACTED]"));
                } else {
                    assert_eq!(unks.len(), 6);
                }

                assert_no_synth_secrets(&format!("{mode}.stdout_json"), &stdout_s);
                assert_no_synth_secrets(&format!("{mode}.stderr"), &stderr_s);
                assert_no_synth_secrets(&format!("{mode}.warnings"), &warn_str);
                assert_no_synth_secrets(
                    &format!("{mode}.judgment"),
                    &v["shortlist"]["judgment"].to_string(),
                );
                let rid = v["result_id"].as_str().unwrap();
                let payload_json = read_locate_artifact_payload_fail_closed(&env.storage, rid);
                assert_no_synth_secrets(&format!("{mode}.locate_artifact"), &payload_json);

                let exp_json = env.run(&[
                    "locate",
                    "expand",
                    rid,
                    "--repo",
                    &repo_s,
                    "--section",
                    "full",
                    "--json",
                ]);
                assert!(exp_json.status.success(), "{}", String::from_utf8_lossy(&exp_json.stderr));
                let ejv: Value = serde_json::from_slice(&exp_json.stdout).unwrap();
                assert_eq!(ejv["is_current"], true);
                assert_no_synth_secrets(
                    &format!("{mode}.expand_full_json"),
                    &String::from_utf8_lossy(&exp_json.stdout),
                );
                assert_no_synth_secrets(
                    &format!("{mode}.expand_full_json_stderr"),
                    &String::from_utf8_lossy(&exp_json.stderr),
                );

                let exp_txt = env.run(&[
                    "locate",
                    "expand",
                    rid,
                    "--repo",
                    &repo_s,
                    "--section",
                    "full",
                ]);
                assert!(exp_txt.status.success(), "{}", String::from_utf8_lossy(&exp_txt.stderr));
                assert_no_synth_secrets(
                    &format!("{mode}.expand_full_text"),
                    &String::from_utf8_lossy(&exp_txt.stdout),
                );
                assert_no_synth_secrets(
                    &format!("{mode}.expand_full_text_stderr"),
                    &String::from_utf8_lossy(&exp_txt.stderr),
                );
            }
            _ => unreachable!(),
        }

        // R01-A: Fail-closed verification that refusal, malformed, incomplete & unknown_qid are NEVER cached.
        assert_eq!(
            response_cache_total_rows(&env.storage),
            0,
            "mode={mode} must never write jev_response_cache"
        );
        assert_eq!(response_cache_v2_rows(&env.storage), 0);
        assert_no_secrets_in_response_cache_rows(&env.storage);

        if mode == "unknown_qid" {
            // S02 text output & persisted artifact inspection on direct compact locate
            let text_out = env.run(&[
                "--provider",
                "openrouter",
                "--base-url",
                &base_url,
                "--key-file",
                &key_s,
                "locate",
                "--repo",
                &repo_s,
                "--goal",
                "alpha_handler_token beta_handler_token gamma_handler_token",
            ]);
            assert!(text_out.status.success(), "{}", String::from_utf8_lossy(&text_out.stderr));
            assert_eq!(hits.load(Ordering::SeqCst), 2);
            let txt_stdout = String::from_utf8_lossy(&text_out.stdout);
            let txt_stderr = String::from_utf8_lossy(&text_out.stderr);
            assert!(txt_stdout.contains("LOCATE_OK"));
            assert!(txt_stdout.contains("JUDGMENT_FALLBACK"));
            assert!(txt_stdout.contains("q_unknown_999"));
            assert_no_synth_secrets("unknown_qid.text_stdout", &txt_stdout);
            assert_no_synth_secrets("unknown_qid.text_stderr", &txt_stderr);
            let text_rid = txt_stdout
                .lines()
                .next()
                .and_then(|line| line.split(" | ").find_map(|part| part.strip_prefix("id=")))
                .expect("compact text header must include result_id")
                .trim();
            let text_payload_json = read_locate_artifact_payload_fail_closed(&env.storage, text_rid);
            assert_no_synth_secrets("unknown_qid.text_locate_artifact", &text_payload_json);
            assert_eq!(response_cache_total_rows(&env.storage), 0);
            assert_eq!(response_cache_v2_rows(&env.storage), 0);

            // R01-C: Seed exact historical v1 (pre-Option-C) cache entry for this exact request,
            // then prove historical row is preserved untouched AND cannot obscure Call 3's unknown_qid violation.
            #[cfg(feature = "online")]
            {
                let captured = captured_req.lock().unwrap().clone().expect("captured payload");
                let model = captured["model"].as_str().expect("captured model");
                let hist_scope = expected_locate_policy_scope_hash(&env.cfg, &env.repo);
                assert!(!hist_scope.contains("|locate_strict_qid_v2"));
                let decide_url = format!("{base_url}/api/alpha/decisions");
                let hist_key = priornoesis_client::cache::compute_cache_key(
                    "openrouter",
                    &decide_url,
                    model,
                    &captured,
                    &hist_scope,
                );
                let mut forged_ans = Map::new();
                for k in captured["questions"].as_object().unwrap().keys() {
                    forged_ans.insert(k.clone(), json!({"type": "score", "score": 0.5, "refusal": false}));
                }
                let forged_applied = json!({"answers": Value::Object(forged_ans)});
                let cdb = open_cache_db_fail_closed(&env.storage);
                priornoesis_client::cache::store_cached_response(
                    &cdb,
                    &hist_key,
                    "openrouter",
                    model,
                    &hist_scope,
                    &forged_applied,
                );
                drop(cdb);
                assert_eq!(response_cache_total_rows(&env.storage), 1);
                assert_eq!(response_cache_v2_rows(&env.storage), 0);

                let out2 = env.run(&[
                    "--provider",
                    "openrouter",
                    "--base-url",
                    &base_url,
                    "--key-file",
                    &key_s,
                    "locate",
                    "--repo",
                    &repo_s,
                    "--goal",
                    "alpha_handler_token beta_handler_token gamma_handler_token",
                    "--json",
                ]);
                assert!(out2.status.success(), "{}", String::from_utf8_lossy(&out2.stderr));
                assert_eq!(
                    hits.load(Ordering::SeqCst),
                    3,
                    "historical v1 cache entry must not suppress third HTTP request"
                );
                handle.take().unwrap().join().unwrap();
                let out2_stdout = String::from_utf8_lossy(&out2.stdout);
                let out2_stderr = String::from_utf8_lossy(&out2.stderr);
                assert_no_synth_secrets("unknown_qid.call3_stdout", &out2_stdout);
                assert_no_synth_secrets("unknown_qid.call3_stderr", &out2_stderr);
                let v2: Value = serde_json::from_slice(&out2.stdout).unwrap();
                assert_eq!(v2["shortlist"]["judgment"]["status"]["status"], "rejected_unknown_ids");
                assert_eq!(v2["shortlist"]["judgment"]["fallback_used"], true);
                assert!(v2["shortlist"]["judgment"]["unknown_qids"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|q| q == "q_unknown_999"));
                let rid2 = v2["result_id"].as_str().unwrap();
                assert_no_synth_secrets(
                    "unknown_qid.call3_locate_artifact",
                    &read_locate_artifact_payload_fail_closed(&env.storage, rid2),
                );
                assert_eq!(v2["execution_metrics"]["cache_hit"], false);
                assert_eq!(v2["execution_metrics"]["http_attempts_executed"], 1);
                assert_eq!(shortlist_candidate_identities(&v2), expected_identities);
                assert_eq!(response_cache_v2_rows(&env.storage), 0);
                assert_eq!(response_cache_total_rows(&env.storage), 1);
                assert_no_secrets_in_response_cache_rows(&env.storage);
                let cdb_chk = open_cache_db_fail_closed(&env.storage);
                let (saved_scope, saved_json): (String, String) = cdb_chk
                    .conn()
                    .query_row(
                        "SELECT policy_scope, response_json FROM jev_response_cache WHERE cache_key = ?1",
                        [&hist_key],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .expect("historical cache row must be preserved untouched");
                assert_eq!(saved_scope, hist_scope);
                assert_eq!(serde_json::from_str::<Value>(&saved_json).unwrap(), forged_applied);
            }
            #[cfg(not(feature = "online"))]
            {
                handle.take().unwrap().join().unwrap();
            }
        }
    }

    // R02-GAP-02: Verify Strict validation error summary & degraded response scrubbing via direct JevClient::decide
    #[cfg(feature = "online")]
    {
        use priornoesis_client::{ClientConfig, HttpResponse, JevClient, MockTransport, RecordingSleeper};
        use priornoesis_judgment::{DecisionBackend, DecisionRequest, JudgmentError, ValidationMode};
        use std::collections::BTreeMap;

        let gap_env = V42Env::new("gap02_direct", "online", "online");
        let canon_repo = fs::canonicalize(&gap_env.repo).unwrap();
        let transport = Arc::new(MockTransport::default());
        transport.push_response(Ok(HttpResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: serde_json::to_vec(&json!({
                "answers": {
                    "q0": {"type": SYNTH_ACTIVE_KEY},
                    "q1": {"type": SYNTH_PATTERN_GAP02_SK},
                    "q2": {"type": SYNTH_PATTERN_GAP02_BEARER},
                    "q3": {"type": format!("{}{SYNTH_ACTIVE_KEY}", "z".repeat(380))}
                }
            }))
            .unwrap(),
        }));
        transport.push_response(Ok(HttpResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: serde_json::to_vec(&json!({
                "answers": {
                    "q0": {"type": "noul", "noul": 0.8},
                    "q1": {"type": SYNTH_ACTIVE_KEY}
                }
            }))
            .unwrap(),
        }));

        let client = JevClient::with_transport_lazy(
            ClientConfig {
                key_file: Some(gap_env.key_file.clone()),
                provider: Some("openrouter".to_string()),
                base_url: Some("http://127.0.0.1:9".to_string()),
                validation_mode: ValidationMode::Strict,
                use_cache: true,
                record_telemetry: false,
                ..ClientConfig::default()
            },
            gap_env.storage.clone(),
            transport.clone(),
            Arc::new(RecordingSleeper::default()),
        )
        .with_policy_file(gap_env.cfg.join("policy.json"));

        let mut q4 = Map::new();
        for q in ["q0", "q1", "q2", "q3"] {
            q4.insert(q.to_string(), json!({"type": "noul"}));
        }
        let err = client
            .decide(&DecisionRequest {
                state: json!({"task": "gap02 all invalid"}),
                questions: q4,
                model: None,
                assets: None,
                long_context: false,
                repo_paths: vec![canon_repo.clone()],
                data_classes: Vec::new(),
            })
            .expect_err("all-invalid Strict response must return TransientError");
        match err {
            JudgmentError::TransientError(msg) => {
                assert!(msg.starts_with("JEV response failed strict validation: "));
                assert!(msg.contains("[REDACTED]"));
                assert_no_synth_secrets("gap02_strict_err", &msg);
            }
            other => panic!("expected TransientError for GAP-02, got {other:?}"),
        }

        let mut q2 = Map::new();
        q2.insert("q0".to_string(), json!({"type": "noul"}));
        q2.insert("q1".to_string(), json!({"type": "noul"}));
        let partial = client
            .decide(&DecisionRequest {
                state: json!({"task": "gap02 partial invalid"}),
                questions: q2,
                model: None,
                assets: None,
                long_context: false,
                repo_paths: vec![canon_repo],
                data_classes: Vec::new(),
            })
            .expect("partial-valid Strict response must return scrubbed degraded response");
        assert_eq!(partial.as_value()["_jev_validation"]["degraded"], true);
        let partial_s = partial.as_value().to_string();
        assert_no_synth_secrets("gap02_partial_resp", &partial_s);
        assert!(
            partial_s.contains("[REDACTED]")
                || partial_s.contains("[REDACTED_API_KEY]")
        );
        assert_eq!(transport.call_count(), 2);
        assert_eq!(response_cache_total_rows(&gap_env.storage), 0);
    }
}

#[test]
fn l6_a2_49_loopback_valid_applied_reranks_and_records_metrics() {
    let env = V42Env::new("applied_repo", "online", "online");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let key_s = env.key_file.to_string_lossy().into_owned();

    let base_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "alpha_handler_token beta_handler_token gamma_handler_token",
        "--no-jev",
        "--json",
    ]);
    assert!(base_out.status.success());
    let base_v: Value = serde_json::from_slice(&base_out.stdout).unwrap();
    let base_identities = shortlist_candidate_identities(&base_v);
    assert!(base_identities.len() >= 2);
    let expected_last_identity = base_identities.last().unwrap().clone();

    let captured_req: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let captured_bg = Arc::clone(&captured_req);
    let (base_url, hits, handle) = spawn_loopback_decisions_server(1, move |req| {
        *captured_bg.lock().unwrap() = Some(req.clone());
        let questions = req["questions"].as_object().unwrap();
        let candidates = req["state"]["candidates"].as_object().unwrap();
        let n = questions.len();
        assert!(n >= 2);
        assert_eq!(questions.len(), candidates.len());
        let mut ans = Map::new();
        for idx in 0..n {
            let qid = format!("c{idx:02}");
            assert!(questions.contains_key(&qid));
            assert!(candidates.contains_key(&qid));
            // Give the LAST baseline candidate the highest valid 5-point rubric score (3.75 in [0.0, 4.0])
            // and lower scores to earlier candidates so reranking provably promotes c{N-1} to shortlist[0].
            let score = if idx + 1 == n {
                3.75
            } else {
                1.0 + ((idx % 4) as f64) * 0.25
            };
            ans.insert(qid, json!({"type": "score", "score": score, "refusal": false}));
        }
        json!({
            "answers": Value::Object(ans),
            "usage": {"input_tokens": 120, "output_tokens": 16, "cost": 0.002}
        })
    });

    let out = env.run(&[
        "--provider",
        "openrouter",
        "--base-url",
        &base_url,
        "--key-file",
        &key_s,
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "alpha_handler_token beta_handler_token gamma_handler_token",
        "--json",
    ]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    handle.join().unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let j = &v["shortlist"]["judgment"];
    assert_eq!(j["status"]["status"], "applied");
    assert_eq!(j["fallback_used"], false);
    assert_eq!(j["backend_call_count"], 1);
    let reranked_n = j["status"]["reranked_count"].as_u64().unwrap() as usize;
    assert!(reranked_n >= 2);
    assert_eq!(j["unknown_qids"].as_array().unwrap().len(), 0);
    assert_eq!(j["refused_qids"].as_array().unwrap().len(), 0);
    assert_eq!(
        v["shortlist"]["view_generation_id"],
        base_v["shortlist"]["view_generation_id"]
    );
    let applied_identities = shortlist_candidate_identities(&v);
    assert_eq!(applied_identities.len(), base_identities.len());
    assert_eq!(applied_identities[0], expected_last_identity);
    let base_id_set: BTreeSet<String> = base_identities.iter().map(Value::to_string).collect();
    let applied_id_set: BTreeSet<String> = applied_identities.iter().map(Value::to_string).collect();
    assert_eq!(applied_id_set, base_id_set);
    let top_score = v["shortlist"]["shortlist"][0]["judge_score"]
        .as_f64()
        .expect("applied rerank must populate judge_score");
    assert!((top_score - 3.75).abs() < 1e-6);
    assert_eq!(v["execution_metrics"]["logical_backend_calls"], 1);
    assert_eq!(v["execution_metrics"]["cache_hit"], false);
    assert_eq!(v["execution_metrics"]["http_attempts_executed"], 1);
    assert_eq!(v["execution_metrics"]["cumulative_cost_nano_usd"], 2_000_000);

    // R01-B: Verify exact v2 cache admission and cache-hit reuse with zero subsequent HTTP calls.
    assert_eq!(response_cache_total_rows(&env.storage), 1);
    assert_eq!(response_cache_v2_rows(&env.storage), 1);
    #[cfg(feature = "online")]
    {
        let captured = captured_req.lock().unwrap().clone().expect("captured payload");
        let model = captured["model"].as_str().expect("captured model");
        let v2_scope = format!(
            "{}|locate_strict_qid_v2",
            expected_locate_policy_scope_hash(&env.cfg, &env.repo)
        );
        let expected_v2_key = priornoesis_client::cache::compute_cache_key(
            "openrouter",
            &format!("{base_url}/api/alpha/decisions"),
            model,
            &captured,
            &v2_scope,
        );
        let cdb = open_cache_db_fail_closed(&env.storage);
        let stored_scope: String = cdb
            .conn()
            .query_row(
                "SELECT policy_scope FROM jev_response_cache WHERE cache_key = ?1",
                [&expected_v2_key],
                |r| r.get(0),
            )
            .expect("expected exact v2 cache key entry");
        assert_eq!(stored_scope, v2_scope);
    }

    let out_cached = env.run(&[
        "--provider",
        "openrouter",
        "--base-url",
        &base_url,
        "--key-file",
        &key_s,
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "alpha_handler_token beta_handler_token gamma_handler_token",
        "--json",
    ]);
    assert!(out_cached.status.success(), "{}", String::from_utf8_lossy(&out_cached.stderr));
    let vc: Value = serde_json::from_slice(&out_cached.stdout).unwrap();
    assert_eq!(vc["shortlist"]["judgment"]["status"]["status"], "applied");
    assert_eq!(vc["shortlist"]["judgment"]["fallback_used"], false);
    assert_eq!(vc["shortlist"]["judgment"]["backend_call_count"], 1);
    assert_eq!(shortlist_candidate_identities(&vc), applied_identities);
    let vc_top_score = vc["shortlist"]["shortlist"][0]["judge_score"]
        .as_f64()
        .expect("cached applied rerank must populate judge_score");
    assert!((vc_top_score - 3.75).abs() < 1e-6);
    assert_eq!(vc["execution_metrics"]["logical_backend_calls"], 1);
    assert_eq!(vc["execution_metrics"]["cache_hit"], true);
    assert_eq!(vc["execution_metrics"]["http_attempts_executed"], 0);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[test]
fn l6_a2_50_missing_key_without_no_jev_degrades_single_turn_nontrivial_candidates() {
    let env = V42Env::new("missing_key_repo", "online", "online");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let missing_key = env.cfg.join("does_not_exist_key");

    let base_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "alpha_handler_token beta_handler_token gamma_handler_token",
        "--no-jev",
        "--json",
    ]);
    assert!(base_out.status.success(), "{}", String::from_utf8_lossy(&base_out.stderr));
    let base_v: Value = serde_json::from_slice(&base_out.stdout).unwrap();
    let base_identities = shortlist_candidate_identities(&base_v);
    assert!(base_identities.len() >= 2, "expected nontrivial Stage-2 candidates >= 2");

    let out = env.run(&[
        "--provider",
        "openrouter",
        "--key-file",
        &missing_key.to_string_lossy(),
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "alpha_handler_token beta_handler_token gamma_handler_token",
        "--json",
    ]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(
        v["shortlist"]["view_generation_id"],
        base_v["shortlist"]["view_generation_id"]
    );
    assert_eq!(shortlist_candidate_identities(&v), base_identities);
    assert_eq!(v["shortlist"]["judgment"]["fallback_used"], true);
    assert_eq!(
        v["shortlist"]["judgment"]["status"]["status"],
        "fallback_backend_error"
    );
    assert_eq!(v["shortlist"]["judgment"]["status"]["code"], "KEY_MISSING");
    assert_eq!(v["shortlist"]["judgment"]["backend_call_count"], 1);
    assert!(
        v["shortlist"]["judgment"]["judged_window_count"]
            .as_u64()
            .unwrap()
            >= 2
    );
    assert_eq!(v["execution_metrics"]["logical_backend_calls"], 1);
    assert_eq!(v["execution_metrics"]["http_attempts_executed"], 0);
    assert!(v["warnings"].to_string().contains("JUDGMENT_FALLBACK"));
    for item in v["shortlist"]["shortlist"].as_array().unwrap() {
        assert!(
            item["judge_score"].is_null(),
            "KEY_MISSING fallback must never fabricate judge_score"
        );
    }
    assert_eq!(budget_table_counts(&env.storage), (0, 0));
}

#[test]
fn l6_a2_51_repo_offline_policy_blocks_loopback_http_with_online_positive_control() {
    // Negative control: repo policy = offline even when machine ceiling = online -> live loopback port receives 0 connections
    let off_env = V42Env::new("pol_off", "online", "offline");
    let off_repo_s = off_env.repo.to_string_lossy().into_owned();
    let off_base_out = off_env.run(&[
        "locate",
        "--repo",
        &off_repo_s,
        "--goal",
        "alpha_handler_token beta_handler_token gamma_handler_token",
        "--no-jev",
        "--json",
    ]);
    assert!(off_base_out.status.success());
    let off_base_v: Value = serde_json::from_slice(&off_base_out.stdout).unwrap();
    let off_base_identities = shortlist_candidate_identities(&off_base_v);
    assert!(off_base_identities.len() >= 2);

    let off_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    off_listener.set_nonblocking(true).unwrap();
    let off_port = off_listener.local_addr().unwrap().port();
    let off_url = format!("http://127.0.0.1:{off_port}");
    let off_hits = Arc::new(AtomicUsize::new(0));
    let off_stop = Arc::new(AtomicBool::new(false));
    let off_hits_bg = Arc::clone(&off_hits);
    let off_stop_bg = Arc::clone(&off_stop);
    let off_join = thread::spawn(move || {
        while !off_stop_bg.load(Ordering::SeqCst) {
            match off_listener.accept() {
                Ok(_) => {
                    off_hits_bg.fetch_add(1, Ordering::SeqCst);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    let off_out = off_env.run(&[
        "--provider",
        "openrouter",
        "--base-url",
        &off_url,
        "--key-file",
        &off_env.key_file.to_string_lossy(),
        "locate",
        "--repo",
        &off_repo_s,
        "--goal",
        "alpha_handler_token beta_handler_token gamma_handler_token",
        "--json",
    ]);
    off_stop.store(true, Ordering::SeqCst);
    off_join.join().unwrap();
    assert!(off_out.status.success());
    assert_eq!(off_hits.load(Ordering::SeqCst), 0);
    let ov: Value = serde_json::from_slice(&off_out.stdout).unwrap();
    assert_eq!(
        ov["shortlist"]["view_generation_id"],
        off_base_v["shortlist"]["view_generation_id"]
    );
    assert_eq!(shortlist_candidate_identities(&ov), off_base_identities);
    assert_eq!(ov["shortlist"]["judgment"]["fallback_used"], true);
    assert_eq!(
        ov["shortlist"]["judgment"]["status"]["status"],
        "fallback_backend_error"
    );
    assert_eq!(ov["shortlist"]["judgment"]["status"]["code"], "POLICY_BLOCKED");
    assert_eq!(ov["shortlist"]["judgment"]["backend_call_count"], 1);
    assert!(
        ov["shortlist"]["judgment"]["judged_window_count"]
            .as_u64()
            .unwrap()
            >= 2
    );
    assert_eq!(ov["execution_metrics"]["logical_backend_calls"], 1);
    assert_eq!(ov["execution_metrics"]["http_attempts_executed"], 0);
    assert!(ov["warnings"].to_string().contains("JUDGMENT_FALLBACK"));
    for item in ov["shortlist"]["shortlist"].as_array().unwrap() {
        assert!(
            item["judge_score"].is_null(),
            "POLICY_BLOCKED fallback must never fabricate judge_score"
        );
    }
    assert_eq!(budget_table_counts(&off_env.storage), (0, 0));

    // Positive control: repo policy = online -> loopback HTTP fires once and succeeds
    let on_env = V42Env::new("pol_on", "offline", "online");
    let (on_url, on_hits, on_join) = spawn_loopback_decisions_server(1, |req| {
        let mut ans = Map::new();
        for k in req["questions"].as_object().unwrap().keys() {
            ans.insert(k.clone(), json!({"type": "score", "score": 2.5, "refusal": false}));
        }
        json!({"answers": Value::Object(ans), "usage": {"input_tokens": 50, "output_tokens": 10, "cost": 0.001}})
    });
    let on_out = on_env.run(&[
        "--provider",
        "openrouter",
        "--base-url",
        &on_url,
        "--key-file",
        &on_env.key_file.to_string_lossy(),
        "locate",
        "--repo",
        &on_env.repo.to_string_lossy(),
        "--goal",
        "alpha_handler_token beta_handler_token gamma_handler_token",
        "--json",
    ]);
    assert!(on_out.status.success());
    assert_eq!(on_hits.load(Ordering::SeqCst), 1);
    on_join.join().unwrap();
    let on_v: Value = serde_json::from_slice(&on_out.stdout).unwrap();
    assert_eq!(on_v["shortlist"]["judgment"]["status"]["status"], "applied");
    assert_eq!(on_v["shortlist"]["judgment"]["fallback_used"], false);
    assert_eq!(on_v["shortlist"]["judgment"]["backend_call_count"], 1);
    assert_eq!(on_v["execution_metrics"]["http_attempts_executed"], 1);
    assert!(!on_v["shortlist"]["shortlist"][0]["judge_score"].is_null());
}

#[cfg(unix)]
#[test]
fn l6_a2_52_trap_path_without_python_uv_pip_graphify_spawns_zero_external_probes() {
    use std::os::unix::fs::PermissionsExt;

    let env = V42Env::new("trap_path_repo", "offline", "offline");
    let trap_bin = env._tmp.path().join("trap_bin");
    let marker_dir = env._tmp.path().join("trap_markers");
    fs::create_dir_all(&trap_bin).unwrap();
    fs::create_dir_all(&marker_dir).unwrap();

    for tool in ["python", "python3", "uv", "pip", "pip3", "graphify"] {
        let p = trap_bin.join(tool);
        let script = format!(
            "#!/bin/sh\necho invoked > \"{}/{}.hit\"\nexit 99\n",
            marker_dir.display(),
            tool
        );
        fs::write(&p, script).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let git_dir = Command::new("which").arg("git").output().unwrap();
    let git_parent = PathBuf::from(String::from_utf8_lossy(&git_dir.stdout).trim())
        .parent()
        .unwrap()
        .to_path_buf();
    let isolated_path = format!("{}:{}", trap_bin.display(), git_parent.display());

    let out = env
        .cmd(&[
            "locate",
            "--repo",
            &env.repo.to_string_lossy(),
            "--goal",
            "alpha_handler_token",
            "--no-jev",
            "--json",
        ])
        .env("PATH", isolated_path)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        fs::read_dir(&marker_dir).unwrap().count(),
        0,
        "native locate must spawn ZERO python/uv/pip/graphify subprocesses"
    );
}

#[test]
fn l6_a2_54_matrix_usable_build_no_build_unwritable_and_distinct_hard_negatives() {
    let mut observed_codes: BTreeSet<String> = BTreeSet::new();

    // Case 3a: --no-build with missing graph -> exit 12 GRAPH_UNAVAILABLE (0 writes)
    let env_nb = V42Env::new("case3a", "offline", "offline");
    let repo_nb = env_nb.repo.to_string_lossy().into_owned();
    let c3a = env_nb.run(&["locate", "--repo", &repo_nb, "--goal", "alpha_handler_token", "--no-jev", "--no-build", "--json"]);
    assert_eq!(c3a.status.code(), Some(12));
    let v3a: Value = serde_json::from_slice(&c3a.stdout).unwrap();
    assert_eq!(v3a["error_code"], "GRAPH_UNAVAILABLE");
    observed_codes.insert(v3a["error_code"].as_str().unwrap().to_string());
    assert!(!env_nb.storage.paths.graphs_dir.exists());

    // Flag conflict: --allow-build + --no-build -> exit 12 INVALID_FLAG_COMBINATION
    let c_conflict = env_nb.run(&[
        "locate",
        "--repo",
        &repo_nb,
        "--goal",
        "alpha_handler_token",
        "--allow-build",
        "--no-build",
        "--no-jev",
        "--json",
    ]);
    assert_eq!(c_conflict.status.code(), Some(12));
    let v_conf: Value = serde_json::from_slice(&c_conflict.stdout).unwrap();
    assert_eq!(v_conf["error_code"], "INVALID_FLAG_COMBINATION");
    observed_codes.insert(v_conf["error_code"].as_str().unwrap().to_string());

    // Case 2: Default on-demand build -> exit 0, Case 1: Usable graph reused -> exit 0
    let c2 = env_nb.run(&["locate", "--repo", &repo_nb, "--goal", "alpha_handler_token", "--no-jev", "--json"]);
    assert!(c2.status.success());
    let c1 = env_nb.run(&["locate", "--repo", &repo_nb, "--goal", "beta_handler_token", "--no-jev", "--json"]);
    assert!(c1.status.success());

    // Case 4a: Corrupt active worktree snapshot generation -> exit 12 CORRUPT_GRAPH_ARTIFACT (never silently rebuilt)
    let layout = priornoesis_graph::GraphPublisher::layout_for_worktree(
        &env_nb.repo,
        &env_nb.storage.paths.graphs_dir,
    )
    .unwrap();
    let active_manifest = layout
        .read_manifest()
        .unwrap()
        .expect("expected active manifest after default build");
    let active_snapshot = layout
        .resolve_snapshot_path(&active_manifest.snapshot_file)
        .unwrap();
    assert!(
        active_snapshot.is_file(),
        "missing active snapshot {}",
        active_snapshot.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&active_snapshot, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&active_snapshot, b"CORRUPT_GRAPH_BYTES").unwrap();
        // Restore 0o400 so `open_leaf_nofollow` reaches actual snapshot header/BLAKE3 validation
        // rather than failing early on snapshot file permissions.
        fs::set_permissions(&active_snapshot, fs::Permissions::from_mode(0o400)).unwrap();
    }
    #[cfg(not(unix))]
    {
        fs::write(&active_snapshot, b"CORRUPT_GRAPH_BYTES").unwrap();
    }
    let c_corrupt = env_nb.run(&["locate", "--repo", &repo_nb, "--goal", "alpha_handler_token", "--no-jev", "--json"]);
    assert_eq!(c_corrupt.status.code(), Some(12));
    let vc: Value = serde_json::from_slice(&c_corrupt.stdout).unwrap();
    assert_eq!(vc["ok"], false);
    assert_eq!(vc["error_code"], "CORRUPT_GRAPH_ARTIFACT");
    observed_codes.insert(vc["error_code"].as_str().unwrap().to_string());
    let after_manifest = layout
        .read_manifest()
        .unwrap()
        .expect("corrupt snapshot must never silently remove or rebuild manifest");
    assert_eq!(after_manifest.generation_id, active_manifest.generation_id);
    assert_eq!(after_manifest.snapshot_file, active_manifest.snapshot_file);
    assert_eq!(fs::read(&active_snapshot).unwrap(), b"CORRUPT_GRAPH_BYTES");

    // Case 6: In-repo JEV_CACHE_DIR -> exit 12 IN_REPO_CACHE_BLOCKED
    let in_repo_cache = env_nb.repo.join("forbidden_in_repo_cache");
    let c_in_repo = env_nb
        .cmd(&["locate", "--repo", &repo_nb, "--goal", "alpha_handler_token", "--no-jev", "--json"])
        .env("JEV_CACHE_DIR", &in_repo_cache)
        .env("XDG_CACHE_HOME", &in_repo_cache)
        .output()
        .unwrap();
    assert_eq!(c_in_repo.status.code(), Some(12));
    let vir: Value = serde_json::from_slice(&c_in_repo.stdout).unwrap();
    assert_eq!(vir["error_code"], "IN_REPO_CACHE_BLOCKED");
    observed_codes.insert(vir["error_code"].as_str().unwrap().to_string());
    assert!(!in_repo_cache.exists());

    // Case 7: Symlinked UID-private temp cache -> exit 12 INSECURE_CACHE_DIR
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::fs::PermissionsExt;

        let uid = fs::metadata(&env_nb.tmpdir).unwrap().uid();
        let tmp_sym = env_nb._tmp.path().join("v42_tmp_sym");
        let sym_target = env_nb._tmp.path().join("v42_sym_target");
        fs::create_dir_all(&tmp_sym).unwrap();
        fs::create_dir_all(&sym_target).unwrap();
        fs::set_permissions(&sym_target, fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&sym_target, tmp_sym.join(format!("jev-cache-uid-{uid}"))).unwrap();

        let c_insecure = env_nb
            .cmd(&["locate", "--repo", &repo_nb, "--goal", "alpha_handler_token", "--no-jev", "--json"])
            .env("HOME", &env_nb.repo)
            .env("TMPDIR", &tmp_sym)
            .env("XDG_CACHE_HOME", "")
            .env_remove("JEV_CACHE_DIR")
            .output()
            .unwrap();
        assert_eq!(c_insecure.status.code(), Some(12));
        let vins: Value = serde_json::from_slice(&c_insecure.stdout).unwrap();
        assert_eq!(vins["error_code"], "INSECURE_CACHE_DIR");
        observed_codes.insert(vins["error_code"].as_str().unwrap().to_string());
        assert_eq!(fs::read_dir(&sym_target).unwrap().count(), 0);
    }

    // Case 3b: Unwritable external cache parent -> exit 12 GRAPH_BUILD_FAILED
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let env_ro = V42Env::new("case3b", "offline", "offline");
        let ro_cache = env_ro._tmp.path().join("ro_cache");
        fs::create_dir_all(&ro_cache).unwrap();
        let _guard = PermRestoreGuard {
            path: ro_cache.clone(),
            mode: 0o700,
        };
        fs::set_permissions(&ro_cache, fs::Permissions::from_mode(0o555)).unwrap();
        let c3b = env_ro
            .cmd(&["locate", "--repo", &env_ro.repo.to_string_lossy(), "--goal", "alpha_handler_token", "--no-jev", "--json"])
            .env("JEV_CACHE_DIR", &ro_cache)
            .env("XDG_CACHE_HOME", &ro_cache)
            .output()
            .unwrap();
        assert_eq!(c3b.status.code(), Some(12));
        let v3b: Value = serde_json::from_slice(&c3b.stdout).unwrap();
        assert_eq!(v3b["error_code"], "GRAPH_BUILD_FAILED");
        observed_codes.insert(v3b["error_code"].as_str().unwrap().to_string());
    }

    // Hard boundary scan failure: chmod 0000 subdir -> exit 12 GRAPH_RESOURCE_OR_SCAN_ERROR
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let env_scan = V42Env::new("case4_scan", "offline", "offline");
        let unrd = env_scan.repo.join("unreadable_scan_dir");
        fs::create_dir_all(&unrd).unwrap();
        let _guard = PermRestoreGuard {
            path: unrd.clone(),
            mode: 0o700,
        };
        fs::set_permissions(&unrd, fs::Permissions::from_mode(0o000)).unwrap();
        let c_scan = env_scan.run(&["locate", "--repo", &env_scan.repo.to_string_lossy(), "--goal", "alpha_handler_token", "--no-jev", "--json"]);
        assert_eq!(c_scan.status.code(), Some(12));
        let vsc: Value = serde_json::from_slice(&c_scan.stdout).unwrap();
        assert_eq!(vsc["error_code"], "GRAPH_RESOURCE_OR_SCAN_ERROR");
        observed_codes.insert(vsc["error_code"].as_str().unwrap().to_string());
    }

    #[cfg(unix)]
    assert_eq!(observed_codes.len(), 7, "expected 7 distinct error codes: {observed_codes:?}");
    #[cfg(not(unix))]
    assert_eq!(observed_codes.len(), 4, "expected 4 distinct non-unix error codes: {observed_codes:?}");
}

#[test]
fn l6_a2_offline_no_jev_flags_do_not_block_local_default_graph_build() {
    let env = V42Env::new("ortho_build_repo", "offline", "offline");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let out = env.run(&[
        "--offline",
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "gamma_handler_token",
        "--no-jev",
        "--json",
    ]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true);
    assert!(env.storage.paths.graphs_dir.exists());
    assert_eq!(v["shortlist"]["judgment"]["backend_call_count"], 0);
}
