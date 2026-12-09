use priornoesis_core::git::resolve_store_context;
use priornoesis_core::{DeliveryScope, Platform};
use priornoesis_memory::{upsert_memory_shard, ShardKind, ShardScope, UpsertRequest};
use priornoesis_storage::{LockWaitBudget, StorageManager, StoragePaths};
use rusqlite::params;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

fn jev_bin() -> &'static str {
    env!("CARGO_BIN_EXE_priornoesis")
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

struct BriefTestEnv {
    _tmp: TempDir,
    home: PathBuf,
    tmpdir: PathBuf,
    cfg: PathBuf,
    data: PathBuf,
    cache: PathBuf,
    repo: PathBuf,
    storage: StorageManager,
}

impl BriefTestEnv {
    fn new(name: &str) -> Self {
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
        fs::create_dir_all(repo.join("tests")).unwrap();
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
                "default_unconfigured_repo": "offline",
                "network_ceiling": "offline",
                "allow_repo_exceptions": false
            })
            .to_string(),
        )
        .unwrap();

        run_git(&repo, &["init", "-b", "main"]);
        run_git(&repo, &["config", "user.email", "lb02@jev.local"]);
        run_git(&repo, &["config", "user.name", "JEV LB02"]);

        fs::write(
            repo.join("src/retry_policy.rs"),
            "/// Backoff calculation helper.\npub fn retry_backoff(attempt: u32) -> u64 { 1u64 << attempt.min(4) }\n",
        )
        .unwrap();
        fs::write(
            repo.join("src/cache_store.rs"),
            "use crate::retry_policy::retry_backoff;\npub fn warm_slot(a: u32) -> u64 { retry_backoff(a) }\n",
        )
        .unwrap();
        fs::write(
            repo.join("src/doc_probe.py"),
            "def documented_probe():\n    \"\"\"brief_doc_probe_token handles docstring lookup.\"\"\"\n    return 42\n",
        )
        .unwrap();
        fs::write(
            repo.join("src/lib.rs"),
            "pub mod retry_policy;\npub mod cache_store;\n",
        )
        .unwrap();
        fs::write(
            repo.join("tests/retry_test.rs"),
            "use crate::retry_policy::retry_backoff;\npub fn test_retry_backoff() { let _ = retry_backoff(2); }\n",
        )
        .unwrap();

        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "initial lb02 fixture repo"]);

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
            tmpdir,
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

fn seed_two_test_shards(env: &BriefTestEnv) -> [String; 2] {
    let s1 = upsert_memory_shard(
        &env.storage,
        &UpsertRequest {
            repo_root: env.repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Preserve retry_backoff exponential cap in src/retry_policy.rs".into(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".into()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    let s2 = upsert_memory_shard(
        &env.storage,
        &UpsertRequest {
            repo_root: env.repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "cache_store warm_slot delegates directly to retry_backoff".into(),
            anchors_raw: vec![("src/cache_store.rs".into(), None)],
            evidence: Some("commit:deadbeef00112233".into()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    [s1.shard.id, s2.shard.id]
}

#[test]
fn brief_cli_compatibility_help_compact_default_and_invalid_flag_matrix() {
    let env = BriefTestEnv::new("cli_compat");
    let repo_s = env.repo.to_string_lossy().into_owned();

    let help = env.run(&["locate", "--help"]);
    assert!(help.status.success());
    let help_s = String::from_utf8_lossy(&help.stdout);
    assert!(help_s.contains("brief"));
    assert!(help_s.contains("compact"));
    assert!(help_s.contains("impact"));
    assert!(help_s.contains("full"));

    let def_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff warm_slot",
        "--no-jev",
        "--json",
    ]);
    assert!(
        def_out.status.success(),
        "{}",
        String::from_utf8_lossy(&def_out.stderr)
    );
    let dv: Value = serde_json::from_slice(&def_out.stdout).unwrap();
    assert_eq!(dv["detail"], "compact");

    let bad_detail = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff",
        "--detail",
        "unknown_mode",
        "--no-jev",
    ]);
    assert!(!bad_detail.status.success());

    let conflict_build = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff",
        "--detail",
        "brief",
        "--allow-build",
        "--no-build",
        "--no-jev",
        "--json",
    ]);
    assert_eq!(conflict_build.status.code(), Some(12));
    let cbv: Value = serde_json::from_slice(&conflict_build.stdout).unwrap();
    assert_eq!(cbv["error_code"], "INVALID_FLAG_COMBINATION");

    let conflict_mem = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff",
        "--detail",
        "brief",
        "--include-memory",
        "--no-memory",
        "--no-jev",
        "--json",
    ]);
    assert_eq!(conflict_mem.status.code(), Some(12));
    let cmv: Value = serde_json::from_slice(&conflict_mem.stdout).unwrap();
    assert_eq!(cmv["error_code"], "INVALID_FLAG_COMBINATION");
}

#[test]
fn brief_path_only_shortlist_parity_and_no_range_leakage_even_with_docstrings() {
    let env = BriefTestEnv::new("path_only_parity");
    let repo_s = env.repo.to_string_lossy().into_owned();

    // Pre-build initial clean graph before dirty syntax-broken edit so dirty delta overlay exercises partial_parse
    let warm = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff",
        "--no-jev",
        "--json",
    ]);
    assert!(warm.status.success());

    fs::write(
        env.repo.join("src/dirty_broken.rs"),
        "pub fn broken_retry_backoff( { retry_backoff(\n",
    )
    .unwrap();

    let compact_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff warm_slot brief_doc_probe_token broken_retry_backoff",
        "--terms",
        "retry_backoff,warm_slot,brief_doc_probe_token,broken_retry_backoff",
        "--detail",
        "compact",
        "--no-jev",
        "--json",
    ]);
    assert!(
        compact_out.status.success(),
        "{}",
        String::from_utf8_lossy(&compact_out.stderr)
    );
    let cv: Value = serde_json::from_slice(&compact_out.stdout).unwrap();
    let compact_cands = cv["shortlist"]["shortlist"].as_array().unwrap();
    assert!(!compact_cands.is_empty());

    let brief_json_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff warm_slot brief_doc_probe_token broken_retry_backoff",
        "--terms",
        "retry_backoff,warm_slot,brief_doc_probe_token,broken_retry_backoff",
        "--detail",
        "brief",
        "--no-jev",
        "--json",
    ]);
    assert!(
        brief_json_out.status.success(),
        "{}",
        String::from_utf8_lossy(&brief_json_out.stderr)
    );
    let bv: Value = serde_json::from_slice(&brief_json_out.stdout).unwrap();
    let brief_json_s = String::from_utf8_lossy(&brief_json_out.stdout);

    assert_eq!(bv["ok"], true);
    assert_eq!(bv["detail"], "brief");
    assert_eq!(bv["schema_version"], cv["schema_version"]);
    assert_eq!(bv["cache_persisted"], true);
    assert_eq!(bv["status"]["range_mode"], "path_only_v1");
    assert_eq!(bv["status"]["freshness"], "usable_with_dirty_overlay");

    // Required top-level keys only; omitted raw payloads absent
    for required_key in [
        "ok",
        "result_id",
        "short_id",
        "schema_version",
        "cache_persisted",
        "detail",
        "status",
        "retrieval_qualifications",
        "warnings",
        "candidates",
        "impact_counts",
        "memory",
        "expand",
    ] {
        assert!(bv.get(required_key).is_some(), "missing key {required_key}");
    }
    for omitted_key in [
        "shortlist",
        "accounting",
        "execution_metrics",
        "impact",
        "applicability",
        "threshold_recorded",
    ] {
        assert!(bv.get(omitted_key).is_none(), "unexpected key {omitted_key}");
    }
    assert!(!brief_json_s.contains("has_verified_anchors"));

    // Confirm upstream populated non-empty matched_symbols on at least one candidate (e.g., docstring probe)
    let has_populated_upstream = compact_cands
        .iter()
        .any(|cc| !cc["matched_symbols"].as_array().unwrap().is_empty());
    assert!(
        has_populated_upstream,
        "fixture must populate upstream matched_symbols in compact output to prove path-only rejection"
    );

    // Exact candidate membership, order, and strictly null range
    let brief_cands = bv["candidates"].as_array().unwrap();
    assert_eq!(brief_cands.len(), compact_cands.len());
    for (idx, (bc, cc)) in brief_cands.iter().zip(compact_cands.iter()).enumerate() {
        assert_eq!(bc["index"], idx);
        assert_eq!(bc["rel_path"], cc["rel_path"]);
        assert_eq!(bc["tier"], cc["tier"]);
        assert_eq!(bc["source"], cc["source"]);
        assert!(bc["range"].is_null(), "Brief v1 must emit range: null");
    }
    assert_eq!(bv["status"]["partial_parse_or_topology"], true);
    assert!(bv["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w.as_str().unwrap_or("").starts_with("PARTIAL_PARSE_OR_TOPOLOGY:")));

    assert_eq!(
        bv["retrieval_qualifications"]["vocabulary_scope"],
        "indexed_path_symbol_and_bounded_stored_docstrings"
    );
    assert_eq!(
        bv["retrieval_qualifications"]["exhaustive_repository_source_search"],
        false
    );
    assert_eq!(bv["retrieval_qualifications"]["optional_metadata_unavailable"], true);
    assert_eq!(bv["status"]["optional_metadata_trimmed"], false);
    assert!(bv["retrieval_qualifications"]["unsupported_capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str() == Some("unresolved_items")));
    assert_eq!(
        bv["retrieval_qualifications"]["empty_is_not_proof_of_source_absence"],
        false
    );
    assert_eq!(bv["impact_counts"]["max_hops"], 1);
    assert_eq!(bv["impact_counts"]["empty_is_not_proof_of_source_absence"], true);

    let brief_text_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff warm_slot brief_doc_probe_token broken_retry_backoff",
        "--terms",
        "retry_backoff,warm_slot,brief_doc_probe_token,broken_retry_backoff",
        "--detail",
        "brief",
        "--no-jev",
    ]);
    assert!(brief_text_out.status.success());
    let txt = String::from_utf8_lossy(&brief_text_out.stdout);
    let mut lines = txt.lines();
    let header = lines.next().unwrap();
    assert!(header.starts_with("LOCATE_OK | id=loc_"));
    assert!(header.contains(" | detail=brief | "));
    assert!(txt.contains("range_mode=path_only_v1"));
    assert!(txt.contains("range=none"));
    assert!(txt.contains("expand: available=true retention_seconds=86400 "));
    let rq_line = txt
        .lines()
        .find(|l| l.starts_with("  retrieval_qualifications: "))
        .expect("missing retrieval_qualifications line in Brief text");
    assert!(rq_line.contains("vocabulary_scope=indexed_path_symbol_and_bounded_stored_docstrings"));
    assert!(rq_line.contains("exhaustive_source_search=false"));
    assert!(rq_line.contains("optional_metadata_unavailable=true"));
    assert!(rq_line.contains("\"unresolved_items\""));
    assert!(rq_line.contains("empty_not_proof_of_source_absence=false"));
    assert!(txt
        .lines()
        .find(|l| l.starts_with("  status: "))
        .unwrap()
        .contains("metadata_trimmed=false"));
    let ic_line = txt
        .lines()
        .find(|l| l.starts_with("  impact_counts: "))
        .unwrap();
    assert!(ic_line.contains("max_hops=1"));
    assert!(ic_line.contains("empty_not_proof_of_absence=true"));

    // Empty retrieval query preserves non-exhaustive + empty_is_not_proof_of_source_absence in JSON and Text
    for extra in [&["--json"][..], &[][..]] {
        let mut argv = vec![
            "locate",
            "--repo",
            &repo_s,
            "--goal",
            "qqqzxxyyzz_absent_qvzx",
            "--terms",
            "qqqzxxyyzz_absent_qvzx",
            "--detail",
            "brief",
            "--no-jev",
        ];
        argv.extend_from_slice(extra);
        let empty_out = env.run(&argv);
        assert!(empty_out.status.success());
        if extra.is_empty() {
            let etxt = String::from_utf8_lossy(&empty_out.stdout);
            assert!(etxt.lines().next().unwrap().contains("candidates=0"));
            let erq = etxt
                .lines()
                .find(|l| l.starts_with("  retrieval_qualifications: "))
                .unwrap();
            assert!(erq.contains("exhaustive_source_search=false"));
            assert!(erq.contains("empty_not_proof_of_source_absence=true"));
        } else {
            let ej: Value = serde_json::from_slice(&empty_out.stdout).unwrap();
            assert_eq!(ej["candidates"], json!([]));
            assert_eq!(
                ej["retrieval_qualifications"]["exhaustive_repository_source_search"],
                false
            );
            assert_eq!(
                ej["retrieval_qualifications"]["empty_is_not_proof_of_source_absence"],
                true
            );
        }
    }
}

#[test]
fn brief_persistence_distinct_id_complete_artifact_expand_nocache_expiry_and_staleness() {
    let env = BriefTestEnv::new("persist_expand");
    let repo_s = env.repo.to_string_lossy().into_owned();

    let compact_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff warm_slot",
        "--detail",
        "compact",
        "--no-jev",
        "--json",
    ]);
    assert!(compact_out.status.success());
    let cv: Value = serde_json::from_slice(&compact_out.stdout).unwrap();
    let compact_id = cv["result_id"].as_str().unwrap();

    let brief_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff warm_slot",
        "--detail",
        "brief",
        "--no-jev",
        "--json",
    ]);
    assert!(brief_out.status.success());
    let bv: Value = serde_json::from_slice(&brief_out.stdout).unwrap();
    let brief_id = bv["result_id"].as_str().unwrap().to_string();

    assert!(brief_id.starts_with("loc_"));
    assert_eq!(brief_id.len(), 68);
    assert_ne!(brief_id, compact_id);
    assert_eq!(bv["expand"]["available"], true);
    assert_eq!(bv["expand"]["result_id"], brief_id);
    assert_eq!(bv["expand"]["retention_seconds"], 86_400);
    assert_eq!(
        bv["expand"]["sections"],
        json!(["impact", "callers", "deps", "tests", "peers", "memory", "full"])
    );

    // Persisted artifact in cache.sqlite must be the complete rich payload
    let mut cdb = env
        .storage
        .open_cache_db(LockWaitBudget::DEFAULT_RECALL)
        .unwrap();
    let rec = cdb
        .load_locate_artifact_bounded(&brief_id, priornoesis_core::now_unix_secs())
        .unwrap();
    drop(cdb);
    let persisted: Value = serde_json::from_str(&rec.payload_json).unwrap();
    assert_eq!(persisted["options"]["detail"], "brief");
    assert!(persisted["shortlist"]["diagnostics"].is_object());
    assert!(persisted["impact"]["diagnostics"].is_object());
    assert!(persisted["memory"]["diagnostics"].is_object());
    assert!(persisted["accounting"]["total_l4_dto_bytes"].is_number());

    // All 7 Expand sections succeed using Brief ID
    for sec in ["impact", "callers", "deps", "tests", "peers", "memory", "full"] {
        let exp = env.run(&[
            "locate",
            "expand",
            &brief_id,
            "--repo",
            &repo_s,
            "--section",
            sec,
            "--json",
        ]);
        assert!(
            exp.status.success(),
            "expand {sec} failed: {}",
            String::from_utf8_lossy(&exp.stderr)
        );
        let ev: Value = serde_json::from_slice(&exp.stdout).unwrap();
        assert_eq!(ev["ok"], true);
        assert_eq!(ev["section"], sec);
        assert_eq!(ev["is_current"], true);
    }

    // --no-cache-result hides expand availability cleanly
    let nocache_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff warm_slot",
        "--detail",
        "brief",
        "--no-cache-result",
        "--no-jev",
        "--json",
    ]);
    assert!(nocache_out.status.success());
    let ncv: Value = serde_json::from_slice(&nocache_out.stdout).unwrap();
    assert_eq!(ncv["cache_persisted"], false);
    assert_eq!(ncv["expand"]["available"], false);
    assert!(ncv["expand"]["result_id"].is_null());
    assert_eq!(ncv["expand"]["sections"], json!([]));
    assert!(ncv["expand"]["command_template"].is_null());
    assert!(ncv["expand"]["retention_seconds"].is_null());

    // Repo drift -> STALE_RESULT (12) then --allow-stale (0)
    fs::write(
        env.repo.join("src/retry_policy.rs"),
        "pub fn retry_backoff(attempt: u32) -> u64 { 2u64 << attempt.min(4) }\n",
    )
    .unwrap();
    let stale_out = env.run(&[
        "locate",
        "expand",
        &brief_id,
        "--repo",
        &repo_s,
        "--section",
        "impact",
        "--json",
    ]);
    assert_eq!(stale_out.status.code(), Some(12));
    let sv: Value = serde_json::from_slice(&stale_out.stdout).unwrap();
    assert_eq!(sv["error_code"], "STALE_RESULT");

    let allow_stale = env.run(&[
        "locate",
        "expand",
        &brief_id,
        "--repo",
        &repo_s,
        "--section",
        "impact",
        "--allow-stale",
        "--json",
    ]);
    assert!(allow_stale.status.success());
    let asv: Value = serde_json::from_slice(&allow_stale.stdout).unwrap();
    assert_eq!(asv["is_current"], false);

    // Deterministic TTL expiry -> RESULT_EXPIRED (12 even with --allow-stale)
    let cdb = env
        .storage
        .open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
        .unwrap();
    let old_created = priornoesis_core::now_unix_secs() - 90_000.0;
    cdb.conn()
        .execute(
            "UPDATE locate_artifacts SET created_at = ?2, expires_at = ?3 WHERE result_id = ?1",
            params![
                &brief_id,
                old_created,
                old_created + priornoesis_storage::LOCATE_ARTIFACT_TTL_SECS
            ],
        )
        .unwrap();
    drop(cdb);
    let exp_expired = env.run(&[
        "locate",
        "expand",
        &brief_id,
        "--repo",
        &repo_s,
        "--section",
        "impact",
        "--allow-stale",
        "--json",
    ]);
    assert_eq!(exp_expired.status.code(), Some(12));
    let eev: Value = serde_json::from_slice(&exp_expired.stdout).unwrap();
    assert_eq!(eev["error_code"], "RESULT_EXPIRED");
}

#[test]
fn brief_impact_counts_known_relations_and_non_exhaustiveness_disclaimers() {
    let env = BriefTestEnv::new("impact_counts");
    let repo_s = env.repo.to_string_lossy().into_owned();

    let out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff",
        "--detail",
        "brief",
        "--no-jev",
        "--json",
    ]);
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let ic = &v["impact_counts"];
    assert_eq!(ic["observed_only"], true);
    assert!(ic["seeds"].as_u64().unwrap() >= 1);
    assert!(ic["callers"].as_u64().unwrap() >= 1);
    assert!(ic["tests"].as_u64().unwrap() >= 1);
    assert_eq!(
        ic["completeness_status"],
        "observed_relations_complete_in_supported_view"
    );
    assert_eq!(ic["empty_is_not_proof_of_source_absence"], true);

    let txt_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff",
        "--detail",
        "brief",
        "--no-jev",
    ]);
    assert!(txt_out.status.success());
    let txt_s = String::from_utf8_lossy(&txt_out.stdout);
    assert!(txt_s.contains("impact_counts: observed_only=true"));
    assert!(txt_s.contains("empty_not_proof_of_absence=true"));
}

#[cfg(unix)]
#[test]
fn brief_memory_projection_preserves_qualifications_expand_parity_nomemory_and_broken_pipe() {
    let env = BriefTestEnv::new("memory_brief");
    let [id1, id2] = seed_two_test_shards(&env);
    let repo_s = env.repo.to_string_lossy().into_owned();
    let store_key = resolve_store_context(&fs::canonicalize(&env.repo).unwrap()).store_key;

    // 1. Intact JSON delivery commits both delivered shards
    let json_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff warm_slot",
        "--detail",
        "brief",
        "--delivery-session",
        "sess_brief_json",
        "--delivery-platform",
        "codex",
        "--delivery-epoch",
        "3",
        "--no-jev",
        "--json",
    ]);
    assert!(json_out.status.success());
    let jv: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    let json_s = String::from_utf8_lossy(&json_out.stdout);
    let brief_id = jv["result_id"].as_str().unwrap().to_string();

    assert_eq!(jv["memory"]["enabled"], true);
    assert_eq!(jv["memory"]["advisory_count"], 2);
    let advs = jv["memory"]["advisories"].as_array().unwrap();
    assert_eq!(advs.len(), 2);
    let delivered_ids: BTreeSet<String> = advs
        .iter()
        .map(|a| a["shard_id"].as_str().unwrap().to_string())
        .collect();
    assert!(delivered_ids.contains(&id1) && delivered_ids.contains(&id2));
    for a in advs {
        assert!(a.get("store_key").is_some());
        assert!(a.get("evidence_raw").is_some());
        assert!(a.get("evidence_meta_json").is_some());
        assert_eq!(a["validation"]["binding_authority_granted"], false);
        assert_eq!(a["validation"]["may_override_graph"], false);
        assert!(a["validation"]["reason_codes"].is_array());
        assert!(a["validation"]["caveats"].is_array());
    }
    assert!(jv["memory"]["diagnostics"]["status"].is_string());
    assert!(jv["memory"]["diagnostics"]["status_reason"].is_string());

    for omitted in [
        "fp_v1_legacy",
        "fp_v2_ast",
        "signature_hash",
        "anchor_files_read",
        "clean_anchor_source_bytes_read",
        "dto_logical_bytes",
    ] {
        assert!(!json_s.contains(omitted), "Brief JSON exposed {omitted}");
    }

    // Complete Memory data still recoverable via Expand; inspect delivery_refs correspondence
    let exp_full = env.run(&[
        "locate",
        "expand",
        &brief_id,
        "--repo",
        &repo_s,
        "--section",
        "full",
        "--json",
    ]);
    assert!(exp_full.status.success());
    let full_v: Value = serde_json::from_slice(&exp_full.stdout).unwrap();
    let exp_s = String::from_utf8_lossy(&exp_full.stdout);
    assert!(exp_s.contains("fp_v2_ast"));
    assert!(exp_s.contains("anchor_files_read"));

    let mut expected_refs: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    for dr in full_v["data"]["delivery_refs"].as_array().unwrap() {
        expected_refs.insert(
            dr["id"].as_str().unwrap().to_string(),
            dr["state_sig"].as_str().unwrap().to_string(),
        );
    }
    assert_eq!(expected_refs.len(), 2);

    // Verify receipt rows for sess_brief_json match exact delivered shard IDs & state_sigs
    let scope_json = DeliveryScope {
        platform: Platform::parse_lossy("codex"),
        store_key: store_key.clone(),
        session_id: "sess_brief_json".to_string(),
    }
    .scope_hash();
    let cdb = env
        .storage
        .open_cache_db(LockWaitBudget::DEFAULT_RECALL)
        .unwrap();
    for (sid, sig) in &expected_refs {
        let got_sig: String = cdb
            .conn()
            .query_row(
                "SELECT state_sig FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1 AND shard_id = ?2 AND channel = 'locate'",
                params![&scope_json, sid],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(&got_sig, sig);
    }
    drop(cdb);

    // 2. --no-memory delivers 0 advisories and 0 receipts
    let nomem_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff warm_slot",
        "--detail",
        "brief",
        "--no-memory",
        "--delivery-session",
        "sess_brief_nomem",
        "--delivery-platform",
        "codex",
        "--delivery-epoch",
        "3",
        "--no-jev",
        "--json",
    ]);
    assert!(nomem_out.status.success());
    let nmv: Value = serde_json::from_slice(&nomem_out.stdout).unwrap();
    assert_eq!(nmv["memory"]["enabled"], false);
    assert_eq!(nmv["memory"]["status"], "disabled_by_flag");
    assert_eq!(nmv["memory"]["advisory_count"], 0);
    assert_eq!(nmv["memory"]["advisories"], json!([]));

    let scope_nomem = DeliveryScope {
        platform: Platform::parse_lossy("codex"),
        store_key: store_key.clone(),
        session_id: "sess_brief_nomem".to_string(),
    }
    .scope_hash();
    let cdb = env
        .storage
        .open_cache_db(LockWaitBudget::DEFAULT_RECALL)
        .unwrap();
    let cnt_nomem: i64 = cdb
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1",
            params![&scope_nomem],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(cnt_nomem, 0);
    drop(cdb);

    // 3. BrokenPipe on stdout (both Text and JSON) -> exit 13 & ZERO receipts committed
    for extra in [&[][..], &["--json"][..]] {
        let (rx, tx) = std::os::unix::net::UnixStream::pair().unwrap();
        rx.shutdown(std::net::Shutdown::Both).unwrap();
        drop(rx);
        let tx_fd = std::os::unix::io::OwnedFd::from(tx);
        let mut argv = vec![
            "locate",
            "--repo",
            &repo_s,
            "--goal",
            "retry_backoff warm_slot",
            "--detail",
            "brief",
            "--delivery-session",
            "sess_brief_bp",
            "--delivery-platform",
            "codex",
            "--delivery-epoch",
            "3",
            "--no-jev",
        ];
        argv.extend_from_slice(extra);
        let bp_status = env
            .cmd(&argv)
            .stdout(Stdio::from(tx_fd))
            .stderr(Stdio::piped())
            .status()
            .unwrap();
        assert_eq!(bp_status.code(), Some(13));
    }
    let scope_bp = DeliveryScope {
        platform: Platform::parse_lossy("codex"),
        store_key: store_key.clone(),
        session_id: "sess_brief_bp".to_string(),
    }
    .scope_hash();
    let cdb = env
        .storage
        .open_cache_db(LockWaitBudget::DEFAULT_RECALL)
        .unwrap();
    let cnt_bp: i64 = cdb
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1",
            params![&scope_bp],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(cnt_bp, 0);
    drop(cdb);

    // 4. Intact text delivery preserves complete advisory fields & commits exact per-shard receipts
    let text_out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff warm_slot",
        "--detail",
        "brief",
        "--delivery-session",
        "sess_brief_text",
        "--delivery-platform",
        "codex",
        "--delivery-epoch",
        "3",
        "--no-jev",
    ]);
    assert!(text_out.status.success());
    let text_s = String::from_utf8_lossy(&text_out.stdout);
    let text_brief_id = text_s
        .lines()
        .next()
        .and_then(|hdr| hdr.split(" | ").find_map(|p| p.strip_prefix("id=")))
        .expect("missing Brief text result_id")
        .to_string();
    let text_advs: Vec<Value> = text_s
        .lines()
        .filter_map(|l| l.strip_prefix("  memory_advisory: "))
        .map(|raw| serde_json::from_str(raw).unwrap())
        .collect();
    assert_eq!(text_advs.len(), 2);
    let text_delivered_ids: BTreeSet<String> = text_advs
        .iter()
        .map(|a| a["shard_id"].as_str().unwrap().to_string())
        .collect();
    let expected_seeded_ids: BTreeSet<String> = [id1.clone(), id2.clone()].into_iter().collect();
    assert_eq!(text_delivered_ids, expected_seeded_ids);
    for a in &text_advs {
        assert_eq!(a["store_key"].as_str().unwrap(), store_key);
        assert_eq!(a["validation"]["binding_authority_granted"], false);
        assert_eq!(a["validation"]["may_override_graph"], false);
    }

    let text_exp_full = env.run(&[
        "locate",
        "expand",
        &text_brief_id,
        "--repo",
        &repo_s,
        "--section",
        "full",
        "--json",
    ]);
    assert!(text_exp_full.status.success());
    let text_full_v: Value = serde_json::from_slice(&text_exp_full.stdout).unwrap();
    let mut text_expected_refs = std::collections::BTreeMap::new();
    for dr in text_full_v["data"]["delivery_refs"].as_array().unwrap() {
        text_expected_refs.insert(
            dr["id"].as_str().unwrap().to_string(),
            dr["state_sig"].as_str().unwrap().to_string(),
        );
    }
    assert_eq!(
        text_expected_refs.keys().cloned().collect::<BTreeSet<_>>(),
        expected_seeded_ids
    );

    let scope_txt = DeliveryScope {
        platform: Platform::parse_lossy("codex"),
        store_key,
        session_id: "sess_brief_text".to_string(),
    }
    .scope_hash();
    let cdb = env
        .storage
        .open_cache_db(LockWaitBudget::DEFAULT_RECALL)
        .unwrap();
    let mut stmt = cdb
        .conn()
        .prepare("SELECT shard_id, state_sig FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1 AND channel = 'locate'")
        .unwrap();
    let mut actual_txt_receipts = std::collections::BTreeMap::new();
    let rows = stmt
        .query_map(params![&scope_txt], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .unwrap();
    for row in rows {
        let (sid, sig) = row.unwrap();
        actual_txt_receipts.insert(sid, sig);
    }
    assert_eq!(actual_txt_receipts, text_expected_refs);
}

#[test]
fn brief_text_escaping_handles_newlines_quotes_and_delimiters() {
    let env = BriefTestEnv::new("text_escape");
    let repo_s = env.repo.to_string_lossy().into_owned();
    let up = upsert_memory_shard(
        &env.storage,
        &UpsertRequest {
            repo_root: env.repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Rule 1 retry_backoff placeholder".into(),
            anchors_raw: vec![("src/retry_policy.rs".into(), None)],
            evidence: Some("user_explicit".into()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();

    let tricky = "Rule 1 | check \"retry_backoff\"\nFAKE_HEADER: injected";
    let sdb = env
        .storage
        .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
        .unwrap();
    sdb.conn()
        .execute(
            "UPDATE memory_shards SET statement = ?2 WHERE id = ?1",
            params![&up.shard.id, tricky],
        )
        .unwrap();
    drop(sdb);

    let out = env.run(&[
        "locate",
        "--repo",
        &repo_s,
        "--goal",
        "retry_backoff",
        "--detail",
        "brief",
        "--no-jev",
    ]);
    assert!(out.status.success());
    let txt = String::from_utf8_lossy(&out.stdout);
    assert!(!txt.lines().any(|l| l.starts_with("FAKE_HEADER:")));
    let adv_line = txt
        .lines()
        .find_map(|l| l.trim_start().strip_prefix("memory_advisory: "))
        .expect("memory_advisory line must be present");
    let parsed: Value = serde_json::from_str(adv_line).unwrap();
    assert_eq!(parsed["statement"].as_str().unwrap(), tricky);
}

#[test]
fn brief_docs_and_embedded_skill_consistency() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();

    let skill_md = fs::read_to_string(root.join("crates/priornoesis-cli/assets/skills/locate/SKILL.md")).unwrap();
    let arch_md =
        fs::read_to_string(root.join("crates/priornoesis-cli/assets/skills/locate/references/locate-architecture.md"))
            .unwrap();
    let locate_contract = fs::read_to_string(root.join("docs/contracts/locate.md")).unwrap();
    let cli_contract = fs::read_to_string(root.join("docs/contracts/cli.md")).unwrap();
    let blueprint =
        fs::read_to_string(root.join("docs/jev-suite-native-rust-runtime-blueprint.md")).unwrap();

    for doc in [&skill_md, &arch_md, &locate_contract, &cli_contract, &blueprint] {
        assert!(doc.contains("--detail brief") || doc.contains("brief|compact|impact|full"));
    }
    assert!(skill_md.contains("--detail brief --json"));
    assert!(skill_md.contains("larger than `--detail compact` text") || skill_md.contains("larger than Compact text"));
    assert!(arch_md.contains("--detail brief --json"));
    assert!(arch_md.contains("larger than `--detail compact` text") || arch_md.contains("larger than Compact text"));
    assert!(skill_md.contains("default `compact`") || skill_md.contains("--detail compact"));
    assert!(skill_md.contains("SKIP") && skill_md.contains("DIRECT") && skill_md.contains("LOCATE") && skill_md.contains("EXPAND"));
    assert!(locate_contract.contains("path-only"));
}
