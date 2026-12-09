use priornoesis_judgment::{DecisionBackend, DecisionRequest, DecisionResponse, JudgmentError};
use priornoesis_memory::{
    classify_l4_authority, compute_l4_conservative_decay, distill_capsule,
    effective_consumer_decay_weight, effective_consumer_trust, effective_prune_decay_weight,
    export_shards, has_legacy_protected_authority, has_verified_l5_authority, import_shards,
    import_shards_detailed_with_resolver, parse_import_jsonl, prepare_hook_file_recall,
    prepare_hook_session_recall, prune_shards, recall_shards, upsert_memory_shard, AnchorState,
    MemoryAnchor, MemoryShard, RecallQuery, ShardKind, ShardScope, ShardStatus,
    TechnicalEvidenceStrength, TrustTier, UpsertRequest, MAX_EVIDENCE_OBSERVATIONS,
};
use priornoesis_storage::{LockWaitBudget, StorageManager, StoragePaths};
use rusqlite::params;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Barrier};
use tempfile::TempDir;

fn setup_storage(base: &Path) -> StorageManager {
    let paths = StoragePaths {
        config_dir: base.join("config"),
        data_dir: base.join("data"),
        cache_dir: base.join("cache"),
        state_db_file: base.join("data/state.sqlite"),
        cache_db_file: base.join("cache/cache.sqlite"),
        backups_dir: base.join("data/backups"),
        migrations_dir: base.join("data/migrations"),
        graphs_dir: base.join("cache/graphs"),
    };
    StorageManager::from_paths(paths)
}

fn init_git_repo(repo: &Path) -> String {
    std::fs::create_dir_all(repo).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(repo)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run(&["init"]);
    run(&["config", "user.email", "test@jev.local"]);
    run(&["config", "user.name", "JEV Test"]);
    std::fs::write(repo.join("lib.rs"), "pub fn anchor_fn() {}\n").unwrap();
    run(&["add", "."]);
    run(&["commit", "-m", "initial commit touching lib.rs"]);
    run(&["rev-parse", "HEAD"])
}

struct EphemeralRejectBackend;
impl DecisionBackend for EphemeralRejectBackend {
    fn decide(&self, req: &DecisionRequest) -> Result<DecisionResponse, JudgmentError> {
        let mut ans = serde_json::Map::new();
        for k in req.questions.keys() {
            if k == "new_durable" {
                ans.insert(k.clone(), json!({"type": "noul", "noul": 0.10}));
            } else {
                ans.insert(k.clone(), json!({"type": "noul", "noul": 0.90}));
            }
        }
        Ok(DecisionResponse::from_value(json!({"answers": ans})))
    }
}

struct OpposingDupBackend;
impl DecisionBackend for OpposingDupBackend {
    fn decide(&self, _req: &DecisionRequest) -> Result<DecisionResponse, JudgmentError> {
        Ok(DecisionResponse::from_value(json!({
            "answers": {
                "sup_0": {"type": "noul", "noul": 0.95},
                "con_0": {"type": "noul", "noul": 0.95},
                "new_durable": {"type": "noul", "noul": 0.95},
                "new_ephemeral": {"type": "noul", "noul": 0.05}
            }
        })))
    }
}

struct FailOnCallBackend;
impl DecisionBackend for FailOnCallBackend {
    fn decide(&self, _req: &DecisionRequest) -> Result<DecisionResponse, JudgmentError> {
        Err(JudgmentError::PolicyBlocked("offline blocked".into()))
    }
}

#[test]
fn l5_wp_mem_01_caller_asserted_owner_downgraded_and_ephemeral_rejected() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);

    // 1. owner_confirmed=true & trust_override=OwnerConfirmed BOTH store TENTATIVE
    let res = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Always return structured errors instead of panicking in handlers".into(),
            anchors_raw: vec![],
            evidence: Some("owner_confirmed".into()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: true,
            trust_override: Some(TrustTier::OwnerConfirmed),
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    assert_eq!(res.shard.trust, TrustTier::Tentative);
    assert_eq!(res.shard.evidence_meta["owner_provenance"], false);
    assert_eq!(res.shard.evidence_meta["caller_asserted_owner_flag"], true);
    assert!(!has_verified_l5_authority(&res.shard));

    // 2. Ephemeral statement CANNOT bypass even with owner_confirmed=true!
    let eph = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo,
            kind: ShardKind::OwnerPreference,
            statement: "todo: finish wiring this right now step 1 before running anything".into(),
            anchors_raw: vec![],
            evidence: Some("owner_confirmed".into()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: true,
            trust_override: None,
            skip_durability_gate: true,
        },
        None,
    );
    assert!(eph.is_err(), "ephemeral statements must fail even under owner_confirmed=true");
}

#[test]
fn l5_wp_mem_01_durability_conflict_and_distill_bypasses_closed() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);

    // 1. skip_durability_gate=true cannot bypass JEV durability rejection
    let rej = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Enforce explicit shutdown ordering across background worker tasks".into(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".into()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: true,
            trust_override: None,
            skip_durability_gate: true,
        },
        Some(&EphemeralRejectBackend),
    );
    assert!(rej.is_err(), "public skip_durability_gate must NOT bypass JEV durability");

    // 2. Conflict supersession disabled for caller-asserted authority
    let first = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Always format dates in RFC 3339 UTC strings in exports".into(),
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
    let second = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Always format dates as integer Unix epoch seconds in exports".into(),
            anchors_raw: vec![],
            evidence: Some("owner_confirmed".into()),
            explicit_supersedes: vec![first.shard.id.clone()],
            scope: Some(ShardScope::Repository),
            owner_confirmed: true,
            trust_override: None,
            skip_durability_gate: false,
        },
        Some(&OpposingDupBackend),
    )
    .unwrap();
    assert!(second.superseded_ids.is_empty());
    assert!(second.conflicts_with.contains(&first.shard.id));

    // 3. Offline/blocked distill withholds extracted candidates without fallback persistence
    let before_distill_count = priornoesis_memory::list_shards(&storage, &repo, false).unwrap().len();
    let capsule = json!({
        "user_constraints": [
            "Prefer explicit boundary checks over silent clamping across all config parsers."
        ]
    });
    let dist = distill_capsule(
        &storage,
        &repo,
        &capsule,
        "anchor_distill",
        Some(&FailOnCallBackend),
    )
    .unwrap();
    assert!(!dist.verified);
    assert!(!dist.semantic_filtered);
    assert_eq!(dist.status, "withheld_policy_blocked");
    assert_eq!(dist.evaluated, 1);
    assert_eq!(dist.withheld, 1);
    assert_eq!(dist.saved, 0);
    assert!(dist.items.is_empty());
    assert_eq!(
        priornoesis_memory::list_shards(&storage, &repo, false).unwrap().len(),
        before_distill_count,
        "blocked distill must persist zero shards"
    );
}

#[test]
fn l5_wp_mem_02_exact_duplicate_replay_idempotent_age_count_version_preserved() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);

    let first = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "lib.rs anchor invariant must preserve initial version across replays".into(),
            anchors_raw: vec![("lib.rs".into(), Some("anchor_fn".into()))],
            evidence: Some("user_explicit".into()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::RevisionBound),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    assert_eq!(first.action, "created");

    std::thread::sleep(std::time::Duration::from_millis(25));
    let second = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo,
            kind: ShardKind::HiddenInvariant,
            statement: "lib.rs anchor invariant must preserve initial version across replays".into(),
            anchors_raw: vec![("lib.rs".into(), Some("anchor_fn".into()))],
            evidence: Some("user_explicit".into()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::RevisionBound),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    assert_eq!(second.action, "duplicate_idempotent");
    assert_eq!(second.shard.corroboration_count, 1);
    assert_eq!(second.shard.version, 1);
    assert_eq!(second.shard.updated_at, first.shard.updated_at);
    assert_eq!(second.shard.trust, TrustTier::Tentative);
}

#[test]
fn l5_wp_mem_02_distinct_commit_or_delimited_evidence_records_audit_without_increment() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo");
    let sha1 = init_git_repo(&repo);

    // Distinct delimited strings vs ambiguous concatenation framing (`a|b` + `c` != `a` + `b|c`)
    assert_ne!(
        priornoesis_core::framed_blake3_hex(&[(b"A", b"a|b"), (b"B", b"c")]),
        priornoesis_core::framed_blake3_hex(&[(b"A", b"a"), (b"B", b"b|c")])
    );

    let r1 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Distinct evidence commits append audit observation only without count inflation".into(),
            anchors_raw: vec![("lib.rs".into(), Some("anchor_fn".into()))],
            evidence: Some(format!("commit:{sha1}")),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::RevisionBound),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    assert_eq!(r1.action, "created");

    std::fs::write(repo.join("other.rs"), "pub fn unrelated_helper() {}\n").unwrap();
    let out = Command::new("git").args(["add", "."]).current_dir(&repo).output().unwrap();
    assert!(out.status.success());
    let out = Command::new("git").args(["commit", "-m", "second commit"]).current_dir(&repo).output().unwrap();
    assert!(out.status.success());
    let sha2 = String::from_utf8_lossy(&Command::new("git").args(["rev-parse", "HEAD"]).current_dir(&repo).output().unwrap().stdout)
        .trim()
        .to_string();

    let r2 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo,
            kind: ShardKind::HiddenInvariant,
            statement: "Distinct evidence commits append audit observation only without count inflation".into(),
            anchors_raw: vec![("lib.rs".into(), Some("anchor_fn".into()))],
            evidence: Some(format!("commit:{sha2}")),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::RevisionBound),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    assert_eq!(r2.action, "duplicate_idempotent");
    assert_eq!(r2.shard.corroboration_count, 1);
    assert_eq!(r2.shard.version, 1);
    assert_eq!(r2.shard.updated_at, r1.shard.updated_at);
    assert_eq!(r2.shard.trust, TrustTier::Tentative);
    let obs = r2.shard.evidence_meta["evidence_observations"].as_array().unwrap();
    assert_eq!(obs.len(), 2);
}

#[test]
fn l5_wp_mem_02_evidence_observations_freeze_at_16_without_eviction() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);

    let mut first_obs = String::new();
    let mut last_shard = None;
    for i in 0..17 {
        let out = upsert_memory_shard(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::OwnerPreference,
                statement: "Bounded evidence observations array must freeze cleanly at 16".into(),
                anchors_raw: vec![],
                evidence: Some(format!("note_observation_{i:02}")),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::Repository),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            None,
        )
        .unwrap();
        if i == 0 {
            assert_eq!(out.action, "created");
            first_obs = out.shard.evidence_meta["evidence_observations"][0]
                .as_str()
                .unwrap()
                .to_string();
        } else {
            assert_eq!(out.action, "duplicate_idempotent");
            assert_eq!(out.shard.corroboration_count, 1);
            assert_eq!(out.shard.version, 1);
        }
        last_shard = Some(out.shard);
    }

    let s = last_shard.unwrap();
    let obs = s.evidence_meta["evidence_observations"].as_array().unwrap();
    assert_eq!(obs.len(), MAX_EVIDENCE_OBSERVATIONS);
    assert_eq!(obs[0].as_str().unwrap(), first_obs, "oldest entry must NOT be evicted");
    assert_eq!(s.evidence_meta["evidence_observations_truncated"], true);
}

#[test]
fn l5_wp_mem_02_concurrent_cas_duplicate_preserves_idempotence() {
    let tmp = TempDir::new().unwrap();
    let storage = Arc::new(setup_storage(tmp.path()));
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);

    let seed = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Concurrent CAS duplicates must serialize cleanly to duplicate_idempotent".into(),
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

    let bar = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let st = Arc::clone(&storage);
        let rp = repo.clone();
        let b = Arc::clone(&bar);
        handles.push(std::thread::spawn(move || {
            b.wait();
            upsert_memory_shard(
                &st,
                &UpsertRequest {
                    repo_root: rp,
                    kind: ShardKind::OwnerPreference,
                    statement: "Concurrent CAS duplicates must serialize cleanly to duplicate_idempotent".into(),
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
            .unwrap()
        }));
    }
    for h in handles {
        let o = h.join().unwrap();
        assert_eq!(o.action, "duplicate_idempotent");
        assert_eq!(o.shard.corroboration_count, 1);
        assert_eq!(o.shard.version, 1);
        assert_eq!(o.shard.updated_at, seed.shard.updated_at);
    }
}

#[test]
fn l5_wp_mem_03_commit_touch_stores_tentative_weak_association_only() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo");
    let sha = init_git_repo(&repo);

    let res = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo,
            kind: ShardKind::HiddenInvariant,
            statement: "Commit touching lib.rs carries weak_commit_file_association only".into(),
            anchors_raw: vec![("lib.rs".into(), Some("anchor_fn".into()))],
            evidence: Some(format!("commit:{sha}")),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::RevisionBound),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    assert_eq!(res.shard.trust, TrustTier::Tentative);
    assert_eq!(res.shard.evidence_meta["commit_exists"], true);
    assert_eq!(res.shard.evidence_meta["touches_anchor"], true);
    assert_eq!(
        res.shard.evidence_meta["evidence_classification"],
        "weak_commit_file_association"
    );
    assert_eq!(res.shard.evidence_meta["technical_verification"], false);
    assert!(
        res.shard.evidence_meta.get("weak_commit_file_association").is_none(),
        "boolean weak_commit_file_association flag must never be emitted"
    );
}

#[test]
fn l5_legacy_stored_rows_untouched_and_denied_write_supersession() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);

    let ctx = priornoesis_core::git::resolve_store_context(&repo);
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    sdb.conn()
        .execute(
            "INSERT INTO memory_shards
             (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
              corroboration_count, version, created_at, updated_at)
             VALUES ('mem_legacy_own', ?1, 'OWNER_PREFERENCE',
                     'Legacy pre-L5 owner_confirmed row stored with high rank',
                     'repository', 'OWNER_CONFIRMED', 'active', 'owner_confirmed',
                     '{\"owner_provenance\": true}', 1, 1, 1700000000.0, 1700000000.0)",
            params![&ctx.store_key],
        )
        .unwrap();
    let raw_meta_before: String = sdb
        .conn()
        .query_row(
            "SELECT evidence_meta_json FROM memory_shards WHERE id = 'mem_legacy_own'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    drop(sdb);

    // Incoming write superseding unauthenticated legacy OWNER_CONFIRMED row is NOT blocked
    // by unverified legacy OWNER_CONFIRMED authority rank
    let out = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Supersede legacy row explicitly via repository invariant".into(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".into()),
            explicit_supersedes: vec!["mem_legacy_own".into()],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    assert!(out.superseded_ids.contains(&"mem_legacy_own".to_string()));

    let sdb2 = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let (trust_after, meta_after): (String, String) = sdb2
        .conn()
        .query_row(
            "SELECT trust, evidence_meta_json FROM memory_shards WHERE id = 'mem_legacy_own'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(trust_after, "OWNER_CONFIRMED");
    assert_eq!(meta_after, raw_meta_before, "legacy row metadata untouched");
}

#[test]
fn l5_legacy_recall_and_maintenance_conservatively_downgrade_unproven_tiers() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);
    let ctx = priornoesis_core::git::resolve_store_context(&repo);

    // Legacy row 60 days old (would stay alive at 90d OWNER_CONFIRMED half-life, but decays
    // below 0.12 under strict 14d Tentative consumer decay!)
    let old_ts = priornoesis_core::now_unix_secs() - (60.0 * 86_400.0);
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    sdb.conn()
        .execute(
            "INSERT INTO memory_shards
             (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
              corroboration_count, version, created_at, updated_at)
             VALUES ('mem_old_leg', ?1, 'OWNER_PREFERENCE',
                     'Legacy old unproven OWNER_CONFIRMED row stored 60 days ago',
                     'repository', 'OWNER_CONFIRMED', 'active', 'owner_confirmed',
                     '{\"owner_provenance\": true}', 10, 1, ?2, ?2)",
            params![&ctx.store_key, old_ts],
        )
        .unwrap();
    drop(sdb);

    let mut primary = HashMap::new();
    primary.insert("lib.rs".to_string(), HashSet::new());
    let recalled = recall_shards(
        &storage,
        &RecallQuery {
            repo_root: repo.clone(),
            primary_files: primary,
            include_preferences: true,
            limit: 5,
            goal_text: "Legacy old unproven".into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(recalled.len(), 1);
    let r = &recalled[0];
    assert!(!r.verified_l5_authority);

    let sdb_chk = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let shards = priornoesis_memory::store::load_store_shards(sdb_chk.conn(), &ctx.store_key).unwrap();
    let loaded = shards.iter().find(|s| s.id == "mem_old_leg").unwrap();
    assert!(!has_verified_l5_authority(loaded));
    let w = effective_consumer_decay_weight(loaded, priornoesis_core::now_unix_secs());
    assert!(w < 0.12, "unproven legacy OWNER_CONFIRMED must decay on 14d Tentative curve (w={w})");
    drop(sdb_chk);

    // Hook session banner must NEVER emit "Active Owner Preferences" for unproven OWNER_CONFIRMED
    let hook = priornoesis_memory::prepare_hook_session_recall(
        &storage,
        &repo,
        Some("sess_legacy"),
        Some("codex"),
        false,
    );
    assert!(
        !hook.banner.contains("Active Owner Preferences"),
        "banner leaked Active Owner Preferences: {}",
        hook.banner
    );

    // maintenance::prune_shards archives aged unproven HIDDEN_INVARIANT on 14d curve
    // while retaining active OWNER_PREFERENCE across age decay (MEMORY-03B Correction C).
    {
        let sdb_inv = storage
            .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap();
        sdb_inv
            .conn()
            .execute(
                "INSERT INTO memory_shards
                 (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
                  corroboration_count, version, created_at, updated_at)
                 VALUES ('mem_old_leg_inv', ?1, 'HIDDEN_INVARIANT',
                         'Legacy old unproven OWNER_CONFIRMED invariant stored 60 days ago',
                         'repository', 'OWNER_CONFIRMED', 'active', 'owner_confirmed',
                         '{\"owner_provenance\": true}', 10, 1, ?2, ?2)",
                params![&ctx.store_key, old_ts],
            )
            .unwrap();
        sdb_inv
            .conn()
            .execute(
                "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, last_state)
                 VALUES ('anc_old_leg_inv', 'mem_old_leg_inv', 0, 'lib.rs', 'ANCHOR_UNCHANGED')",
                [],
            )
            .unwrap();
    }
    let pruned = prune_shards(&storage, &repo).unwrap();
    assert_eq!(pruned, 1);
    let sdb_chk2 = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let st_inv: String = sdb_chk2
        .conn()
        .query_row("SELECT status FROM memory_shards WHERE id = 'mem_old_leg_inv'", [], |r| r.get(0))
        .unwrap();
    let st_pref: String = sdb_chk2
        .conn()
        .query_row("SELECT status FROM memory_shards WHERE id = 'mem_old_leg'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(st_inv, "archived");
    assert_eq!(st_pref, "active");
}

#[test]
fn memory_02a_unreplayed_evidence_verified_consumer_downgrade_and_positive_controls() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);
    let ctx = priornoesis_core::git::resolve_store_context(&repo);

    let now = priornoesis_core::now_unix_secs();
    let old_ts = now - (60.0 * 86_400.0);
    let fresh_ts = now;
    let sdb = storage
        .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
        .unwrap();

    // 1. 60d unreplayed EVIDENCE_VERIFIED with non-empty evidence_raw & high corroboration
    sdb.conn()
        .execute(
            "INSERT INTO memory_shards
             (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
              corroboration_count, version, created_at, updated_at)
             VALUES ('mem_ev_old', ?1, 'HIDDEN_INVARIANT',
                     'Legacy unreplayed EVIDENCE_VERIFIED claim older than 43 days',
                     'repository', 'EVIDENCE_VERIFIED', 'active', 'test:cargo_test_passed',
                     '{\"test_passed\":true}', 10, 1, ?2, ?2)",
            params![&ctx.store_key, old_ts],
        )
        .unwrap();
    sdb.conn()
        .execute(
            "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, last_state)
             VALUES ('anc_ev_old', 'mem_ev_old', 0, 'lib.rs', 'ANCHOR_UNCHANGED')",
            [],
        )
        .unwrap();

    // 2. Fresh (0d) unreplayed EVIDENCE_VERIFIED OWNER_PREFERENCE
    sdb.conn()
        .execute(
            "INSERT INTO memory_shards
             (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
              corroboration_count, version, created_at, updated_at)
             VALUES ('mem_ev_pref', ?1, 'OWNER_PREFERENCE',
                     'Legacy fresh EVIDENCE_VERIFIED preference claim',
                     'repository', 'EVIDENCE_VERIFIED', 'active', 'test:pref_suite',
                     '{\"test_passed\":true}', 5, 1, ?2, ?2)",
            params![&ctx.store_key, fresh_ts],
        )
        .unwrap();

    // 3. Empty evidence_raw and malformed evidence_meta_json (P2)
    sdb.conn()
        .execute(
            "INSERT INTO memory_shards
             (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
              corroboration_count, version, created_at, updated_at)
             VALUES ('mem_ev_empty', ?1, 'HIDDEN_INVARIANT',
                     'Legacy EVIDENCE_VERIFIED row with whitespace evidence_raw',
                     'repository', 'EVIDENCE_VERIFIED', 'active', '   ',
                     '{\"test_passed\":true}', 3, 1, ?2, ?2)",
            params![&ctx.store_key, fresh_ts],
        )
        .unwrap();
    sdb.conn()
        .execute(
            "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, last_state)
             VALUES ('anc_ev_empty', 'mem_ev_empty', 0, 'lib.rs', 'ANCHOR_UNCHANGED')",
            [],
        )
        .unwrap();
    sdb.conn()
        .execute(
            "INSERT INTO memory_shards
             (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
              corroboration_count, version, created_at, updated_at)
             VALUES ('mem_ev_malformed', ?1, 'HIDDEN_INVARIANT',
                     'Legacy EVIDENCE_VERIFIED row with malformed json metadata',
                     'repository', 'EVIDENCE_VERIFIED', 'active', 'test:malformed',
                     '{not_json', 1, 1, ?2, ?2)",
            params![&ctx.store_key, fresh_ts],
        )
        .unwrap();
    sdb.conn()
        .execute(
            "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, last_state)
             VALUES ('anc_ev_mal', 'mem_ev_malformed', 0, 'lib.rs', 'ANCHOR_UNCHANGED')",
            [],
        )
        .unwrap();

    // 4. Positive controls (60d verified L5 OWNER_CONFIRMED and REFERENCE_CONFIRMED rows)
    sdb.conn()
        .execute(
            "INSERT INTO memory_shards
             (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
              corroboration_count, version, created_at, updated_at)
             VALUES ('mem_pos_owner', ?1, 'OWNER_PREFERENCE',
                     'Verified L5 owner preference positive control',
                     'repository', 'OWNER_CONFIRMED', 'active', 'verified_owner_sig',
                     '{\"verified_owner_provenance\":true}', 1, 1, ?2, ?2)",
            params![&ctx.store_key, old_ts],
        )
        .unwrap();
    sdb.conn()
        .execute(
            "INSERT INTO memory_shards
             (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
              corroboration_count, version, created_at, updated_at)
             VALUES ('mem_pos_ref', ?1, 'HIDDEN_INVARIANT',
                     'Verified L5 technical verification reference positive control',
                     'repository', 'REFERENCE_CONFIRMED', 'active', 'verified_ref_sig',
                     '{\"technical_verification\":true}', 1, 1, ?2, ?2)",
            params![&ctx.store_key, old_ts],
        )
        .unwrap();
    sdb.conn()
        .execute(
            "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, last_state)
             VALUES ('anc_pos_ref', 'mem_pos_ref', 0, 'lib.rs', 'ANCHOR_UNCHANGED')",
            [],
        )
        .unwrap();
    drop(sdb);

    let sdb_chk = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let shards = priornoesis_memory::store::load_store_shards(sdb_chk.conn(), &ctx.store_key).unwrap();
    let find = |id: &str| shards.iter().find(|s| s.id == id).unwrap().clone();

    let ev_old = find("mem_ev_old");
    let ev_pref = find("mem_ev_pref");
    let ev_empty = find("mem_ev_empty");
    let ev_mal = find("mem_ev_malformed");
    let pos_owner = find("mem_pos_owner");
    let pos_ref = find("mem_pos_ref");

    // P1 & P2: unreplayed/empty/malformed EVIDENCE_VERIFIED -> no L5 consumer authority, effective Tentative
    for s in [&ev_old, &ev_pref, &ev_empty, &ev_mal] {
        assert!(!has_verified_l5_authority(s), "unexpected L5 authority for {}", s.id);
        assert_eq!(effective_consumer_trust(s), TrustTier::Tentative);
    }
    // Positive controls retain verified L5 authority and 90d decay (> 0.6 at 60 days)
    assert!(has_verified_l5_authority(&pos_owner));
    assert_eq!(effective_consumer_trust(&pos_owner), TrustTier::OwnerConfirmed);
    assert!(effective_consumer_decay_weight(&pos_owner, now) > 0.6);
    assert!(has_verified_l5_authority(&pos_ref));
    assert_eq!(effective_consumer_trust(&pos_ref), TrustTier::ReferenceConfirmed);
    assert!(effective_consumer_decay_weight(&pos_ref, now) > 0.6);

    // P4: 60d unreplayed EVIDENCE_VERIFIED decays on strict 14d curve (< 0.12) matching L4 decay
    let w_old = effective_consumer_decay_weight(&ev_old, now);
    let l4_old = compute_l4_conservative_decay(old_ts, old_ts, now, ev_old.corroboration_count);
    assert!(w_old < 0.12 && l4_old.below_threshold);
    assert!((w_old - l4_old.raw_weight).abs() < 1e-6);

    // P2 + P3: classify_l4_authority classifies empty EVIDENCE_VERIFIED / REFERENCE_CONFIRMED as UnverifiedAssertion
    let a_empty = classify_l4_authority("EVIDENCE_VERIFIED", "   ", "{\"test_passed\":true}");
    assert_eq!(a_empty.technical_evidence, TechnicalEvidenceStrength::UnverifiedAssertion);
    assert!(!a_empty.binding_authority_granted);
    let a_ref_empty = classify_l4_authority("REFERENCE_CONFIRMED", "", "{}");
    assert_eq!(a_ref_empty.technical_evidence, TechnicalEvidenceStrength::UnverifiedAssertion);
    assert!(!a_ref_empty.binding_authority_granted);
    let a_ev_valid = classify_l4_authority("EVIDENCE_VERIFIED", "test:cargo_test_passed", "{\"test_passed\":true}");
    assert_eq!(
        a_ev_valid.technical_evidence,
        TechnicalEvidenceStrength::StoredVerificationClaimUnreplayed
    );
    assert!(!a_ev_valid.binding_authority_granted);

    // P3 & P9: explicit recall and hooks carry non-misleading qualification while preserving stored trust
    let mut prim = HashMap::new();
    prim.insert("lib.rs".to_string(), HashSet::new());
    let recalled = recall_shards(
        &storage,
        &RecallQuery {
            repo_root: repo.clone(),
            primary_files: prim,
            include_preferences: true,
            limit: 10,
            ..Default::default()
        },
    )
    .unwrap();
    let r_old = recalled.iter().find(|r| r.id == "mem_ev_old").unwrap();
    assert_eq!(r_old.trust, TrustTier::EvidenceVerified);
    assert_eq!(r_old.effective_trust, TrustTier::Tentative);
    assert!(!r_old.verified_l5_authority);
    assert!(r_old.verification_tag.contains("[trust=EVIDENCE_VERIFIED]"));
    assert!(r_old
        .verification_tag
        .contains("[stored_claim_unreplayed; effective_trust=TENTATIVE]"));

    let hook_file = prepare_hook_file_recall(
        &storage,
        &repo,
        &[repo.join("lib.rs")],
        Some("sess_ev"),
        Some("codex"),
        false,
    );
    assert!(hook_file
        .banner
        .contains("[stored_claim_unreplayed; effective_trust=TENTATIVE]"));

    let hook_sess = prepare_hook_session_recall(&storage, &repo, Some("sess_ev"), Some("codex"), false);
    assert!(!hook_sess.banner.contains("Active Owner Preferences"));
    assert!(hook_sess
        .banner
        .contains("[stored_claim_unreplayed; effective_trust=TENTATIVE]"));

    // P5: raw stored trust, evidence_raw, meta, corroboration_count, updated_at preserved byte-for-byte
    let (tr, er, em, cc, ua): (String, String, String, u32, f64) = sdb_chk
        .conn()
        .query_row(
            "SELECT trust, evidence_raw, evidence_meta_json, corroboration_count, updated_at
             FROM memory_shards WHERE id = 'mem_ev_old'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(tr, "EVIDENCE_VERIFIED");
    assert_eq!(er, "test:cargo_test_passed");
    assert_eq!(em, "{\"test_passed\":true}");
    assert_eq!(cc, 10);
    assert_eq!(ua, old_ts);
}

#[test]
fn memory_02a_legacy_evidence_verified_mutation_protection_conflict_and_prune_preserved() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);
    let ctx = priornoesis_core::git::resolve_store_context(&repo);

    let now = priornoesis_core::now_unix_secs();
    let old_ts = now - (60.0 * 86_400.0);
    let sdb = storage
        .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
        .unwrap();

    // 1. 60d legacy EVIDENCE_VERIFIED with non-empty evidence_raw (must stay protected & survive prune)
    sdb.conn()
        .execute(
            "INSERT INTO memory_shards
             (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
              corroboration_count, version, created_at, updated_at)
             VALUES ('mem_leg_ev_prot', ?1, 'HIDDEN_INVARIANT',
                     'Legacy protected EVIDENCE_VERIFIED invariant surviving 60d',
                     'repository', 'EVIDENCE_VERIFIED', 'active', 'test:suite_green',
                     '{\"test_passed\":true}', 1, 1, ?2, ?2)",
            params![&ctx.store_key, old_ts],
        )
        .unwrap();
    sdb.conn()
        .execute(
            "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, last_state)
             VALUES ('anc_leg_ev_prot', 'mem_leg_ev_prot', 0, 'lib.rs', 'ANCHOR_UNCHANGED')",
            [],
        )
        .unwrap();

    // 2. 60d legacy EVIDENCE_VERIFIED with empty evidence_raw (not protected; pruned on 14d curve;
    //    anchored to present lib.rs so archival triggers via decay rather than OWNER_PREFERENCE retention)
    sdb.conn()
        .execute(
            "INSERT INTO memory_shards
             (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
              corroboration_count, version, created_at, updated_at)
             VALUES ('mem_leg_ev_empty', ?1, 'HIDDEN_INVARIANT',
                     'Legacy EVIDENCE_VERIFIED row missing evidence_raw text',
                     'repository', 'EVIDENCE_VERIFIED', 'active', '',
                     '{}', 1, 1, ?2, ?2)",
            params![&ctx.store_key, old_ts],
        )
        .unwrap();
    sdb.conn()
        .execute(
            "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, last_state)
             VALUES ('anc_leg_ev_empty', 'mem_leg_ev_empty', 0, 'lib.rs', 'ANCHOR_UNCHANGED')",
            [],
        )
        .unwrap();

    // 3. 60d unproven OWNER_CONFIRMED (negative control: still pruned on 14d curve via HIDDEN_INVARIANT + present lib.rs)
    sdb.conn()
        .execute(
            "INSERT INTO memory_shards
             (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
              corroboration_count, version, created_at, updated_at)
             VALUES ('mem_leg_own_unproven', ?1, 'HIDDEN_INVARIANT',
                     'Legacy unproven OWNER_CONFIRMED negative control for prune',
                     'repository', 'OWNER_CONFIRMED', 'active', 'owner_confirmed',
                     '{\"owner_provenance\":true}', 1, 1, ?2, ?2)",
            params![&ctx.store_key, old_ts],
        )
        .unwrap();
    sdb.conn()
        .execute(
            "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, last_state)
             VALUES ('anc_leg_own_unproven', 'mem_leg_own_unproven', 0, 'lib.rs', 'ANCHOR_UNCHANGED')",
            [],
        )
        .unwrap();

    // 4. Legacy EVIDENCE_VERIFIED with removed target file (TargetRemoved still pruned)
    sdb.conn()
        .execute(
            "INSERT INTO memory_shards
             (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
              corroboration_count, version, created_at, updated_at)
             VALUES ('mem_leg_ev_missing', ?1, 'HIDDEN_INVARIANT',
                     'Legacy EVIDENCE_VERIFIED shard whose target file was removed',
                     'repository', 'EVIDENCE_VERIFIED', 'active', 'test:removed_file',
                     '{\"test_passed\":true}', 1, 1, ?2, ?2)",
            params![&ctx.store_key, now],
        )
        .unwrap();
    sdb.conn()
        .execute(
            "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, last_state)
             VALUES ('anc_leg_ev_miss', 'mem_leg_ev_missing', 0, 'deleted.rs', 'ANCHOR_UNCHANGED')",
            [],
        )
        .unwrap();
    drop(sdb);

    // P7: Incoming TENTATIVE write with --supersedes targeting protected legacy EVIDENCE_VERIFIED is BLOCKED
    let attempt = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "New tentative shard attempting to supersede protected EVIDENCE_VERIFIED".into(),
            anchors_raw: vec![("lib.rs".into(), Some("anchor_fn".into()))],
            evidence: Some("user_explicit".into()),
            explicit_supersedes: vec!["mem_leg_ev_prot".into()],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    assert!(
        !attempt.superseded_ids.contains(&"mem_leg_ev_prot".to_string()),
        "Tentative write must NOT supersede protected legacy EVIDENCE_VERIFIED"
    );
    assert!(attempt.conflicts_with.contains(&"mem_leg_ev_prot".to_string()));

    // Verify in-DB status stays active + bidirectional conflicts_with preserved, and recall cannot suppress it
    let sdb_mid = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let shards_mid = priornoesis_memory::store::load_store_shards(sdb_mid.conn(), &ctx.store_key).unwrap();
    let leg_prot = shards_mid.iter().find(|s| s.id == "mem_leg_ev_prot").unwrap();
    assert!(has_legacy_protected_authority(leg_prot));
    assert!(!has_verified_l5_authority(leg_prot));
    assert!(effective_prune_decay_weight(leg_prot, now) > 0.6);
    assert_eq!(leg_prot.status, priornoesis_memory::ShardStatus::Active);
    assert_eq!(leg_prot.trust, TrustTier::EvidenceVerified);
    assert!(leg_prot.superseded_by.is_none());

    // Simulate supersedes_candidate link from a Tentative shard -> recall keeps both in conflict
    drop(sdb_mid);
    let sdb_link = storage
        .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
        .unwrap();
    sdb_link
        .conn()
        .execute(
            "INSERT OR IGNORE INTO memory_links (src_shard_id, dst_shard_id, link_type)
             VALUES (?1, 'mem_leg_ev_prot', 'supersedes_candidate')",
            params![&attempt.shard.id],
        )
        .unwrap();
    drop(sdb_link);

    let mut prim = HashMap::new();
    prim.insert("lib.rs".to_string(), HashSet::new());
    let recalled = recall_shards(
        &storage,
        &RecallQuery {
            repo_root: repo.clone(),
            primary_files: prim,
            include_preferences: true,
            limit: 5,
            ..Default::default()
        },
    )
    .unwrap();
    let rec_leg = recalled
        .iter()
        .find(|r| r.id == "mem_leg_ev_prot")
        .expect("protected legacy EVIDENCE_VERIFIED must not be suppressed by Tentative recall candidate");
    assert!(rec_leg.conflict);
    assert!(rec_leg.verification_tag.contains("[UNRESOLVED_CONFLICT]"));

    // P8: prune_shards preserves 60d legacy EVIDENCE_VERIFIED (non-empty evidence_raw),
    // while archiving 60d unproven OWNER_CONFIRMED, 60d empty-evidence EVIDENCE_VERIFIED, and TargetRemoved.
    let pruned = prune_shards(&storage, &repo).unwrap();
    assert_eq!(pruned, 3, "only the 3 non-protected/missing shards should be pruned");

    let sdb_end = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let status_of = |id: &str| -> String {
        sdb_end
            .conn()
            .query_row("SELECT status FROM memory_shards WHERE id = ?1", params![id], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(status_of("mem_leg_ev_prot"), "active");
    assert_eq!(status_of("mem_leg_ev_empty"), "archived");
    assert_eq!(status_of("mem_leg_own_unproven"), "archived");
    assert_eq!(status_of("mem_leg_ev_missing"), "archived");
}

struct RankGuardSeed<'a> {
    case_label: &'a str,
    sup_id: &'a str,
    sup_trust: &'a str,
    sup_ev_raw: &'a str,
    sup_ev_meta: &'a str,
    tgt_id: &'a str,
    tgt_trust: &'a str,
    tgt_ev_raw: &'a str,
    tgt_ev_meta: &'a str,
}

type ShardRowSnapshot = (String, String, String, String, String, f64, Option<String>);
type LinkRowSnapshot = (String, String, String);

struct RankGuardRun {
    recalled: Vec<priornoesis_memory::RecalledShard>,
    sup_shard: priornoesis_memory::MemoryShard,
    tgt_shard: priornoesis_memory::MemoryShard,
    pre_shards: Vec<ShardRowSnapshot>,
    post_shards: Vec<ShardRowSnapshot>,
    pre_links: Vec<LinkRowSnapshot>,
    post_links: Vec<LinkRowSnapshot>,
}

fn snapshot_rank_guard_db(
    conn: &rusqlite::Connection,
) -> (Vec<ShardRowSnapshot>, Vec<LinkRowSnapshot>) {
    let mut s_stmt = conn
        .prepare(
            "SELECT id, trust, status, evidence_raw, evidence_meta_json, updated_at, superseded_by
             FROM memory_shards ORDER BY id ASC",
        )
        .unwrap();
    let shards = s_stmt
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        })
        .unwrap()
        .map(|r| r.unwrap())
        .collect();

    let mut l_stmt = conn
        .prepare(
            "SELECT src_shard_id, dst_shard_id, link_type
             FROM memory_links ORDER BY src_shard_id ASC, dst_shard_id ASC, link_type ASC",
        )
        .unwrap();
    let links = l_stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    (shards, links)
}

fn run_recall_rank_guard_case(seed: RankGuardSeed<'_>) -> RankGuardRun {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo");
    let c1 = init_git_repo(&repo);
    std::fs::write(repo.join("other.rs"), "pub fn unrelated_helper() {}\n").unwrap();
    let add_out = Command::new("git")
        .args(["add", "other.rs"])
        .current_dir(&repo)
        .output()
        .unwrap();
    assert!(add_out.status.success());
    let c2_out = Command::new("git")
        .args(["commit", "-m", "second commit preserving lib.rs"])
        .current_dir(&repo)
        .output()
        .unwrap();
    assert!(c2_out.status.success());
    let c2 = String::from_utf8_lossy(
        &Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&repo)
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();
    assert_ne!(c1, c2);

    let ctx = priornoesis_core::git::resolve_store_context(&repo);
    let ts = priornoesis_core::now_unix_secs() - 60.0;
    let lib_bytes = std::fs::read(repo.join("lib.rs")).unwrap();
    let lib_fp = priornoesis_symbol::LegacyV1Resolver::new()
        .compute_bytes_fingerprint(Path::new("lib.rs"), &lib_bytes, None)
        .unwrap()
        .0
        .expect("file-level fp_v1_legacy");

    {
        let sdb = storage
            .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap();
        // Target anchored at older commit c1 (strict ancestor of c2)
        sdb.conn()
            .execute(
                "INSERT INTO memory_shards
                 (id, store_key, kind, statement, scope, trust, status, source_commit, recorded_branch,
                  evidence_raw, evidence_meta_json, corroboration_count, version, created_at, updated_at)
                 VALUES (?1, ?2, 'HIDDEN_INVARIANT',
                         'Calibration invariant for lib.rs sequence alpha',
                         'revision_bound', ?3, 'active', ?4, 'main', ?5, ?6, 1, 1, ?7, ?7)",
                params![
                    seed.tgt_id,
                    &ctx.store_key,
                    seed.tgt_trust,
                    &c1,
                    seed.tgt_ev_raw,
                    seed.tgt_ev_meta,
                    ts
                ],
            )
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, fp_v1_legacy, last_state)
                 VALUES (?1, ?2, 0, 'lib.rs', ?3, 'ANCHOR_UNCHANGED')",
                params![format!("anc_{}", seed.tgt_id), seed.tgt_id, &lib_fp],
            )
            .unwrap();

        // Suppressor anchored at newer commit c2 (descendant of c1)
        sdb.conn()
            .execute(
                "INSERT INTO memory_shards
                 (id, store_key, kind, statement, scope, trust, status, source_commit, recorded_branch,
                  evidence_raw, evidence_meta_json, corroboration_count, version, created_at, updated_at)
                 VALUES (?1, ?2, 'HIDDEN_INVARIANT',
                         'Calibration invariant for lib.rs sequence beta',
                         'revision_bound', ?3, 'active', ?4, 'main', ?5, ?6, 1, 1, ?7, ?7)",
                params![
                    seed.sup_id,
                    &ctx.store_key,
                    seed.sup_trust,
                    &c2,
                    seed.sup_ev_raw,
                    seed.sup_ev_meta,
                    ts
                ],
            )
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, fp_v1_legacy, last_state)
                 VALUES (?1, ?2, 0, 'lib.rs', ?3, 'ANCHOR_UNCHANGED')",
                params![format!("anc_{}", seed.sup_id), seed.sup_id, &lib_fp],
            )
            .unwrap();

        let conflict_rows: i64 = sdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_links WHERE link_type = 'conflicts_with'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(conflict_rows, 0, "{}: expected 0 conflicts_with rows", seed.case_label);
    }

    // Pre-link proof: BOTH shards are genuinely APPLICABLE, unconflicted recall candidates
    let mut prim = HashMap::new();
    prim.insert("lib.rs".to_string(), HashSet::new());
    let query = RecallQuery {
        repo_root: repo.clone(),
        primary_files: prim,
        include_preferences: true,
        limit: 10,
        ..Default::default()
    };
    let pre_recalled = recall_shards(&storage, &query).unwrap();
    assert_eq!(
        pre_recalled.len(),
        2,
        "{}: pre-link recall must return both candidates without truncation/stale drop",
        seed.case_label
    );
    for id in [seed.sup_id, seed.tgt_id] {
        let item = pre_recalled
            .iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("{}: pre-link recall missing {id}", seed.case_label));
        assert_eq!(item.applicability, "APPLICABLE");
        assert!(!item.conflict, "{}: pre-link candidate {id} unexpectedly in conflict", seed.case_label);
        assert!(item.conflict_partners.is_empty());
        assert!(!item.verification_tag.contains("[UNRESOLVED_CONFLICT]"));
    }

    // Insert ONLY supersedes_candidate (ZERO conflicts_with links)
    let (pre_shards, pre_links, sup_shard, tgt_shard) = {
        let sdb = storage
            .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_links (src_shard_id, dst_shard_id, link_type)
                 VALUES (?1, ?2, 'supersedes_candidate')",
                params![seed.sup_id, seed.tgt_id],
            )
            .unwrap();
        let (sh_snap, ln_snap) = snapshot_rank_guard_db(sdb.conn());
        let conflict_cnt = ln_snap
            .iter()
            .filter(|(_, _, lt)| lt == "conflicts_with")
            .count();
        assert_eq!(conflict_cnt, 0, "{}: must have zero persisted conflicts_with links", seed.case_label);
        assert_eq!(
            ln_snap,
            vec![(
                seed.sup_id.to_string(),
                seed.tgt_id.to_string(),
                "supersedes_candidate".to_string()
            )]
        );
        let loaded = priornoesis_memory::store::load_store_shards(sdb.conn(), &ctx.store_key).unwrap();
        let sup = loaded.iter().find(|s| s.id == seed.sup_id).unwrap().clone();
        let tgt = loaded.iter().find(|s| s.id == seed.tgt_id).unwrap().clone();
        assert!(sup.conflicts_with.is_empty() && tgt.conflicts_with.is_empty());
        assert_eq!(sup.supersedes_candidates, vec![seed.tgt_id.to_string()]);
        (sh_snap, ln_snap, sup, tgt)
    };

    let recalled = recall_shards(&storage, &query).unwrap();

    let (post_shards, post_links) = {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        snapshot_rank_guard_db(sdb.conn())
    };
    assert_eq!(post_shards, pre_shards, "{}: recall mutated raw shard rows", seed.case_label);
    assert_eq!(post_links, pre_links, "{}: recall mutated memory_links rows", seed.case_label);

    RankGuardRun {
        recalled,
        sup_shard,
        tgt_shard,
        pre_shards,
        post_shards,
        pre_links,
        post_links,
    }
}

#[test]
fn memory_02a_v2_a1_tentative_suppressor_blocked_by_rank_guard_without_conflict() {
    let run = run_recall_rank_guard_case(RankGuardSeed {
        case_label: "A1_tentative_vs_legacy_ev",
        sup_id: "mem_a1_tent_sup",
        sup_trust: "TENTATIVE",
        sup_ev_raw: "user_explicit",
        sup_ev_meta: "{}",
        tgt_id: "mem_a1_ev_tgt",
        tgt_trust: "EVIDENCE_VERIFIED",
        tgt_ev_raw: "test:suite_green",
        tgt_ev_meta: "{\"test_passed\":true}",
    });

    assert_eq!(effective_consumer_trust(&run.sup_shard), TrustTier::Tentative);
    assert!(!has_legacy_protected_authority(&run.sup_shard));
    assert!(!has_verified_l5_authority(&run.tgt_shard));
    assert!(has_legacy_protected_authority(&run.tgt_shard));
    assert_eq!(effective_consumer_trust(&run.tgt_shard), TrustTier::Tentative);
    assert_eq!(run.pre_shards, run.post_shards);
    assert_eq!(run.pre_links, run.post_links);

    assert_eq!(run.recalled.len(), 2, "rank guard must keep both candidates without suppressing target");
    let rec_sup = run.recalled.iter().find(|r| r.id == "mem_a1_tent_sup").unwrap();
    let rec_tgt = run.recalled.iter().find(|r| r.id == "mem_a1_ev_tgt").unwrap();

    assert!(rec_sup.conflict && rec_tgt.conflict);
    assert_eq!(rec_sup.conflict_partners, vec!["mem_a1_ev_tgt".to_string()]);
    assert_eq!(rec_tgt.conflict_partners, vec!["mem_a1_tent_sup".to_string()]);
    assert!(rec_sup.verification_tag.contains("[UNRESOLVED_CONFLICT]"));
    assert!(rec_tgt.verification_tag.contains("[UNRESOLVED_CONFLICT]"));
    assert_eq!(rec_tgt.trust, TrustTier::EvidenceVerified);
    assert_eq!(rec_tgt.effective_trust, TrustTier::Tentative);
    assert!(!rec_tgt.verified_l5_authority);
    assert!(rec_tgt
        .verification_tag
        .contains("[stored_claim_unreplayed; effective_trust=TENTATIVE]"));
}

#[test]
fn memory_02a_v2_a2_unreplayed_ev_suppressor_blocked_by_rank_guard_without_conflict() {
    let run = run_recall_rank_guard_case(RankGuardSeed {
        case_label: "A2_unreplayed_ev_vs_legacy_ev",
        sup_id: "mem_a2_ev_sup",
        sup_trust: "EVIDENCE_VERIFIED",
        sup_ev_raw: "test:new_unreplayed_claim",
        sup_ev_meta: "{\"test_passed\":true}",
        tgt_id: "mem_a2_ev_tgt",
        tgt_trust: "EVIDENCE_VERIFIED",
        tgt_ev_raw: "test:legacy_protected_claim",
        tgt_ev_meta: "{\"test_passed\":true}",
    });

    assert!(!has_verified_l5_authority(&run.sup_shard));
    assert_eq!(effective_consumer_trust(&run.sup_shard), TrustTier::Tentative);
    assert!(!has_verified_l5_authority(&run.tgt_shard));
    assert!(has_legacy_protected_authority(&run.tgt_shard));
    assert_eq!(effective_consumer_trust(&run.tgt_shard), TrustTier::Tentative);
    assert_eq!(run.pre_shards, run.post_shards);
    assert_eq!(run.pre_links, run.post_links);

    assert_eq!(
        run.recalled.len(),
        2,
        "unreplayed EVIDENCE_VERIFIED suppressor (effective rank 1) must NOT suppress protected EVIDENCE_VERIFIED target (protection rank 3)"
    );
    let rec_sup = run.recalled.iter().find(|r| r.id == "mem_a2_ev_sup").unwrap();
    let rec_tgt = run.recalled.iter().find(|r| r.id == "mem_a2_ev_tgt").unwrap();

    for r in [rec_sup, rec_tgt] {
        assert!(r.conflict);
        assert!(r.verification_tag.contains("[UNRESOLVED_CONFLICT]"));
        assert_eq!(r.trust, TrustTier::EvidenceVerified);
        assert_eq!(r.effective_trust, TrustTier::Tentative);
        assert!(!r.verified_l5_authority);
    }
    assert_eq!(rec_sup.conflict_partners, vec!["mem_a2_ev_tgt".to_string()]);
    assert_eq!(rec_tgt.conflict_partners, vec!["mem_a2_ev_sup".to_string()]);
}

#[test]
fn memory_02a_v2_a3_unreplayed_ev_suppressor_permits_eligible_tentative_target() {
    let run = run_recall_rank_guard_case(RankGuardSeed {
        case_label: "A3_unreplayed_ev_vs_tentative",
        sup_id: "mem_a3_ev_sup",
        sup_trust: "EVIDENCE_VERIFIED",
        sup_ev_raw: "test:unreplayed_sup",
        sup_ev_meta: "{\"test_passed\":true}",
        tgt_id: "mem_a3_tent_tgt",
        tgt_trust: "TENTATIVE",
        tgt_ev_raw: "user_explicit",
        tgt_ev_meta: "{}",
    });

    assert!(!has_verified_l5_authority(&run.sup_shard));
    assert_eq!(effective_consumer_trust(&run.sup_shard), TrustTier::Tentative);
    assert!(!has_legacy_protected_authority(&run.tgt_shard));
    assert_eq!(effective_consumer_trust(&run.tgt_shard), TrustTier::Tentative);
    assert_eq!(run.pre_shards, run.post_shards);
    assert_eq!(run.pre_links, run.post_links);

    assert_eq!(
        run.recalled.len(),
        1,
        "positive control: unreplayed EVIDENCE_VERIFIED suppressor (rank 1) must suppress eligible unprotected TENTATIVE target (rank 1)"
    );
    let rec_sup = &run.recalled[0];
    assert_eq!(rec_sup.id, "mem_a3_ev_sup");
    assert!(!rec_sup.conflict);
    assert!(rec_sup.conflict_partners.is_empty());
    assert!(!rec_sup.verification_tag.contains("[UNRESOLVED_CONFLICT]"));
    assert_eq!(rec_sup.trust, TrustTier::EvidenceVerified);
    assert_eq!(rec_sup.effective_trust, TrustTier::Tentative);
    assert!(!rec_sup.verified_l5_authority);

    // Persisted DB target row stays active and unsuperseded in storage
    let tgt_row = run.post_shards.iter().find(|r| r.0 == "mem_a3_tent_tgt").unwrap();
    assert_eq!(tgt_row.2, "active");
    assert_eq!(tgt_row.6, None);
}

#[test]
fn memory_02b_import_valid_portable_historical_and_non_active_positive_controls() {
    let tmp = TempDir::new().unwrap();
    let src_storage = setup_storage(&tmp.path().join("src"));
    let dst_storage = setup_storage(&tmp.path().join("dst"));
    let src_repo = tmp.path().join("src_repo");
    let dst_repo = tmp.path().join("dst_repo");
    let src_sha = init_git_repo(&src_repo);
    let _dst_sha = init_git_repo(&dst_repo);
    let resolver = priornoesis_symbol::LegacyV1Resolver::new();

    // Seed source repo with a real shard anchored to lib.rs
    let saved = upsert_memory_shard(
        &src_storage,
        &UpsertRequest {
            repo_root: src_repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Calibration sequence in lib.rs must remain deterministic".into(),
            anchors_raw: vec![("lib.rs".into(), Some("anchor_fn".into()))],
            evidence: Some(format!("commit:{src_sha}")),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    let exported = export_shards(&src_storage, &src_repo, true).unwrap();
    assert_eq!(exported.len(), 1);
    let mut s_present = exported[0].clone();
    s_present.id = "mem_02b_port_present".into();
    s_present.trust = TrustTier::OwnerConfirmed;
    s_present.evidence_raw = "forged_owner_claim".into();

    // Portable historical record referencing a file missing on dst machine, plus forged EVIDENCE_VERIFIED
    let mut s_missing = saved.shard.clone();
    s_missing.id = "mem_02b_port_missing".into();
    s_missing.trust = TrustTier::EvidenceVerified;
    s_missing.evidence_raw = "test:other_machine_suite_green".into();
    s_missing.anchors = vec![MemoryAnchor {
        anchor_id: "anc_02b_missing".into(),
        file_path: "portable_only/deleted_module.rs".into(),
        symbol_name: Some("legacy_hook".into()),
        canonical_key: None,
        signature_hash: None,
        fp_v1_legacy: None,
        fp_v2_ast: None,
        last_state: AnchorState::AnchorUnchanged,
    }];

    // Non-active archived historical record (short historical text allowed, no active live-file check)
    let mut s_archived = saved.shard.clone();
    s_archived.id = "mem_02b_hist_arch".into();
    s_archived.status = ShardStatus::Archived;
    s_archived.statement = "Old hint".into();
    s_archived.trust = TrustTier::ReferenceConfirmed;
    s_archived.anchors.clear();

    let rep = import_shards_detailed_with_resolver(
        &dst_storage,
        &dst_repo,
        &[s_present, s_missing, s_archived],
        &resolver,
    )
    .unwrap();
    assert!(rep.ok);
    assert_eq!(rep.imported_new, 3);
    assert_eq!(rep.skipped_duplicates, 0);
    assert_eq!(rep.rejected, 0);
    assert_eq!(rep.total, 3);

    let dst_ctx = priornoesis_core::git::resolve_store_context(&dst_repo);
    let sdb = dst_storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let loaded = priornoesis_memory::store::load_store_shards(sdb.conn(), &dst_ctx.store_key).unwrap();
    assert_eq!(loaded.len(), 3);
    for sh in &loaded {
        assert_eq!(sh.trust, TrustTier::Tentative, "import must not mint elevated trust for {}", sh.id);
        assert!(!has_verified_l5_authority(sh));
        assert_eq!(sh.evidence_meta["imported"], true);
        assert!(sh.evidence_meta.get("imported_original_trust").is_some());
    }
    let sh_present = loaded.iter().find(|s| s.id == "mem_02b_port_present").unwrap();
    assert_eq!(sh_present.anchors[0].last_state, AnchorState::AnchorUnchanged);

    let sh_missing = loaded.iter().find(|s| s.id == "mem_02b_port_missing").unwrap();
    assert_eq!(
        sh_missing.anchors[0].last_state,
        AnchorState::TargetRemoved,
        "portable record referencing missing file must record TARGET_REMOVED honestly"
    );

    // TargetRemoved and Archived records must NOT surface as verified/active recall items
    let mut prim = HashMap::new();
    prim.insert("portable_only/deleted_module.rs".to_string(), HashSet::new());
    let rec = recall_shards(
        &dst_storage,
        &RecallQuery {
            repo_root: dst_repo,
            primary_files: prim,
            include_preferences: true,
            limit: 10,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(rec.is_empty());
}

#[test]
fn memory_02b_import_rejects_active_content_and_anchor_bypasses_atomically() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);
    let ctx = priornoesis_core::git::resolve_store_context(&repo);
    let resolver = priornoesis_symbol::LegacyV1Resolver::new();

    let base_valid = || MemoryShard {
        id: "mem_02b_canary_valid".into(),
        store_key: "other_machine_store".into(),
        kind: ShardKind::OwnerPreference,
        statement: "Always keep generated indexes outside tracked files".into(),
        scope: ShardScope::Repository,
        trust: TrustTier::Tentative,
        status: ShardStatus::Active,
        source_commit: None,
        recorded_branch: Some("main".into()),
        evidence_raw: "user_explicit".into(),
        evidence_meta: json!({}),
        corroboration_count: 1,
        version: 1,
        superseded_by: None,
        created_at: 1_700_000_000.0,
        updated_at: 1_700_000_000.0,
        anchors: vec![],
        conflicts_with: vec![],
        supersedes_candidates: vec![],
        supersedes: vec![],
    };

    let make_invalid_cases = || -> Vec<(&'static str, MemoryShard)> {
        let mut short_stmt = base_valid();
        short_stmt.id = "mem_bad_short".into();
        short_stmt.statement = "too short".into();

        let mut long_stmt = base_valid();
        long_stmt.id = "mem_bad_long".into();
        long_stmt.statement = "x".repeat(321);

        let mut eph_stmt = base_valid();
        eph_stmt.id = "mem_bad_eph".into();
        eph_stmt.statement = "todo: run cargo test later in this repo".into();

        let mut nul_stmt = base_valid();
        nul_stmt.id = "mem_bad_nul".into();
        nul_stmt.statement = "Valid prefix \0 forbidden nul byte here".into();

        let mut no_anchor_inv = base_valid();
        no_anchor_inv.id = "mem_bad_no_anc_inv".into();
        no_anchor_inv.kind = ShardKind::HiddenInvariant;

        let mut no_anchor_dead = base_valid();
        no_anchor_dead.id = "mem_bad_no_anc_dead".into();
        no_anchor_dead.kind = ShardKind::CostlyDeadEnd;

        let mut abs_anchor = base_valid();
        abs_anchor.id = "mem_bad_abs".into();
        abs_anchor.anchors = vec![MemoryAnchor {
            anchor_id: "".into(),
            file_path: "/etc/passwd".into(),
            symbol_name: None,
            canonical_key: None,
            signature_hash: None,
            fp_v1_legacy: None,
            fp_v2_ast: None,
            last_state: AnchorState::AnchorUnchanged,
        }];

        let mut trav_anchor = base_valid();
        trav_anchor.id = "mem_bad_trav".into();
        trav_anchor.anchors = vec![MemoryAnchor {
            anchor_id: "".into(),
            file_path: "../outside.rs".into(),
            symbol_name: None,
            canonical_key: None,
            signature_hash: None,
            fp_v1_legacy: None,
            fp_v2_ast: None,
            last_state: AnchorState::AnchorUnchanged,
        }];

        let mut win_anchor = base_valid();
        win_anchor.id = "mem_bad_win".into();
        win_anchor.anchors = vec![MemoryAnchor {
            anchor_id: "".into(),
            file_path: r"C:\repo\lib.rs".into(),
            symbol_name: None,
            canonical_key: None,
            signature_hash: None,
            fp_v1_legacy: None,
            fp_v2_ast: None,
            last_state: AnchorState::AnchorUnchanged,
        }];

        let mut ord_sig = base_valid();
        ord_sig.id = "mem_bad_ord".into();
        ord_sig.anchors = vec![MemoryAnchor {
            anchor_id: "".into(),
            file_path: "lib.rs".into(),
            symbol_name: Some("f".into()),
            canonical_key: None,
            signature_hash: Some("00112233_2".into()),
            fp_v1_legacy: None,
            fp_v2_ast: None,
            last_state: AnchorState::AnchorUnchanged,
        }];

        let mut empty_arch = base_valid();
        empty_arch.id = "mem_bad_arch_empty".into();
        empty_arch.status = ShardStatus::Archived;
        empty_arch.statement = "   ".into();

        vec![
            ("short", short_stmt),
            ("long", long_stmt),
            ("ephemeral", eph_stmt),
            ("nul", nul_stmt),
            ("missing_anchor_invariant", no_anchor_inv),
            ("missing_anchor_deadend", no_anchor_dead),
            ("abs_path", abs_anchor),
            ("traversal_path", trav_anchor),
            ("win_drive", win_anchor),
            ("ordinal_sig", ord_sig),
            ("empty_archived", empty_arch),
        ]
    };

    for (label, bad) in make_invalid_cases() {
        let valid = base_valid();
        let err = import_shards_detailed_with_resolver(&storage, &repo, &[valid, bad], &resolver)
            .unwrap_err();
        assert!(
            matches!(err, priornoesis_memory::MemoryError::InvalidInput(_)),
            "case {label} expected InvalidInput, got {err}"
        );
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let cnt: i64 = sdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_shards WHERE store_key = ?1",
                params![&ctx.store_key],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cnt, 0, "case {label} must roll back valid canary shard atomically");
    }

    // Conflicting duplicate shard ID within same batch must fail atomically
    let dup1 = base_valid();
    let mut dup2 = base_valid();
    dup2.statement = "Always write indexes inside external directory instead".into();
    let err_dup = import_shards_detailed_with_resolver(&storage, &repo, &[dup1, dup2], &resolver)
        .unwrap_err();
    assert!(err_dup.to_string().contains("conflicting duplicate shard id"));
}

#[test]
fn memory_02b_import_preserves_duplicates_conflicts_cas_legacy_and_foreign_isolation() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo_a = tmp.path().join("repo_a");
    let repo_b = tmp.path().join("repo_b");
    init_git_repo(&repo_a);
    init_git_repo(&repo_b);
    let ctx_a = priornoesis_core::git::resolve_store_context(&repo_a);
    let ctx_b = priornoesis_core::git::resolve_store_context(&repo_b);
    let resolver = priornoesis_symbol::LegacyV1Resolver::new();
    let old_ts = priornoesis_core::now_unix_secs() - (60.0 * 86_400.0);

    // Seed repo_a with legacy EVIDENCE_VERIFIED + active positive shard, and repo_b with foreign shard
    {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_shards
                 (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
                  corroboration_count, version, created_at, updated_at)
                 VALUES ('mem_leg_02b', ?1, 'HIDDEN_INVARIANT',
                         'Legacy EVIDENCE_VERIFIED protection invariant in lib.rs',
                         'repository', 'EVIDENCE_VERIFIED', 'active', 'test:old_green',
                         '{\"test_passed\":true}', 1, 1, ?2, ?2)",
                params![&ctx_a.store_key, old_ts],
            )
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, last_state)
                 VALUES ('anc_leg_02b', 'mem_leg_02b', 0, 'lib.rs', 'ANCHOR_UNCHANGED')",
                [],
            )
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_shards
                 (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
                  corroboration_count, version, created_at, updated_at)
                 VALUES ('mem_foreign_02b', ?1, 'OWNER_PREFERENCE',
                         'Foreign repo rule that belongs strictly to repo_b',
                         'repository', 'TENTATIVE', 'active', 'user_explicit', '{}', 1, 1, ?2, ?2)",
                params![&ctx_b.store_key, old_ts],
            )
            .unwrap();
    }
    let existing_res = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo_a.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Always validate checksums before processing bundles".into(),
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

    let rev_before: i64 = storage
        .open_state_db(LockWaitBudget::DEFAULT_RECALL)
        .unwrap()
        .conn()
        .query_row(
            "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
            params![&ctx_a.store_key],
            |r| r.get(0),
        )
        .unwrap();

    let mut opposing = existing_res.shard.clone();
    opposing.id = "mem_02b_opposing".into();
    opposing.statement = "Never validate checksums before processing bundles".into();
    let dup_existing = existing_res.shard.clone();

    let rep1 = import_shards_detailed_with_resolver(
        &storage,
        &repo_a,
        &[opposing.clone(), dup_existing],
        &resolver,
    )
    .unwrap();
    assert_eq!(rep1.imported_new, 1);
    assert_eq!(rep1.skipped_duplicates, 1);
    assert_eq!(rep1.conflicting_detected, 1);
    assert_eq!(rep1.conflicting_ids, vec!["mem_02b_opposing".to_string()]);
    assert_eq!(rep1.duplicate_ids, vec![existing_res.shard.id.clone()]);

    let rev_after1: i64 = storage
        .open_state_db(LockWaitBudget::DEFAULT_RECALL)
        .unwrap()
        .conn()
        .query_row(
            "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
            params![&ctx_a.store_key],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rev_after1, rev_before + 1);

    // Pure duplicate re-import must NOT bump namespace revision
    let rep2 = import_shards(&storage, &repo_a, std::slice::from_ref(&opposing)).unwrap();
    assert_eq!(rep2.0, 0);
    let rev_after2: i64 = storage
        .open_state_db(LockWaitBudget::DEFAULT_RECALL)
        .unwrap()
        .conn()
        .query_row(
            "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
            params![&ctx_a.store_key],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rev_after2, rev_after1);

    // Cross-namespace ID collision with foreign repo_b must fail atomically without leaking foreign path
    let mut good_new = existing_res.shard.clone();
    good_new.id = "mem_02b_should_rollback".into();
    good_new.statement = "Keep backup tarballs out of source repository root".into();
    let mut collide = existing_res.shard.clone();
    collide.id = "mem_foreign_02b".into();
    collide.statement = "Overwrite attempt targeting foreign shard identifier".into();

    let err = import_shards_detailed_with_resolver(&storage, &repo_a, &[good_new, collide], &resolver)
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("another repository namespace"), "msg={msg}");
    assert!(!msg.contains(&repo_b.to_string_lossy().into_owned()), "must not leak foreign path");

    // Verify rollback, intact foreign record, and untouched legacy EVIDENCE_VERIFIED protection
    let sdb_end = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let rollback_cnt: i64 = sdb_end
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memory_shards WHERE id = 'mem_02b_should_rollback'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rollback_cnt, 0);
    let shards_a = priornoesis_memory::store::load_store_shards(sdb_end.conn(), &ctx_a.store_key).unwrap();
    let leg = shards_a.iter().find(|s| s.id == "mem_leg_02b").unwrap();
    assert!(has_legacy_protected_authority(leg));
    assert!(!has_verified_l5_authority(leg));
}

#[test]
fn memory_02b_parse_import_jsonl_rejects_malformed_lines_without_leaking_secrets() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);
    let saved = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo,
            kind: ShardKind::OwnerPreference,
            statement: "Always format JSONL outputs cleanly with UTF-8".into(),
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
    let valid_line = serde_json::to_string(&saved.shard).unwrap();
    assert!(parse_import_jsonl("").unwrap().is_empty());
    assert!(parse_import_jsonl("   \n\t\n").unwrap().is_empty());
    assert_eq!(parse_import_jsonl(&format!("{valid_line}\n\n")).unwrap().len(), 1);

    let mixed = format!(
        "{valid_line}\n\n{{\"id\":\"SECRET_CANARY_DO_NOT_LEAK_02B\", malformed\n"
    );
    let err = parse_import_jsonl(&mixed).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("line 3"), "msg={msg}");
    assert!(msg.contains("column"), "msg={msg}");
    assert!(
        !msg.contains("SECRET_CANARY_DO_NOT_LEAK_02B"),
        "parser error leaked raw rejected content: {msg}"
    );
}

struct R1CompatSpyResolver {
    inner: priornoesis_symbol::LegacyV1Resolver,
    verify_calls: std::sync::atomic::AtomicUsize,
    force_unavailable: bool,
    emitted_blank_fp2: Option<String>,
}

impl R1CompatSpyResolver {
    fn new() -> Self {
        Self {
            inner: priornoesis_symbol::LegacyV1Resolver::new(),
            verify_calls: std::sync::atomic::AtomicUsize::new(0),
            force_unavailable: false,
            emitted_blank_fp2: None,
        }
    }
}

impl priornoesis_symbol::SymbolResolver for R1CompatSpyResolver {
    fn resolve(
        &self,
        code_root: &Path,
        key: &priornoesis_symbol::SymbolKey,
    ) -> Result<priornoesis_symbol::ResolvedSymbol, priornoesis_symbol::ResolveError> {
        self.inner.resolve(code_root, key)
    }

    fn fingerprint(
        &self,
        key: &priornoesis_symbol::SymbolKey,
        source_bytes: &[u8],
    ) -> Result<priornoesis_symbol::Fingerprint, priornoesis_symbol::ResolveError> {
        self.inner.fingerprint(key, source_bytes)
    }
}

impl priornoesis_symbol::AnchorResolver for R1CompatSpyResolver {
    fn build_anchor_from_bytes(
        &self,
        rel_path: &str,
        source_bytes: &[u8],
        symbol_hint: Option<&str>,
    ) -> Result<priornoesis_symbol::ResolvedAnchorSpec, priornoesis_symbol::ResolveError> {
        let mut spec = self
            .inner
            .build_anchor_from_bytes(rel_path, source_bytes, symbol_hint)?;
        if let Some(ref blank_fp2) = self.emitted_blank_fp2 {
            spec.fp_v2_ast = Some(blank_fp2.clone());
        }
        Ok(spec)
    }

    fn verify_anchor_bytes(
        &self,
        input: &priornoesis_symbol::AnchorVerifyInput<'_>,
        source_bytes: &[u8],
    ) -> priornoesis_symbol::AnchorVerification {
        self.verify_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.force_unavailable {
            return priornoesis_symbol::AnchorVerification {
                state: AnchorState::VerificationUnavailable,
                upgrade: None,
            };
        }
        self.inner.verify_anchor_bytes(input, source_bytes)
    }

    fn is_ast_v2_compatible(&self, raw_fp_v2: &str) -> bool {
        raw_fp_v2.starts_with("ast-v2:valid:")
    }

    fn matches_relocation_candidate(
        &self,
        input: &priornoesis_symbol::AnchorVerifyInput<'_>,
        candidate_rel_path: &str,
        candidate_bytes: &[u8],
    ) -> Option<Option<String>> {
        self.inner
            .matches_relocation_candidate(input, candidate_rel_path, candidate_bytes)
    }
}

#[test]
fn memory_02b_r1_material_equivalence_and_truthful_existing_id_outcomes() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo_a = tmp.path().join("repo_a");
    let repo_b = tmp.path().join("repo_b");
    let sha1 = init_git_repo(&repo_a);
    init_git_repo(&repo_b);
    let resolver = R1CompatSpyResolver::new();
    let ctx_a = priornoesis_core::git::resolve_store_context(&repo_a);

    let base_shard = MemoryShard {
        id: "mem_r1_equiv_01".into(),
        store_key: "origin_store".into(),
        kind: ShardKind::HiddenInvariant,
        statement: "Validate checksum order before committing index manifests".into(),
        scope: ShardScope::RevisionBound,
        trust: TrustTier::OwnerConfirmed,
        status: ShardStatus::Active,
        source_commit: Some(sha1.clone()),
        recorded_branch: Some("main".into()),
        evidence_raw: "commit_verified".into(),
        evidence_meta: json!({"origin": "alpha"}),
        corroboration_count: 3,
        version: 2,
        superseded_by: None,
        created_at: 1_700_000_000.0,
        updated_at: 1_700_000_010.0,
        anchors: vec![MemoryAnchor {
            anchor_id: "".into(),
            file_path: "lib.rs".into(),
            symbol_name: Some("anchor_fn".into()),
            canonical_key: Some("lib.rs::anchor_fn#function".into()),
            signature_hash: Some("sig:aaaa1111".into()),
            fp_v1_legacy: None,
            fp_v2_ast: Some("ast-v2:valid:00112233".into()),
            last_state: AnchorState::AnchorUnchanged,
        }],
        conflicts_with: vec![],
        supersedes_candidates: vec![],
        supersedes: vec![],
    };

    // Equivalent copy differing ONLY in receiver-side/non-material fields and formatting
    let mut equiv_copy = base_shard.clone();
    equiv_copy.store_key = "another_origin_store".into();
    equiv_copy.trust = TrustTier::Tentative;
    equiv_copy.corroboration_count = 99;
    equiv_copy.version = 7;
    equiv_copy.created_at = 1_700_009_999.0;
    equiv_copy.updated_at = 1_700_009_999.0;
    equiv_copy.anchors[0].file_path = "./lib.rs".into();
    equiv_copy.anchors[0].last_state = AnchorState::CodeModifiedSinceSaved;

    // 1. Legitimate batch with equivalent repeat -> 1 imported, 1 skipped_duplicate, 0 divergent
    let rep_first = import_shards_detailed_with_resolver(
        &storage,
        &repo_a,
        &[base_shard.clone(), equiv_copy.clone()],
        &resolver,
    )
    .unwrap();
    assert_eq!(rep_first.imported_new, 1);
    assert_eq!(rep_first.skipped_duplicates, 1);
    assert_eq!(rep_first.skipped_divergent_existing, 0);
    assert_eq!(rep_first.duplicate_ids, vec!["mem_r1_equiv_01".to_string()]);
    assert!(rep_first.divergent_existing_ids.is_empty());

    // 2. Materially divergent within-batch IDs MUST be rejected atomically across all new material fields
    let mut div_fp2 = base_shard.clone();
    div_fp2.id = "mem_r1_batch_div".into();
    let mut div_fp2_b = div_fp2.clone();
    div_fp2_b.anchors[0].fp_v2_ast = Some("ast-v2:valid:99998888".into());

    let mut div_sig = div_fp2.clone();
    div_sig.anchors[0].signature_hash = Some("sig:bbbb2222".into());

    let mut div_commit = div_fp2.clone();
    div_commit.source_commit = Some("deadbeef1234".into());

    let mut div_branch = div_fp2.clone();
    div_branch.recorded_branch = Some("release-2".into());

    let mut div_sup = div_fp2.clone();
    div_sup.superseded_by = Some("mem_other_sup".into());

    for (label, rhs) in [
        ("fp_v2_ast", div_fp2_b),
        ("signature_hash", div_sig),
        ("source_commit", div_commit),
        ("recorded_branch", div_branch),
        ("superseded_by", div_sup),
    ] {
        let err = import_shards_detailed_with_resolver(
            &storage,
            &repo_a,
            &[div_fp2.clone(), rhs],
            &resolver,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("conflicting duplicate shard id"),
            "batch divergence ({label}) should refuse atomically, got {err}"
        );
    }

    // 3. Re-importing legitimate equivalent copy matches existing DB row -> skipped_duplicates=1
    let rev_before: i64 = storage
        .open_state_db(LockWaitBudget::DEFAULT_RECALL)
        .unwrap()
        .conn()
        .query_row(
            "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
            params![&ctx_a.store_key],
            |r| r.get(0),
        )
        .unwrap();
    let rep_repeat = import_shards_detailed_with_resolver(
        &storage,
        &repo_a,
        std::slice::from_ref(&equiv_copy),
        &resolver,
    )
    .unwrap();
    assert_eq!(rep_repeat.imported_new, 0);
    assert_eq!(rep_repeat.skipped_duplicates, 1);
    assert_eq!(rep_repeat.skipped_divergent_existing, 0);

    // 4. Same-namespace existing ID with divergent material fields -> skipped_divergent_existing (no overwrite!)
    let mut divergent_existing = base_shard.clone();
    divergent_existing.anchors[0].fp_v2_ast = Some("ast-v2:valid:different_ast".into());
    divergent_existing.source_commit = Some("abcdef123456".into());
    let rep_div = import_shards_detailed_with_resolver(
        &storage,
        &repo_a,
        &[divergent_existing.clone(), divergent_existing],
        &resolver,
    )
    .unwrap();
    assert_eq!(rep_div.imported_new, 0);
    assert_eq!(rep_div.skipped_duplicates, 0);
    assert_eq!(rep_div.skipped_divergent_existing, 2);
    assert_eq!(
        rep_div.divergent_existing_ids,
        vec![
            "mem_r1_equiv_01".to_string(),
            "mem_r1_equiv_01".to_string()
        ]
    );
    assert!(rep_div.duplicate_ids.is_empty());

    // Stored shard stays unchanged, namespace revision untouched, trust stays TENTATIVE
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let rev_after: i64 = sdb
        .conn()
        .query_row(
            "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
            params![&ctx_a.store_key],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rev_after, rev_before);
    let stored = priornoesis_memory::store::load_store_shards(sdb.conn(), &ctx_a.store_key).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].trust, TrustTier::Tentative);
    assert_eq!(stored[0].source_commit.as_deref(), Some(sha1.as_str()));
    assert_eq!(
        stored[0].anchors[0].fp_v2_ast.as_deref(),
        Some("ast-v2:valid:00112233")
    );

    // 5. Foreign namespace collision fails atomically
    let mut foreign_collide = base_shard;
    foreign_collide.id = "mem_r1_equiv_01".into();
    let mut fresh_b = equiv_copy;
    fresh_b.id = "mem_r1_b_fresh".into();
    let err_foreign = import_shards_detailed_with_resolver(
        &storage,
        &repo_b,
        &[fresh_b, foreign_collide],
        &resolver,
    )
    .unwrap_err();
    assert!(err_foreign.to_string().contains("another repository namespace"));
    let ctx_b = priornoesis_core::git::resolve_store_context(&repo_b);
    assert!(priornoesis_memory::store::load_store_shards(sdb.conn(), &ctx_b.store_key)
        .unwrap()
        .is_empty());
}

#[test]
fn memory_02b_r1_transactional_conflict_and_existing_id_snapshot_under_concurrent_write() {
    let tmp = TempDir::new().unwrap();
    let storage = Arc::new(setup_storage(tmp.path()));
    let repo = tmp.path().join("repo_conc");
    init_git_repo(&repo);
    let resolver = priornoesis_symbol::LegacyV1Resolver::new();

    // Initialize schema once before concurrent threads contend on state.sqlite
    let seed = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Initial unrelated seed shard for schema setup".into(),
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
    assert!(seed.ok);

    let ctx = priornoesis_core::git::resolve_store_context(&repo);
    let barrier = Arc::new(Barrier::new(2));
    let storage_t1 = Arc::clone(&storage);
    let barrier_t1 = Arc::clone(&barrier);
    let store_key_t1 = ctx.store_key.clone();

    let t1 = std::thread::spawn(move || {
        let mut sdb = storage_t1
            .open_state_db(LockWaitBudget::ExplicitWriteMs(5000))
            .unwrap();
        let tx = sdb
            .conn_mut()
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        // Release barrier ONLY AFTER acquiring exclusive BEGIN IMMEDIATE write lock
        barrier_t1.wait();
        std::thread::sleep(std::time::Duration::from_millis(60));
        let now = priornoesis_core::now_unix_secs();
        tx.execute(
            "INSERT INTO memory_shards
             (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
              corroboration_count, version, created_at, updated_at)
             VALUES ('mem_r1_conc_pos', ?1, 'OWNER_PREFERENCE',
                     'Always enforce strict import batch validation',
                     'repository', 'TENTATIVE', 'active', 'user_explicit', '{}', 1, 1, ?2, ?2)",
            params![&store_key_t1, now],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO memory_shards
             (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
              corroboration_count, version, created_at, updated_at)
             VALUES ('mem_r1_conc_id', ?1, 'OWNER_PREFERENCE',
                     'Original concurrently inserted owner constraint',
                     'repository', 'TENTATIVE', 'active', 'user_explicit', '{}', 1, 1, ?2, ?2)",
            params![&store_key_t1, now],
        )
        .unwrap();
        tx.execute(
            "UPDATE memory_store_revisions SET revision = revision + 1, updated_at = ?2 WHERE store_key = ?1",
            params![&store_key_t1, now],
        )
        .unwrap();
        tx.commit().unwrap();
    });

    barrier.wait();
    // Thread 2 enters import AFTER t1 owns BEGIN IMMEDIATE; t1's rows were invisible pre-tx,
    // so only a post-lock transactional snapshot observes both opposing polarity & existing divergent ID.
    let imp_opposing = MemoryShard {
        id: "mem_r1_conc_neg".into(),
        store_key: "other".into(),
        kind: ShardKind::OwnerPreference,
        statement: "Never enforce strict import batch validation".into(),
        scope: ShardScope::Repository,
        trust: TrustTier::Tentative,
        status: ShardStatus::Active,
        source_commit: None,
        recorded_branch: None,
        evidence_raw: "user_explicit".into(),
        evidence_meta: json!({}),
        corroboration_count: 1,
        version: 1,
        superseded_by: None,
        created_at: 1_700_000_000.0,
        updated_at: 1_700_000_000.0,
        anchors: vec![],
        conflicts_with: vec![],
        supersedes_candidates: vec![],
        supersedes: vec![],
    };
    let mut imp_div_race = imp_opposing.clone();
    imp_div_race.id = "mem_r1_conc_id".into();
    imp_div_race.statement = "Divergent concurrent import attempting same shard identifier".into();

    let rep = import_shards_detailed_with_resolver(
        &storage,
        &repo,
        &[imp_opposing, imp_div_race],
        &resolver,
    )
    .unwrap();
    t1.join().unwrap();

    assert_eq!(rep.imported_new, 1);
    assert_eq!(rep.conflicting_detected, 1);
    assert_eq!(rep.conflicting_ids, vec!["mem_r1_conc_neg".to_string()]);
    assert_eq!(rep.skipped_divergent_existing, 1);
    assert_eq!(rep.divergent_existing_ids, vec!["mem_r1_conc_id".to_string()]);
    assert_eq!(rep.skipped_duplicates, 0);
}

#[test]
fn memory_02b_r1_imported_anchor_containment_and_outcome_distinction() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_cont");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret_probe.rs"), "pub fn secret_probe() {}\n").unwrap();
    init_git_repo(&repo);
    std::fs::create_dir_all(repo.join("sub_dir")).unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            outside.join("secret_probe.rs"),
            repo.join("leaf_escape.rs"),
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, repo.join("link_dir")).unwrap();
    }

    let make_anchored = |id: &str, path: &str, sym: Option<&str>| MemoryShard {
        id: id.into(),
        store_key: "src_sk".into(),
        kind: ShardKind::HiddenInvariant,
        statement: "Containment invariant across repository anchor targets".into(),
        scope: ShardScope::Repository,
        trust: TrustTier::Tentative,
        status: ShardStatus::Active,
        source_commit: None,
        recorded_branch: None,
        evidence_raw: "user_explicit".into(),
        evidence_meta: json!({}),
        corroboration_count: 1,
        version: 1,
        superseded_by: None,
        created_at: 1_700_000_000.0,
        updated_at: 1_700_000_000.0,
        anchors: vec![MemoryAnchor {
            anchor_id: "".into(),
            file_path: path.into(),
            symbol_name: sym.map(ToString::to_string),
            canonical_key: None,
            signature_hash: None,
            fp_v1_legacy: None,
            fp_v2_ast: None,
            last_state: AnchorState::AnchorUnchanged,
        }],
        conflicts_with: vec![],
        supersedes_candidates: vec![],
        supersedes: vec![],
    };

    // 1. Distinguish local present (AnchorUnchanged), genuine missing (TargetRemoved), and unavailable
    let spy_ok = R1CompatSpyResolver::new();
    let present_spec = priornoesis_symbol::AnchorResolver::build_anchor_from_bytes(
        &spy_ok,
        "lib.rs",
        &std::fs::read(repo.join("lib.rs")).unwrap(),
        Some("anchor_fn"),
    )
    .unwrap();
    let mut s_present = make_anchored("mem_r1_cont_present", "lib.rs", Some("anchor_fn"));
    s_present.anchors[0].fp_v1_legacy = present_spec.fp_v1_legacy;
    let s_missing = make_anchored("mem_r1_cont_missing", "portable_absent/old.rs", Some("old_fn"));
    let rep_pos = import_shards_detailed_with_resolver(
        &storage,
        &repo,
        &[s_present, s_missing],
        &spy_ok,
    )
    .unwrap();
    assert_eq!(rep_pos.imported_new, 2);
    assert_eq!(
        spy_ok.verify_calls.load(std::sync::atomic::Ordering::SeqCst),
        1
    );

    let mut spy_unavail = R1CompatSpyResolver::new();
    spy_unavail.force_unavailable = true;
    let s_unavail = make_anchored("mem_r1_cont_unavail", "lib.rs", Some("anchor_fn"));
    import_shards_detailed_with_resolver(&storage, &repo, &[s_unavail], &spy_unavail).unwrap();

    let ctx = priornoesis_core::git::resolve_store_context(&repo);
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let loaded = priornoesis_memory::store::load_store_shards(sdb.conn(), &ctx.store_key).unwrap();
    assert_eq!(
        loaded.iter().find(|s| s.id == "mem_r1_cont_present").unwrap().anchors[0].last_state,
        AnchorState::AnchorUnchanged
    );
    assert_eq!(
        loaded.iter().find(|s| s.id == "mem_r1_cont_missing").unwrap().anchors[0].last_state,
        AnchorState::TargetRemoved
    );
    assert_eq!(
        loaded.iter().find(|s| s.id == "mem_r1_cont_unavail").unwrap().anchors[0].last_state,
        AnchorState::VerificationUnavailable
    );

    // 2. Containment failures (directory target + Unix external symlinks) must fail atomically with 0 reads
    let pre_count = loaded.len();
    let spy_neg = R1CompatSpyResolver::new();
    let valid_canary = make_anchored("mem_r1_cont_rollback_canary", "lib.rs", Some("anchor_fn"));

    let mut bad_paths = vec!["sub_dir"];
    if cfg!(unix) {
        bad_paths.push("leaf_escape.rs");
        bad_paths.push("link_dir/secret_probe.rs");
    }
    for bad_path in bad_paths {
        spy_neg
            .verify_calls
            .store(0, std::sync::atomic::Ordering::SeqCst);
        let escape_shard = make_anchored("mem_r1_cont_escape_id", bad_path, Some("secret_probe"));
        // Verify standalone escape fails before resolver ever inspects any bytes
        let err_solo = import_shards_detailed_with_resolver(
            &storage,
            &repo,
            std::slice::from_ref(&escape_shard),
            &spy_neg,
        )
        .unwrap_err();
        let msg = err_solo.to_string();
        assert!(msg.contains("containment check"), "bad_path={bad_path} msg={msg}");
        assert!(!msg.contains("secret_probe"), "error leaked target name: {msg}");
        assert_eq!(
            spy_neg.verify_calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "resolver must never inspect external symlink bytes for {bad_path}"
        );

        // Verify mixed [valid_canary, escape_shard] rolls back valid_canary atomically
        let err_mixed = import_shards_detailed_with_resolver(
            &storage,
            &repo,
            &[valid_canary.clone(), escape_shard],
            &spy_neg,
        )
        .unwrap_err();
        assert!(err_mixed.to_string().contains("containment check"));
        let post_shards = priornoesis_memory::store::load_store_shards(sdb.conn(), &ctx.store_key).unwrap();
        assert_eq!(post_shards.len(), pre_count, "failed containment must roll back atomically");
    }
}

#[test]
fn memory_02b_r1_structural_error_nondisclosure_and_shared_validation_compat() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo_a = tmp.path().join("repo_nd_a");
    let repo_b = tmp.path().join("repo_nd_b");
    let sha = init_git_repo(&repo_a);
    init_git_repo(&repo_b);

    let canaries = [
        "CANARY_SHARD_SECRET_R1",
        "CANARY_ANCHOR_SECRET_R1",
        "CANARY_FP_V2_SECRET_R1",
        "CANARY_CKEY_SECRET_R1",
        "CANARY_SHASH_SECRET_R1",
        "CANARY_STMT_SECRET_R1",
        "CANARY_PATH_SECRET_R1",
    ];
    let assert_no_canary = |label: &str, err_msg: &str| {
        assert!(!err_msg.is_empty(), "{label}: empty error");
        for c in canaries {
            assert!(
                !err_msg.contains(c),
                "{label} leaked raw canary '{c}' in error: {err_msg}"
            );
        }
    };

    let base = || MemoryShard {
        id: "CANARY_SHARD_SECRET_R1".into(),
        store_key: "sk".into(),
        kind: ShardKind::OwnerPreference,
        statement: "Valid statement carrying CANARY_STMT_SECRET_R1 safely inside text".into(),
        scope: ShardScope::Repository,
        trust: TrustTier::Tentative,
        status: ShardStatus::Active,
        source_commit: None,
        recorded_branch: None,
        evidence_raw: "user_explicit".into(),
        evidence_meta: json!({}),
        corroboration_count: 1,
        version: 1,
        superseded_by: None,
        created_at: 1_700_000_000.0,
        updated_at: 1_700_000_000.0,
        anchors: vec![],
        conflicts_with: vec![],
        supersedes_candidates: vec![],
        supersedes: vec![],
    };

    let spy = R1CompatSpyResolver::new();

    // Section 7A: Check all structural rejection paths do NOT echo raw canary values
    let mut bad_cases: Vec<(&'static str, Vec<MemoryShard>)> = Vec::new();

    let mut bad_id_ws = base();
    bad_id_ws.id = "CANARY_SHARD_SECRET_R1 with space".into();
    bad_cases.push(("bad_id_ws", vec![bad_id_ws]));

    let mut bad_ts = base();
    bad_ts.created_at = -5.0;
    bad_cases.push(("neg_created_at", vec![bad_ts]));

    let mut bad_short = base();
    bad_short.statement = "short".into();
    bad_cases.push(("short_active", vec![bad_short]));

    let mut bad_nul = base();
    bad_nul.statement = "CANARY_STMT_SECRET_R1\0bad".into();
    bad_cases.push(("nul_active", vec![bad_nul]));

    let mut bad_arch_nul = base();
    bad_arch_nul.status = ShardStatus::Archived;
    bad_arch_nul.statement = "CANARY_STMT_SECRET_R1\0arch".into();
    bad_cases.push(("nul_archived", vec![bad_arch_nul]));

    let mut bad_no_anc = base();
    bad_no_anc.kind = ShardKind::HiddenInvariant;
    bad_cases.push(("missing_kind_anchor", vec![bad_no_anc]));

    let mut bad_abs = base();
    bad_abs.anchors = vec![MemoryAnchor {
        anchor_id: "CANARY_ANCHOR_SECRET_R1".into(),
        file_path: "/tmp/CANARY_PATH_SECRET_R1.rs".into(),
        symbol_name: None,
        canonical_key: None,
        signature_hash: None,
        fp_v1_legacy: None,
        fp_v2_ast: None,
        last_state: AnchorState::AnchorUnchanged,
    }];
    bad_cases.push(("abs_path", vec![bad_abs]));

    let mut bad_trav = base();
    bad_trav.anchors = vec![MemoryAnchor {
        anchor_id: "CANARY_ANCHOR_SECRET_R1".into(),
        file_path: "../CANARY_PATH_SECRET_R1.rs".into(),
        symbol_name: None,
        canonical_key: None,
        signature_hash: None,
        fp_v1_legacy: None,
        fp_v2_ast: None,
        last_state: AnchorState::AnchorUnchanged,
    }];
    bad_cases.push(("trav_path", vec![bad_trav]));

    let mut bad_ord_sig = base();
    bad_ord_sig.anchors = vec![MemoryAnchor {
        anchor_id: "CANARY_ANCHOR_SECRET_R1".into(),
        file_path: "lib.rs".into(),
        symbol_name: Some("f".into()),
        canonical_key: None,
        signature_hash: Some("00112233_CANARY_SHASH_SECRET_R1_1".into()),
        fp_v1_legacy: None,
        fp_v2_ast: None,
        last_state: AnchorState::AnchorUnchanged,
    }];
    bad_cases.push(("ord_sig", vec![bad_ord_sig]));

    let mut bad_ord_ckey = base();
    bad_ord_ckey.anchors = vec![MemoryAnchor {
        anchor_id: "CANARY_ANCHOR_SECRET_R1".into(),
        file_path: "CANARY_PATH_SECRET_R1.rs".into(),
        symbol_name: Some("CANARY_CKEY_SECRET_R1".into()),
        canonical_key: Some("CANARY_PATH_SECRET_R1.rs::CANARY_CKEY_SECRET_R1#function#deadbeef_1".into()),
        signature_hash: None,
        fp_v1_legacy: None,
        fp_v2_ast: None,
        last_state: AnchorState::AnchorUnchanged,
    }];
    bad_cases.push(("ord_ckey", vec![bad_ord_ckey]));

    let mut bad_fp2 = base();
    bad_fp2.anchors = vec![MemoryAnchor {
        anchor_id: "CANARY_ANCHOR_SECRET_R1".into(),
        file_path: "lib.rs".into(),
        symbol_name: None,
        canonical_key: None,
        signature_hash: None,
        fp_v1_legacy: None,
        fp_v2_ast: Some("ast-v2:bad:CANARY_FP_V2_SECRET_R1".into()),
        last_state: AnchorState::AnchorUnchanged,
    }];
    bad_cases.push(("incompat_fp2", vec![bad_fp2]));

    let mut bad_dup_anc = base();
    bad_dup_anc.anchors = vec![
        MemoryAnchor {
            anchor_id: "CANARY_ANCHOR_SECRET_R1".into(),
            file_path: "lib.rs".into(),
            symbol_name: None,
            canonical_key: None,
            signature_hash: None,
            fp_v1_legacy: None,
            fp_v2_ast: None,
            last_state: AnchorState::AnchorUnchanged,
        },
        MemoryAnchor {
            anchor_id: "CANARY_ANCHOR_SECRET_R1".into(),
            file_path: "other.rs".into(),
            symbol_name: None,
            canonical_key: None,
            signature_hash: None,
            fp_v1_legacy: None,
            fp_v2_ast: None,
            last_state: AnchorState::AnchorUnchanged,
        },
    ];
    bad_cases.push(("dup_anchor_in_shard", vec![bad_dup_anc]));

    let mut coll1 = base();
    coll1.id = "CANARY_SHARD_SECRET_R1".into();
    coll1.anchors = vec![MemoryAnchor {
        anchor_id: "CANARY_ANCHOR_SECRET_R1".into(),
        file_path: "lib.rs".into(),
        symbol_name: None,
        canonical_key: None,
        signature_hash: None,
        fp_v1_legacy: None,
        fp_v2_ast: None,
        last_state: AnchorState::AnchorUnchanged,
    }];
    let mut coll2 = base();
    coll2.id = "CANARY_SHARD_SECRET_R1_B".into();
    coll2.anchors = coll1.anchors.clone();
    bad_cases.push(("colliding_anchor_batch", vec![coll1.clone(), coll2]));

    let mut batch_div = base();
    batch_div.statement = "Divergent statement CANARY_STMT_SECRET_R1 in batch".into();
    bad_cases.push(("batch_divergent_id", vec![base(), batch_div]));

    for (label, batch) in bad_cases {
        let err = import_shards_detailed_with_resolver(&storage, &repo_a, &batch, &spy).unwrap_err();
        assert_no_canary(label, &err.to_string());
    }

    // Seed foreign & DB anchor_id collisions cleanly in repo_a, then import into repo_b with canary IDs
    import_shards_detailed_with_resolver(&storage, &repo_a, &[coll1.clone()], &spy).unwrap();
    let err_foreign =
        import_shards_detailed_with_resolver(&storage, &repo_b, &[coll1.clone()], &spy).unwrap_err();
    assert_no_canary("foreign_ns_collision", &err_foreign.to_string());

    let mut anc_db_coll = coll1;
    anc_db_coll.id = "CANARY_SHARD_SECRET_R1_FRESH".into();
    let err_anc_db =
        import_shards_detailed_with_resolver(&storage, &repo_b, &[anc_db_coll], &spy).unwrap_err();
    assert_no_canary("db_anchor_id_collision", &err_anc_db.to_string());

    // Section 7B: Shared validation compatibility
    // 1. Ordinary write path rejects explicit NUL and strictly rejects blank fp_v2_ast (Some("  "))
    let err_ord_nul = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo_a.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Ordinary statement\0with nul byte".into(),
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
    .unwrap_err();
    assert!(err_ord_nul.to_string().contains("NUL byte"));

    let mut spy_blank_fp2 = R1CompatSpyResolver::new();
    spy_blank_fp2.emitted_blank_fp2 = Some("   ".into());
    let err_ord_blank = priornoesis_memory::upsert_memory_shard_with_resolver(
        &storage,
        &UpsertRequest {
            repo_root: repo_a.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Ordinary anchored invariant testing empty fp_v2_ast".into(),
            anchors_raw: vec![("lib.rs".into(), Some("anchor_fn".into()))],
            evidence: Some(format!("commit:{sha}")),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
        &spy_blank_fp2,
    )
    .unwrap_err();
    assert!(err_ord_blank.to_string().contains("incompatible AST-v2"));

    // 2. Portable import normalizes blank fp_v2_ast ("   ") to None while enforcing strict TENTATIVE admission
    let mut port_blank = base();
    port_blank.id = "mem_r1_port_blank_fp2".into();
    port_blank.kind = ShardKind::HiddenInvariant;
    port_blank.anchors = vec![MemoryAnchor {
        anchor_id: "".into(),
        file_path: "lib.rs".into(),
        symbol_name: Some("anchor_fn".into()),
        canonical_key: None,
        signature_hash: None,
        fp_v1_legacy: None,
        fp_v2_ast: Some("   ".into()),
        last_state: AnchorState::AnchorUnchanged,
    }];
    let rep_blank = import_shards_detailed_with_resolver(&storage, &repo_b, &[port_blank], &spy).unwrap();
    assert_eq!(rep_blank.imported_new, 1);
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let stored_fp2: Option<String> = sdb
        .conn()
        .query_row(
            "SELECT fp_v2_ast FROM memory_anchors WHERE shard_id = 'mem_r1_port_blank_fp2'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored_fp2, None);

    // 3. Ordinary production admission (owner_confirmed or commit evidence) stores TENTATIVE (no verified authority minted)
    let ord_owner = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo_a,
            kind: ShardKind::HiddenInvariant,
            statement: "Ordinary owner confirmed invariant stores TENTATIVE".into(),
            anchors_raw: vec![("lib.rs".into(), Some("anchor_fn".into()))],
            evidence: Some(format!("commit:{sha}")),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: true,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    assert_eq!(ord_owner.shard.trust, TrustTier::Tentative);
    assert!(!has_verified_l5_authority(&ord_owner.shard));
}

struct MockDistillBackend {
    handler: Box<dyn Fn(&DecisionRequest) -> Result<DecisionResponse, JudgmentError> + Send + Sync>,
}

impl DecisionBackend for MockDistillBackend {
    fn decide(&self, req: &DecisionRequest) -> Result<DecisionResponse, JudgmentError> {
        (self.handler)(req)
    }
}

#[test]
fn memory_02c_r1_distill_positive_negative_and_mixed_semantic_selection() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_sel");
    let sha = init_git_repo(&repo);

    let capsule = json!({
        "user_constraints": [
            "Always preserve existing storage schemas without silent auto-migration.",
            "Keep working note formatting lightweight across transient build logs."
        ],
        "pinned_locations": [
            "lib.rs:L1 — anchor_fn() requires single lock acquisition across retries."
        ],
        "dead_ends": [
            "Polling lib.rs on every tool call wastes quota without preventing drift."
        ]
    });

    // 1. Negative backend rejects all 4 candidates cleanly with zero writes
    let neg_backend = MockDistillBackend {
        handler: Box::new(|req| {
            let mut ans = serde_json::Map::new();
            for k in req.questions.keys() {
                if k.starts_with("durable_") {
                    ans.insert(k.clone(), json!({"type": "noul", "noul": 0.20}));
                } else {
                    ans.insert(k.clone(), json!({"type": "noul", "noul": 0.80}));
                }
            }
            Ok(DecisionResponse::from_value(json!({"answers": ans})))
        }),
    };
    let neg_sum = distill_capsule(&storage, &repo, &capsule, &sha, Some(&neg_backend)).unwrap();
    assert_eq!(neg_sum.evaluated, 4);
    assert_eq!(neg_sum.selected, 0);
    assert_eq!(neg_sum.rejected, 4);
    assert_eq!(neg_sum.withheld, 0);
    assert_eq!(neg_sum.saved, 0);
    assert_eq!(neg_sum.status, "jev_rejected_all");
    assert!(!neg_sum.verified);
    assert!(neg_sum.semantic_filtered);
    assert!(priornoesis_memory::list_shards(&storage, &repo, true).unwrap().is_empty());

    // 2. Mixed backend selects indices 0 and 2, rejects 1 and 3
    let mixed_backend = MockDistillBackend {
        handler: Box::new(|req| {
            let mut ans = serde_json::Map::new();
            for k in req.questions.keys() {
                if k == "new_durable" {
                    ans.insert(k.clone(), json!({"type": "noul", "noul": 0.90}));
                } else if k == "new_ephemeral" || k.starts_with("dup_") || k.starts_with("sup_") {
                    ans.insert(k.clone(), json!({"type": "noul", "noul": 0.05}));
                } else if k == "durable_0" || k == "durable_2" {
                    ans.insert(k.clone(), json!({"type": "noul", "noul": 0.92}));
                } else if k == "ephemeral_0" || k == "ephemeral_2" {
                    ans.insert(k.clone(), json!({"type": "noul", "noul": 0.08}));
                } else if k.starts_with("durable_") {
                    ans.insert(k.clone(), json!({"type": "noul", "noul": 0.40}));
                } else {
                    ans.insert(k.clone(), json!({"type": "noul", "noul": 0.70}));
                }
            }
            Ok(DecisionResponse::from_value(json!({"answers": ans})))
        }),
    };
    let mix_sum = distill_capsule(&storage, &repo, &capsule, &sha, Some(&mixed_backend)).unwrap();
    assert_eq!(mix_sum.evaluated, 4);
    assert_eq!(mix_sum.selected, 2);
    assert_eq!(mix_sum.rejected, 2);
    assert_eq!(mix_sum.withheld, 0);
    assert_eq!(mix_sum.saved, 2);
    assert_eq!(mix_sum.duplicate_idempotent, 0);
    assert_eq!(mix_sum.corroborated, 0);
    assert_eq!(mix_sum.failed, 0);
    assert_eq!(mix_sum.skipped, 2);
    assert_eq!(mix_sum.status, "jev_filtered");
    assert!(!mix_sum.verified);
    assert!(mix_sum.semantic_filtered);
    assert_eq!(mix_sum.items.len(), 2);
    for it in &mix_sum.items {
        assert_eq!(it.trust, TrustTier::Tentative);
        assert_eq!(it.distill_status, "jev_filtered");
    }

    // 3. Replaying same mixed selection is idempotent without false corroboration
    let replay_sum = distill_capsule(&storage, &repo, &capsule, &sha, Some(&mixed_backend)).unwrap();
    assert_eq!(replay_sum.saved, 0);
    assert_eq!(replay_sum.duplicate_idempotent, 2);
    assert_eq!(replay_sum.corroborated, 0);
    assert_eq!(replay_sum.status, "jev_filtered");
    let shards = priornoesis_memory::list_shards(&storage, &repo, true).unwrap();
    assert_eq!(shards.len(), 2);
    for (sh, _, _) in &shards {
        assert_eq!(sh.corroboration_count, 1);
        assert_eq!(sh.version, 1);
        assert_eq!(sh.trust, TrustTier::Tentative);
    }
}

#[test]
fn memory_02c_r1_distill_withholds_when_absent_blocked_failed_or_incomplete() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_withhold");
    init_git_repo(&repo);

    let capsule = json!({
        "user_constraints": [
            "Keep durable schema migrations strictly separated from background cache indexing.",
            "Always reject non-durable fallback promotion when provider answers are missing."
        ]
    });

    // 1. None backend -> withheld_offline
    let off = distill_capsule(&storage, &repo, &capsule, "manual_distill", None).unwrap();
    assert_eq!(off.evaluated, 2);
    assert_eq!(off.withheld, 2);
    assert_eq!(off.saved, 0);
    assert_eq!(off.status, "withheld_offline");
    assert!(!off.verified && !off.semantic_filtered);
    assert!(off.items.is_empty());

    // 2. PolicyBlocked -> withheld_policy_blocked
    let blk = distill_capsule(&storage, &repo, &capsule, "manual_distill", Some(&FailOnCallBackend)).unwrap();
    assert_eq!(blk.status, "withheld_policy_blocked");
    assert_eq!(blk.withheld, 2);
    assert_eq!(blk.saved, 0);

    // 3. Transient error -> withheld_judgment_failed
    let err_backend = MockDistillBackend {
        handler: Box::new(|_| Err(JudgmentError::TransientError("upstream timeout".into()))),
    };
    let jerr = distill_capsule(&storage, &repo, &capsule, "manual_distill", Some(&err_backend)).unwrap();
    assert_eq!(jerr.status, "withheld_judgment_failed");
    assert_eq!(jerr.withheld, 2);
    assert_eq!(jerr.saved, 0);
    assert!(jerr.withheld_reason.as_deref().unwrap_or("").contains("TRANSIENT_ERROR"));

    // 4. Partial / missing answer for candidate 1 (even though candidate 0 approved!) -> ZERO writes!
    let partial_backend = MockDistillBackend {
        handler: Box::new(|_| {
            Ok(DecisionResponse::from_value(json!({
                "answers": {
                    "durable_0": {"type": "noul", "noul": 0.95},
                    "ephemeral_0": {"type": "noul", "noul": 0.05},
                    "durable_1": {"type": "noul", "noul": 0.90}
                    // ephemeral_1 missing
                }
            })))
        }),
    };
    let part = distill_capsule(&storage, &repo, &capsule, "manual_distill", Some(&partial_backend)).unwrap();
    assert_eq!(part.status, "withheld_invalid_judgment");
    assert_eq!(part.withheld, 2);
    assert_eq!(part.saved, 0);
    assert!(!part.semantic_filtered);

    // 5. Out-of-bounds score (1.5) or refusal object -> withheld_invalid_judgment with zero writes
    let oob_backend = MockDistillBackend {
        handler: Box::new(|_| {
            Ok(DecisionResponse::from_value(json!({
                "answers": {
                    "durable_0": {"type": "noul", "noul": 1.5},
                    "ephemeral_0": {"type": "noul", "noul": 0.05},
                    "durable_1": {"type": "refusal", "reason": "policy"},
                    "ephemeral_1": {"type": "noul", "noul": 0.05}
                }
            })))
        }),
    };
    let oob = distill_capsule(&storage, &repo, &capsule, "manual_distill", Some(&oob_backend)).unwrap();
    assert_eq!(oob.status, "withheld_invalid_judgment");
    assert_eq!(oob.withheld, 2);
    assert_eq!(oob.saved, 0);
    assert!(priornoesis_memory::list_shards(&storage, &repo, true).unwrap().is_empty());
}

#[test]
fn memory_02c_r1_distill_empty_malformed_and_admission_failure_honesty() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_edge");
    init_git_repo(&repo);

    // 1. Empty / non-candidate capsule -> empty no-op even with None backend
    let empty_sum = distill_capsule(&storage, &repo, &json!({}), "manual_distill", None).unwrap();
    assert_eq!(empty_sum.status, "empty");
    assert_eq!(empty_sum.evaluated, 0);
    assert_eq!(empty_sum.withheld, 0);
    assert_eq!(empty_sum.saved, 0);

    // 2. Malformed capsule slots fail explicitly with InvalidInput
    assert!(distill_capsule(&storage, &repo, &json!(["not_an_object"]), "manual_distill", None).is_err());
    assert!(distill_capsule(
        &storage,
        &repo,
        &json!({"user_constraints": [12345]}),
        "manual_distill",
        None
    )
    .is_err());

    // 3. Deterministic admission failure after semantic selection: partial success vs all failed
    let approve_all = MockDistillBackend {
        handler: Box::new(|req| {
            let mut ans = serde_json::Map::new();
            for k in req.questions.keys() {
                if k == "new_durable" || k.starts_with("durable_") {
                    ans.insert(k.clone(), json!({"type": "noul", "noul": 0.95}));
                } else {
                    ans.insert(k.clone(), json!({"type": "noul", "noul": 0.05}));
                }
            }
            Ok(DecisionResponse::from_value(json!({"answers": ans})))
        }),
    };

    // Candidate 0 valid; candidate 1 contains forbidden NUL byte so deterministic write gate rejects it
    let partial_fail_cap = json!({
        "user_constraints": [
            "Always keep anchor clear decoupled from automatic knowledge writes.",
            "Bad candidate with embedded\0NUL byte after semantic approval."
        ]
    });
    let pf = distill_capsule(&storage, &repo, &partial_fail_cap, "manual_distill", Some(&approve_all)).unwrap();
    assert_eq!(pf.evaluated, 2);
    assert_eq!(pf.selected, 2);
    assert_eq!(pf.saved, 1);
    assert_eq!(pf.failed, 1);
    assert_eq!(pf.status, "jev_filtered_partial_failure");
    assert_eq!(pf.failures.len(), 1);
    assert_eq!(pf.failures[0].candidate_index, 1);
    assert_eq!(priornoesis_memory::list_shards(&storage, &repo, true).unwrap().len(), 1);

    // All selected candidates fail deterministic admission -> jev_filtered_all_failed
    let all_fail_cap = json!({
        "user_constraints": [
            "All selected fail due to\0embedded NUL character inside constraint."
        ]
    });
    let af = distill_capsule(&storage, &repo, &all_fail_cap, "manual_distill", Some(&approve_all)).unwrap();
    assert_eq!(af.saved, 0);
    assert_eq!(af.failed, 1);
    assert_eq!(af.status, "jev_filtered_all_failed");
    assert_eq!(af.failures.len(), 1);

    // 4. Ordinary offline memory remember still succeeds cleanly
    let rem = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo,
            kind: ShardKind::OwnerPreference,
            statement: "Ordinary offline remember stays explicitly supported for caller selection.".into(),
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
    assert_eq!(rem.action, "created");
    assert_eq!(rem.shard.trust, TrustTier::Tentative);
}

#[cfg(unix)]
#[test]
fn memory_03a_contained_disk_verification_rejects_symlink_escape_and_non_regular_without_target_removed() {
    use priornoesis_symbol::{
        AnchorResolver, AnchorVerifyInput, AnchorVerification, Fingerprint, ResolveError,
        ResolvedAnchorSpec, ResolvedSymbol, SymbolKey, SymbolResolver,
    };
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct SpyResolver(AtomicUsize);
    impl SymbolResolver for SpyResolver {
        fn resolve(&self, _code_root: &Path, key: &SymbolKey) -> Result<ResolvedSymbol, ResolveError> {
            Err(ResolveError::NotFound(key.to_canonical_string()))
        }
        fn fingerprint(&self, _key: &SymbolKey, _bytes: &[u8]) -> Result<Fingerprint, ResolveError> {
            Err(ResolveError::Unavailable("spy".into()))
        }
    }
    impl AnchorResolver for SpyResolver {
        fn build_anchor_from_bytes(
            &self,
            _rel_path: &str,
            _bytes: &[u8],
            _hint: Option<&str>,
        ) -> Result<ResolvedAnchorSpec, ResolveError> {
            Err(ResolveError::Unavailable("spy".into()))
        }
        fn verify_anchor_bytes(&self, _input: &AnchorVerifyInput<'_>, _bytes: &[u8]) -> AnchorVerification {
            self.0.fetch_add(1, Ordering::SeqCst);
            AnchorVerification {
                state: AnchorState::AnchorUnchanged,
                upgrade: None,
            }
        }
        fn is_ast_v2_compatible(&self, _raw: &str) -> bool {
            false
        }
        fn matches_relocation_candidate(
            &self,
            _input: &AnchorVerifyInput<'_>,
            _rel: &str,
            _bytes: &[u8],
        ) -> Option<Option<String>> {
            None
        }
    }

    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);
    let ctx = priornoesis_core::git::resolve_store_context(&repo);

    let outside_dir = tmp.path().join("outside");
    std::fs::create_dir_all(&outside_dir).unwrap();
    let outside_secret = outside_dir.join("secret.rs");
    std::fs::write(&outside_secret, "pub fn anchor_fn() {}\n").unwrap();

    // Create leaf symlink, parent symlink, and directory target inside repo
    symlink(&outside_secret, repo.join("leaf_escape.rs")).unwrap();
    symlink(&outside_dir, repo.join("link_dir")).unwrap();
    std::fs::create_dir_all(repo.join("sub_dir")).unwrap();

    // Seed shards directly into state.sqlite covering every containment hazard + genuine deleted file
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    let now = priornoesis_core::now_unix_secs();
    for (sid, aid, fp) in [
        ("mem_esc_leaf", "anc_esc_leaf", "leaf_escape.rs"),
        ("mem_esc_parent", "anc_esc_parent", "link_dir/secret.rs"),
        ("mem_esc_dotdot", "anc_esc_dotdot", "../outside/secret.rs"),
        ("mem_esc_dir", "anc_esc_dir", "sub_dir"),
        ("mem_esc_empty", "anc_esc_empty", "   "),
        ("mem_gen_missing", "anc_gen_missing", "deleted_real.rs"),
    ] {
        sdb.conn()
            .execute(
                "INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json, corroboration_count, version, created_at, updated_at)
                 VALUES (?1, ?2, 'HIDDEN_INVARIANT', 'Containment check shard', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{}', 1, 1, ?3, ?3)",
                params![sid, &ctx.store_key, now],
            )
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, last_state)
                 VALUES (?1, ?2, 0, ?3, 'anchor_fn', 'ANCHOR_UNCHANGED')",
                params![aid, sid, fp],
            )
            .unwrap();
    }
    drop(sdb);

    let spy = SpyResolver(AtomicUsize::new(0));
    let listed = priornoesis_memory::list_shards_with_resolver(&storage, &repo, false, &spy).unwrap();
    assert_eq!(spy.0.load(Ordering::SeqCst), 0, "unsafe/missing targets must perform 0 resolver reads");

    let by_id: HashMap<String, AnchorState> =
        listed.into_iter().map(|(s, st, _)| (s.id, st)).collect();
    for unsafe_id in [
        "mem_esc_leaf",
        "mem_esc_parent",
        "mem_esc_dotdot",
        "mem_esc_dir",
        "mem_esc_empty",
    ] {
        assert_eq!(
            by_id.get(unsafe_id),
            Some(&AnchorState::VerificationUnavailable),
            "containment/unsafe path {unsafe_id} must map to VerificationUnavailable, never TargetRemoved"
        );
    }
    assert_eq!(
        by_id.get("mem_gen_missing"),
        Some(&AnchorState::TargetRemoved),
        "genuinely missing regular file must map to TargetRemoved"
    );

    let status = priornoesis_memory::status_summary_with_resolver(&storage, &repo, &spy).unwrap();
    assert_eq!(status.missing_target_shards, 1);
    assert_eq!(status.verification_unavailable_shards, 5);

    // upgrade_legacy_anchors must skip unsafe/escaping files as skipped_unavailable (0 external reads)
    let upg = priornoesis_memory::upgrade_legacy_anchors(&storage, &repo, &spy).unwrap();
    assert_eq!(spy.0.load(Ordering::SeqCst), 0);
    assert!(upg.skipped_unavailable >= 4);
    assert_eq!(upg.skipped_missing, 1);

    // doctor_relocations_with_resolver must NOT follow symlinked paths or read outside repo
    std::fs::write(repo.join("moved_anchor.rs"), "pub fn anchor_fn() {}\n").unwrap();
    let cands = priornoesis_memory::doctor_relocations_with_resolver(&storage, &repo, &spy).unwrap();
    assert!(cands.iter().all(|c| c.shard_id == "mem_gen_missing"));
    assert!(cands.iter().all(|c| !c.candidate_files.iter().any(|p| p.contains("escape") || p.contains("link_dir"))));

    // prune_shards_with_resolver must ONLY archive mem_gen_missing, NEVER symlink-escaped shards!
    let pruned = priornoesis_memory::prune_shards_with_resolver(&storage, &repo, &spy).unwrap();
    assert_eq!(pruned, 1);
    let after = priornoesis_memory::list_shards_with_resolver(&storage, &repo, false, &spy).unwrap();
    assert_eq!(after.len(), 5);
    assert!(!after.iter().any(|(s, _, _)| s.id == "mem_gen_missing"));
}

#[test]
fn memory_03a_multi_anchor_and_resolver_target_removed_aggregation_parity() {
    use priornoesis_symbol::{
        AnchorResolver, AnchorVerifyInput, AnchorVerification, Fingerprint, ResolveError,
        ResolvedAnchorSpec, ResolvedSymbol, SymbolKey, SymbolResolver,
    };

    struct ProgrammableResolver(HashMap<String, AnchorState>);
    impl SymbolResolver for ProgrammableResolver {
        fn resolve(&self, _code_root: &Path, key: &SymbolKey) -> Result<ResolvedSymbol, ResolveError> {
            Err(ResolveError::NotFound(key.to_canonical_string()))
        }
        fn fingerprint(&self, _key: &SymbolKey, _bytes: &[u8]) -> Result<Fingerprint, ResolveError> {
            Err(ResolveError::Unavailable("prog".into()))
        }
    }
    impl AnchorResolver for ProgrammableResolver {
        fn build_anchor_from_bytes(
            &self,
            _rel_path: &str,
            _bytes: &[u8],
            _hint: Option<&str>,
        ) -> Result<ResolvedAnchorSpec, ResolveError> {
            Err(ResolveError::Unavailable("prog".into()))
        }
        fn verify_anchor_bytes(&self, input: &AnchorVerifyInput<'_>, _bytes: &[u8]) -> AnchorVerification {
            AnchorVerification {
                state: self
                    .0
                    .get(input.rel_path)
                    .copied()
                    .unwrap_or(AnchorState::AnchorUnchanged),
                upgrade: None,
            }
        }
        fn is_ast_v2_compatible(&self, _raw: &str) -> bool {
            true
        }
        fn matches_relocation_candidate(
            &self,
            _input: &AnchorVerifyInput<'_>,
            _rel: &str,
            _bytes: &[u8],
        ) -> Option<Option<String>> {
            None
        }
    }

    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);
    std::fs::write(repo.join("a.rs"), "pub fn fa() {}\n").unwrap();
    std::fs::write(repo.join("b.rs"), "pub fn fb() {}\n").unwrap();
    let ctx = priornoesis_core::git::resolve_store_context(&repo);

    let make_shard = |id: &str, anchors: Vec<(&str, &str)>| MemoryShard {
        id: id.into(),
        store_key: ctx.store_key.clone(),
        kind: ShardKind::HiddenInvariant,
        statement: "Aggregation invariant check".into(),
        scope: ShardScope::Repository,
        trust: TrustTier::Tentative,
        status: ShardStatus::Active,
        source_commit: None,
        recorded_branch: None,
        evidence_raw: "user_explicit".into(),
        evidence_meta: json!({}),
        corroboration_count: 1,
        version: 1,
        superseded_by: None,
        created_at: 1_796_000_000.0,
        updated_at: 1_796_000_000.0,
        anchors: anchors
            .into_iter()
            .enumerate()
            .map(|(i, (fp, sym))| MemoryAnchor {
                anchor_id: format!("anc_{id}_{i}"),
                file_path: fp.into(),
                symbol_name: Some(sym.into()),
                canonical_key: None,
                signature_hash: None,
                fp_v1_legacy: None,
                fp_v2_ast: None,
                last_state: AnchorState::AnchorUnchanged,
            })
            .collect(),
        conflicts_with: vec![],
        supersedes_candidates: vec![],
        supersedes: vec![],
    };

    // 1. Single-anchor shard whose file exists but resolver returns TargetRemoved -> MUST return TargetRemoved (never PartialAnchorRemoved!)
    let mut map = HashMap::new();
    map.insert("a.rs".to_string(), AnchorState::TargetRemoved);
    map.insert("b.rs".to_string(), AnchorState::TargetRemoved);
    let r_both_removed = ProgrammableResolver(map);

    let s1 = make_shard("s1", vec![("a.rs", "fa")]);
    let (st1, tag1) = priornoesis_memory::verify_shard_against_disk_with_resolver(&s1, &repo, &r_both_removed);
    assert_eq!(st1, AnchorState::TargetRemoved);
    assert_eq!(tag1, "[TARGET_REMOVED]");

    // 2. Two-anchor shard where BOTH symbols removed -> TargetRemoved
    let s2 = make_shard("s2", vec![("a.rs", "fa"), ("b.rs", "fb")]);
    let (st2, _) = priornoesis_memory::verify_shard_against_disk_with_resolver(&s2, &repo, &r_both_removed);
    assert_eq!(st2, AnchorState::TargetRemoved);

    // 3. Two-anchor shard: 1 removed + 1 VerificationUnavailable -> PartialAnchorRemoved
    let mut map_mix = HashMap::new();
    map_mix.insert("a.rs".to_string(), AnchorState::TargetRemoved);
    map_mix.insert("b.rs".to_string(), AnchorState::VerificationUnavailable);
    let r_mix = ProgrammableResolver(map_mix);
    let (st3, _) = priornoesis_memory::verify_shard_against_disk_with_resolver(&s2, &repo, &r_mix);
    assert_eq!(st3, AnchorState::PartialAnchorRemoved);

    // 4. Two-anchor shard: 1 AmbiguousTarget + 1 VerificationUnavailable -> AmbiguousTarget
    let mut map_amb = HashMap::new();
    map_amb.insert("a.rs".to_string(), AnchorState::AmbiguousTarget);
    map_amb.insert("b.rs".to_string(), AnchorState::VerificationUnavailable);
    let r_amb = ProgrammableResolver(map_amb);
    let (st4, _) = priornoesis_memory::verify_shard_against_disk_with_resolver(&s2, &repo, &r_amb);
    assert_eq!(st4, AnchorState::AmbiguousTarget);

    // 5. Prune must preserve BOTH present-file symbol-level TargetRemoved (sh_single_rem)
    //    and 1-of-2 PartialAnchorRemoved while their anchored files still exist on disk.
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    let now = priornoesis_core::now_unix_secs();
    sdb.conn()
        .execute_batch(&format!(
            "INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json, corroboration_count, version, created_at, updated_at) VALUES
             ('sh_single_rem', '{sk}', 'HIDDEN_INVARIANT', 'Single symbol deleted by resolver', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{{}}', 1, 1, {now}, {now}),
             ('sh_partial', '{sk}', 'HIDDEN_INVARIANT', 'Half removed half unavail', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{{}}', 1, 1, {now}, {now});
             INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, last_state) VALUES
             ('a1', 'sh_single_rem', 0, 'a.rs', 'fa', 'ANCHOR_UNCHANGED'),
             ('a2a', 'sh_partial', 0, 'a.rs', 'fa', 'ANCHOR_UNCHANGED'),
             ('a2b', 'sh_partial', 1, 'b.rs', 'fb', 'ANCHOR_UNCHANGED');",
            sk = ctx.store_key
        ))
        .unwrap();
    drop(sdb);

    let pruned = priornoesis_memory::prune_shards_with_resolver(&storage, &repo, &r_mix).unwrap();
    assert_eq!(pruned, 0, "fresh TargetRemoved shard with present file must not be archived");
    let rem_active = priornoesis_memory::list_shards_with_resolver(&storage, &repo, false, &r_mix).unwrap();
    assert_eq!(rem_active.len(), 2);
    let states_by_id: HashMap<String, AnchorState> =
        rem_active.iter().map(|(s, st, _)| (s.id.clone(), *st)).collect();
    assert_eq!(states_by_id.get("sh_single_rem"), Some(&AnchorState::TargetRemoved));
    assert_eq!(states_by_id.get("sh_partial"), Some(&AnchorState::PartialAnchorRemoved));
}

#[test]
fn memory_03a_applicability_matrix_recall_hook_list_status_consistency() {
    use priornoesis_memory::ShardApplicability;

    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo");
    let c_base = init_git_repo(&repo);

    let run_git = |args: &[&str]| {
        let out = Command::new("git").args(args).current_dir(&repo).output().unwrap();
        assert!(out.status.success(), "git {:?}: {}", args, String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    // Commit on feat_a introducing rev_fn v1
    run_git(&["checkout", "-b", "feat_a"]);
    std::fs::write(repo.join("mod_a.rs"), "pub fn rev_fn() -> i32 { 1 }\n").unwrap();
    run_git(&["add", "mod_a.rs"]);
    run_git(&["commit", "-m", "feat_a v1"]);
    let c_feata = run_git(&["rev-parse", "HEAD"]);

    // Shard 1: RevisionBound at c_feata on feat_a
    let r_rev = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "rev_fn invariant on feat_a".into(),
            anchors_raw: vec![("mod_a.rs".into(), Some("rev_fn".into()))],
            evidence: Some("user_explicit".into()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::RevisionBound),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    assert_eq!(r_rev.shard.source_commit.as_deref(), Some(c_feata.as_str()));

    // Shard 2: Repository-scoped at c_feata
    let _r_repo = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::CostlyDeadEnd,
            statement: "mod_a repo dead end".into(),
            anchors_raw: vec![("mod_a.rs".into(), Some("rev_fn".into()))],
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

    // Diverge onto feat_b from c_base, modify mod_a.rs
    run_git(&["checkout", "-b", "feat_b", &c_base]);
    std::fs::write(repo.join("mod_a.rs"), "pub fn rev_fn() -> i32 { 2 }\n").unwrap();
    run_git(&["add", "mod_a.rs"]);
    run_git(&["commit", "-m", "feat_b v2"]);

    // Verify list_shards_with_applicability_with_resolver + status_summary_with_resolver
    let resolver = priornoesis_symbol::LegacyV1Resolver::new();
    let listed = priornoesis_memory::list_shards_with_applicability_with_resolver(
        &storage, &repo, false, &resolver,
    )
    .unwrap();
    let app_by_id: HashMap<String, ShardApplicability> =
        listed.iter().map(|(s, _, _, app)| (s.id.clone(), *app)).collect();
    // RevisionBound + CodeModifiedSinceSaved + NonAncestor -> NOT_APPLICABLE
    assert_eq!(app_by_id.get(&r_rev.shard.id), Some(&ShardApplicability::NotApplicable));
    // Repository + CodeModifiedSinceSaved -> UNCERTAIN
    assert_eq!(
        app_by_id.values().filter(|a| **a == ShardApplicability::Uncertain).count(),
        1
    );

    let summary = priornoesis_memory::status_summary_with_resolver(&storage, &repo, &resolver).unwrap();
    assert_eq!(summary.not_applicable_shards, 1);
    assert_eq!(summary.uncertain_applicability_shards, 1);

    // recall & hook suppress NOT_APPLICABLE, keep Repository UNCERTAIN
    let mut prim = HashMap::new();
    prim.insert("mod_a.rs".into(), HashSet::from(["rev_fn".into()]));
    let recalled = recall_shards(
        &storage,
        &RecallQuery {
            repo_root: repo.clone(),
            primary_files: prim,
            include_preferences: false,
            limit: 10,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(recalled.len(), 1);
    assert_eq!(recalled[0].scope, ShardScope::Repository);
    assert_eq!(recalled[0].applicability, "UNCERTAIN");

    let hook = prepare_hook_file_recall(&storage, &repo, &[repo.join("mod_a.rs")], None, None, false);
    assert!(!hook.banner.contains("rev_fn invariant on feat_a"));
    assert!(hook.banner.contains("mod_a repo dead end"));

    // Now write exact same v1 content on a sibling commit of feat_b (RevisionBound + AnchorUnchanged + NonAncestor -> UNCERTAIN)
    std::fs::write(repo.join("mod_a.rs"), "pub fn rev_fn() -> i32 { 1 }\n").unwrap();
    let listed_unch = priornoesis_memory::list_shards_with_applicability_with_resolver(
        &storage, &repo, false, &resolver,
    )
    .unwrap();
    let app_unch: HashMap<String, ShardApplicability> =
        listed_unch.iter().map(|(s, _, _, app)| (s.id.clone(), *app)).collect();
    assert_eq!(app_unch.get(&r_rev.shard.id), Some(&ShardApplicability::Uncertain));
}

#[test]
fn memory_03a_r1_prune_separates_currentness_from_archival_eligibility() {
    use priornoesis_symbol::{
        AnchorResolver, AnchorVerification, AnchorVerifyInput, Fingerprint, ResolveError,
        ResolvedAnchorSpec, ResolvedSymbol, SymbolKey, SymbolResolver,
    };

    struct MapResolver(HashMap<String, AnchorState>);
    impl SymbolResolver for MapResolver {
        fn resolve(&self, _code_root: &Path, key: &SymbolKey) -> Result<ResolvedSymbol, ResolveError> {
            Err(ResolveError::NotFound(key.to_canonical_string()))
        }
        fn fingerprint(&self, _key: &SymbolKey, _bytes: &[u8]) -> Result<Fingerprint, ResolveError> {
            Err(ResolveError::Unavailable("map".into()))
        }
    }
    impl AnchorResolver for MapResolver {
        fn build_anchor_from_bytes(
            &self,
            _rel_path: &str,
            _bytes: &[u8],
            _hint: Option<&str>,
        ) -> Result<ResolvedAnchorSpec, ResolveError> {
            Err(ResolveError::Unavailable("map".into()))
        }
        fn verify_anchor_bytes(
            &self,
            anchor: &AnchorVerifyInput<'_>,
            _bytes: &[u8],
        ) -> AnchorVerification {
            let st = self
                .0
                .get(anchor.rel_path)
                .copied()
                .unwrap_or(AnchorState::AnchorUnchanged);
            AnchorVerification {
                state: st,
                upgrade: None,
            }
        }
        fn is_ast_v2_compatible(&self, _raw: &str) -> bool {
            true
        }
        fn matches_relocation_candidate(
            &self,
            _input: &AnchorVerifyInput<'_>,
            _rel: &str,
            _bytes: &[u8],
        ) -> Option<Option<String>> {
            None
        }
    }

    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let outside = tmp.path().join("outside_secret.rs");
    std::fs::write(&outside, "pub fn secret() {}\n").unwrap();

    let repo = tmp.path().join("repo");
    init_git_repo(&repo);
    std::fs::write(repo.join("present_a.rs"), "pub fn fa() {}\n").unwrap();
    std::fs::write(repo.join("present_b.rs"), "pub fn fb() {}\n").unwrap();
    std::fs::write(repo.join("present_c.rs"), "pub fn fc() {}\n").unwrap();
    std::fs::create_dir_all(repo.join("sub_dir")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, repo.join("escape_link.rs")).unwrap();

    let ctx = priornoesis_core::git::resolve_store_context(&repo);
    let now = priornoesis_core::now_unix_secs();
    let aged_60d = now - (60.0 * 86_400.0);

    let sdb = storage
        .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
        .unwrap();
    sdb.conn()
        .execute_batch(&format!(
            "INSERT INTO memory_shards (
                id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
                corroboration_count, version, created_at, updated_at
             ) VALUES
             ('a1_absent_1', '{sk}', 'HIDDEN_INVARIANT', 'A1 single absent file', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{{}}', 1, 1, {now}, {now}),
             ('a1_absent_2', '{sk}', 'HIDDEN_INVARIANT', 'A1 two absent files', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{{}}', 1, 1, {now}, {now}),
             ('a2_pres_1', '{sk}', 'HIDDEN_INVARIANT', 'A2 present file removed sym 1', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{{}}', 1, 1, {now}, {now}),
             ('a2_pres_2', '{sk}', 'HIDDEN_INVARIANT', 'A2 present files removed syms 2', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{{}}', 1, 1, {now}, {now}),
             ('a2_mix_abs_pres', '{sk}', 'HIDDEN_INVARIANT', 'A2 1 absent + 1 present removed sym', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{{}}', 1, 1, {now}, {now}),
             ('a3_partial', '{sk}', 'HIDDEN_INVARIANT', 'A3 1 absent + 1 present unchanged', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{{}}', 1, 1, {now}, {now}),
             ('a4_unsafe_sym', '{sk}', 'HIDDEN_INVARIANT', 'A4 escaping symlink target', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{{}}', 1, 1, {now}, {now}),
             ('a4_dir_target', '{sk}', 'HIDDEN_INVARIANT', 'A4 directory non-regular target', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{{}}', 1, 1, {now}, {now}),
             ('a4_resolver_unavail', '{sk}', 'HIDDEN_INVARIANT', 'A4 resolver unavailable', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{{}}', 1, 1, {now}, {now}),
             ('a5_aged_tentative', '{sk}', 'HIDDEN_INVARIANT', 'A5 aged tentative past threshold', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{{}}', 1, 1, {aged_60d}, {aged_60d}),
             ('a5_aged_legacy_prot', '{sk}', 'HIDDEN_INVARIANT', 'A5 aged legacy protected evidence', 'repository', 'EVIDENCE_VERIFIED', 'active', 'commit:deadbeef', '{{}}', 1, 1, {aged_60d}, {aged_60d}),
             ('a5_pref_unanchored', '{sk}', 'OWNER_PREFERENCE', 'A5 fresh unanchored preference', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{{}}', 1, 1, {now}, {now});

             INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, last_state) VALUES
             ('anc_a1_1', 'a1_absent_1', 0, 'gone1.rs', 'f1', 'ANCHOR_UNCHANGED'),
             ('anc_a1_2a', 'a1_absent_2', 0, 'gone1.rs', 'f1', 'ANCHOR_UNCHANGED'),
             ('anc_a1_2b', 'a1_absent_2', 1, 'gone2.rs', 'f2', 'ANCHOR_UNCHANGED'),
             ('anc_a2_1', 'a2_pres_1', 0, 'present_a.rs', 'removed_sym', 'ANCHOR_UNCHANGED'),
             ('anc_a2_2a', 'a2_pres_2', 0, 'present_a.rs', 'removed_sym', 'ANCHOR_UNCHANGED'),
             ('anc_a2_2b', 'a2_pres_2', 1, 'present_c.rs', 'removed_sym', 'ANCHOR_UNCHANGED'),
             ('anc_a2_ma', 'a2_mix_abs_pres', 0, 'gone1.rs', 'f1', 'ANCHOR_UNCHANGED'),
             ('anc_a2_mb', 'a2_mix_abs_pres', 1, 'present_a.rs', 'removed_sym', 'ANCHOR_UNCHANGED'),
             ('anc_a3_a', 'a3_partial', 0, 'gone1.rs', 'f1', 'ANCHOR_UNCHANGED'),
             ('anc_a3_b', 'a3_partial', 1, 'present_b.rs', 'fb', 'ANCHOR_UNCHANGED'),
             ('anc_a4_sym', 'a4_unsafe_sym', 0, 'escape_link.rs', 'secret', 'ANCHOR_UNCHANGED'),
             ('anc_a4_dir', 'a4_dir_target', 0, 'sub_dir', 'x', 'ANCHOR_UNCHANGED'),
             ('anc_a4_run', 'a4_resolver_unavail', 0, 'present_b.rs', 'unavail', 'ANCHOR_UNCHANGED'),
             ('anc_a5_ten', 'a5_aged_tentative', 0, 'present_b.rs', 'fb', 'ANCHOR_UNCHANGED'),
             ('anc_a5_leg', 'a5_aged_legacy_prot', 0, 'present_b.rs', 'fb', 'ANCHOR_UNCHANGED');",
            sk = ctx.store_key
        ))
        .unwrap();
    drop(sdb);

    let mut rmap = HashMap::new();
    rmap.insert("present_a.rs".to_string(), AnchorState::TargetRemoved);
    rmap.insert("present_c.rs".to_string(), AnchorState::TargetRemoved);
    rmap.insert("present_b.rs".to_string(), AnchorState::AnchorUnchanged);
    let mut rmap_unavail = rmap.clone();
    // Distinguish a4_resolver_unavail via a dedicated sub-test or verify VerificationUnavailable on escape/dir
    let resolver = MapResolver(rmap);

    // Pre-prune currentness must report TargetRemoved accurately for A1 & A2, Partial for A3, Unavailable for A4
    let listed_pre =
        priornoesis_memory::list_shards_with_resolver(&storage, &repo, false, &resolver).unwrap();
    let st_pre: HashMap<String, AnchorState> = listed_pre
        .iter()
        .map(|(s, st, _)| (s.id.clone(), *st))
        .collect();
    assert_eq!(st_pre.get("a1_absent_1"), Some(&AnchorState::TargetRemoved));
    assert_eq!(st_pre.get("a1_absent_2"), Some(&AnchorState::TargetRemoved));
    assert_eq!(st_pre.get("a2_pres_1"), Some(&AnchorState::TargetRemoved));
    assert_eq!(st_pre.get("a2_pres_2"), Some(&AnchorState::TargetRemoved));
    assert_eq!(st_pre.get("a2_mix_abs_pres"), Some(&AnchorState::TargetRemoved));
    assert_eq!(st_pre.get("a3_partial"), Some(&AnchorState::PartialAnchorRemoved));
    assert_eq!(st_pre.get("a4_unsafe_sym"), Some(&AnchorState::VerificationUnavailable));
    assert_eq!(st_pre.get("a4_dir_target"), Some(&AnchorState::VerificationUnavailable));

    // Also confirm resolver returning VerificationUnavailable preserves VerificationUnavailable and is NOT archived
    rmap_unavail.insert("present_b.rs".to_string(), AnchorState::VerificationUnavailable);
    let resolver_unavail = MapResolver(rmap_unavail);
    let listed_unavail =
        priornoesis_memory::list_shards_with_resolver(&storage, &repo, false, &resolver_unavail).unwrap();
    let a4_unavail_st = listed_unavail
        .iter()
        .find(|(s, _, _)| s.id == "a4_resolver_unavail")
        .map(|(_, st, _)| *st);
    assert_eq!(a4_unavail_st, Some(AnchorState::VerificationUnavailable));

    // Prune with `resolver` (while `a4_resolver_unavail` has present `present_b.rs`)
    let archived_cnt = priornoesis_memory::prune_shards_with_resolver(&storage, &repo, &resolver).unwrap();
    // Expect ONLY 3 archived: a1_absent_1, a1_absent_2, a5_aged_tentative
    assert_eq!(archived_cnt, 3);

    let all_after =
        priornoesis_memory::list_shards_with_resolver(&storage, &repo, true, &resolver).unwrap();
    let status_after: HashMap<String, ShardStatus> = all_after
        .iter()
        .map(|(s, _, _)| (s.id.clone(), s.status))
        .collect();

    // Archived (A1 absent files & A5 aged tentative)
    assert_eq!(status_after.get("a1_absent_1"), Some(&ShardStatus::Archived));
    assert_eq!(status_after.get("a1_absent_2"), Some(&ShardStatus::Archived));
    assert_eq!(status_after.get("a5_aged_tentative"), Some(&ShardStatus::Archived));

    // Preserved Active (A2 present-file removed symbols, A3 partial, A4 unsafe/unavailable, A5 legacy/pref)
    assert_eq!(status_after.get("a2_pres_1"), Some(&ShardStatus::Active));
    assert_eq!(status_after.get("a2_pres_2"), Some(&ShardStatus::Active));
    assert_eq!(status_after.get("a2_mix_abs_pres"), Some(&ShardStatus::Active));
    assert_eq!(status_after.get("a3_partial"), Some(&ShardStatus::Active));
    assert_eq!(status_after.get("a4_unsafe_sym"), Some(&ShardStatus::Active));
    assert_eq!(status_after.get("a4_dir_target"), Some(&ShardStatus::Active));
    assert_eq!(status_after.get("a4_resolver_unavail"), Some(&ShardStatus::Active));
    assert_eq!(status_after.get("a5_aged_legacy_prot"), Some(&ShardStatus::Active));
    assert_eq!(status_after.get("a5_pref_unanchored"), Some(&ShardStatus::Active));

    // Confirm TargetRemoved currentness remains visible for A2 active shards in list & status_summary
    let summary = priornoesis_memory::status_summary_with_resolver(&storage, &repo, &resolver).unwrap();
    assert_eq!(summary.missing_target_shards, 3, "only the 3 active A2 shards remain TargetRemoved");
    assert_eq!(summary.verification_unavailable_shards, 2);

    // Confirm resolver returning VerificationUnavailable also does not archive anything extra
    let extra_pruned =
        priornoesis_memory::prune_shards_with_resolver(&storage, &repo, &resolver_unavail).unwrap();
    assert_eq!(extra_pruned, 0);
}

#[test]
fn memory_03b_purge_scoped_isolation_cascade_and_secure_vacuum() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo_a = tmp.path().join("repo_a");
    let repo_b = tmp.path().join("repo_b");
    init_git_repo(&repo_a);
    init_git_repo(&repo_b);
    let sk_a = priornoesis_core::git::resolve_store_context(&repo_a).store_key;
    let sk_b = priornoesis_core::git::resolve_store_context(&repo_b).store_key;
    assert_ne!(sk_a, sk_b);

    // 1. Blank SingleId is rejected BEFORE opening/creating state.sqlite
    let state_path = tmp.path().join("data/state.sqlite");
    assert!(!state_path.exists());
    let err_blank = priornoesis_memory::purge_shards_scoped(
        &storage,
        &repo_a,
        priornoesis_memory::PurgeScope::SingleId("   "),
        false,
    )
    .unwrap_err();
    assert!(err_blank.to_string().contains("non-empty"));
    assert!(!state_path.exists(), "blank SingleId must reject before state.sqlite creation");

    // 2. Seed Repo A (two anchored shards + link + preference) and Repo B (one anchored shard)
    let r_a1 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo_a.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Keep retry backoff bounded before lookup in repo A".to_string(),
            anchors_raw: vec![("lib.rs".to_string(), Some("anchor_fn".to_string()))],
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
    let r_a2 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo_a.clone(),
            kind: ShardKind::CostlyDeadEnd,
            statement: "Never retry backoff inside unbounded lock loop in repo A".to_string(),
            anchors_raw: vec![("lib.rs".to_string(), Some("anchor_fn".to_string()))],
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
    let r_a_pref = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo_a.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Always isolate namespace purges per git common dir".to_string(),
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
    let r_b1 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo_b.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Repo B must survive repo A purge untouched".to_string(),
            anchors_raw: vec![("lib.rs".to_string(), Some("anchor_fn".to_string()))],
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

    // Insert an explicit memory_link touching r_a1 to verify ON DELETE CASCADE
    {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_links (src_shard_id, dst_shard_id, link_type)
                 VALUES (?1, ?2, 'conflicts_with')",
                params![&r_a1.shard.id, &r_a2.shard.id],
            )
            .unwrap();
    }

    // 3. Purging missing or foreign ID deletes 0 and does not bump revision
    let rev_before = {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let rev: i64 = sdb
            .conn()
            .query_row(
                "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
                params![&sk_a],
                |r| r.get(0),
            )
            .unwrap();
        rev
    };
    let miss_rep = priornoesis_memory::purge_shards_scoped(
        &storage,
        &repo_a,
        priornoesis_memory::PurgeScope::SingleId(&r_b1.shard.id),
        false,
    )
    .unwrap();
    assert_eq!(miss_rep.deleted_shards, 0);
    assert_eq!(miss_rep.scope, "single_id");
    assert!(miss_rep.warning.is_none());

    // 4. SingleId purge deletes r_a1 + cascades memory_anchors & memory_links, leaving sibling & Repo B intact
    let single_rep = priornoesis_memory::purge_shards_scoped(
        &storage,
        &repo_a,
        priornoesis_memory::PurgeScope::SingleId(&r_a1.shard.id),
        false,
    )
    .unwrap();
    assert_eq!(single_rep.deleted_shards, 1);
    assert_eq!(single_rep.scope, "single_id");
    {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let rev_after: i64 = sdb
            .conn()
            .query_row(
                "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
                params![&sk_a],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rev_after, rev_before + 1);
        let anc_left: i64 = sdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_anchors WHERE shard_id = ?1",
                params![&r_a1.shard.id],
                |r| r.get(0),
            )
            .unwrap();
        let link_left: i64 = sdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_links WHERE src_shard_id = ?1 OR dst_shard_id = ?1",
                params![&r_a1.shard.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(anc_left, 0);
        assert_eq!(link_left, 0);
        assert_eq!(export_shards(&storage, &repo_a, true).unwrap().len(), 2);
        assert_eq!(export_shards(&storage, &repo_b, true).unwrap().len(), 1);
    }

    // 5. AllNamespace + secure_delete cleans Repo A completely with disclaimer while Repo B remains intact
    let all_rep = priornoesis_memory::purge_shards_scoped(
        &storage,
        &repo_a,
        priornoesis_memory::PurgeScope::AllNamespace,
        true,
    )
    .unwrap();
    assert_eq!(all_rep.deleted_shards, 2);
    assert_eq!(all_rep.scope, "all_namespace");
    assert!(all_rep.secure);
    let warn = all_rep.warning.unwrap();
    assert!(warn.contains("SSD wear-leveling"));
    assert!(warn.contains("cannot be forensically guaranteed"));
    assert_eq!(export_shards(&storage, &repo_a, true).unwrap().len(), 0);
    let b_shards = export_shards(&storage, &repo_b, true).unwrap();
    assert_eq!(b_shards.len(), 1);
    assert_eq!(b_shards[0].id, r_b1.shard.id);
    assert_ne!(r_a_pref.shard.id, b_shards[0].id);
    let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    assert!(sdb.integrity_check().unwrap());
}

#[test]
fn memory_03b_forget_detailed_outcomes_isolation_and_history_preservation() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo_a = tmp.path().join("repo_fa");
    let repo_b = tmp.path().join("repo_fb");
    init_git_repo(&repo_a);
    init_git_repo(&repo_b);
    let sk_a = priornoesis_core::git::resolve_store_context(&repo_a).store_key;
    let state_path = tmp.path().join("data/state.sqlite");

    // 1. Blank ID rejected before creating state.sqlite
    assert!(!state_path.exists());
    let err_blank = priornoesis_memory::forget_shard_detailed(&storage, &repo_a, "  \t ").unwrap_err();
    assert!(err_blank.to_string().contains("non-empty"));
    assert!(!state_path.exists());
    assert!(!priornoesis_memory::forget_shard(&storage, &repo_a, "  ").unwrap());

    // 2. Seed Repo A and Repo B
    let ra = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo_a.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Repo A shard preserves provenance across explicit forget".to_string(),
            anchors_raw: vec![("lib.rs".to_string(), Some("anchor_fn".to_string()))],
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
    let rb = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo_b.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Repo B shard must remain active when Repo A tries its ID".to_string(),
            anchors_raw: vec![("lib.rs".to_string(), Some("anchor_fn".to_string()))],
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

    let rev_0: i64 = {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        sdb.conn()
            .query_row(
                "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
                params![&sk_a],
                |r| r.get(0),
            )
            .unwrap()
    };

    // 3. Missing & foreign IDs return NotFoundInNamespace with ZERO revision bump and leave Repo B untouched
    for bad_id in ["mem_nonexistent_03b", rb.shard.id.as_str()] {
        let rep = priornoesis_memory::forget_shard_detailed(&storage, &repo_a, bad_id).unwrap();
        assert_eq!(rep.outcome, priornoesis_memory::ForgetOutcome::NotFoundInNamespace);
        assert!(!rep.forgotten);
        assert!(rep.previous_status.is_none());
        assert!(rep.current_status.is_none());
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let rev: i64 = sdb
            .conn()
            .query_row(
                "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
                params![&sk_a],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rev, rev_0);
    }
    assert_eq!(
        export_shards(&storage, &repo_b, false).unwrap()[0].status,
        ShardStatus::Active
    );

    // 4. First forget succeeds, bumps revision once, and preserves row + anchors + evidence
    let rep1 = priornoesis_memory::forget_shard_detailed(&storage, &repo_a, &ra.shard.id).unwrap();
    assert_eq!(rep1.outcome, priornoesis_memory::ForgetOutcome::Forgotten);
    assert!(rep1.forgotten);
    assert_eq!(rep1.previous_status, Some(ShardStatus::Active));
    assert_eq!(rep1.current_status, Some(ShardStatus::Forgotten));
    let rev_1: i64 = {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        sdb.conn()
            .query_row(
                "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
                params![&sk_a],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(rev_1, rev_0 + 1);

    // 5. Repeat forget is idempotent (AlreadyForgotten, forgotten=false, zero extra revision bump)
    let rep2 = priornoesis_memory::forget_shard_detailed(&storage, &repo_a, &ra.shard.id).unwrap();
    assert_eq!(rep2.outcome, priornoesis_memory::ForgetOutcome::AlreadyForgotten);
    assert!(!rep2.forgotten);
    assert_eq!(rep2.previous_status, Some(ShardStatus::Forgotten));
    assert_eq!(rep2.current_status, Some(ShardStatus::Forgotten));
    let rev_2: i64 = {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        sdb.conn()
            .query_row(
                "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
                params![&sk_a],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(rev_2, rev_1);

    let all = export_shards(&storage, &repo_a, true).unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].status, ShardStatus::Forgotten);
    assert_eq!(all[0].evidence_raw, "user_explicit");
    assert_eq!(all[0].anchors.len(), 1);
}

#[test]
fn memory_03b_non_active_exclusion_and_no_unintended_resurrection() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_non_active");
    init_git_repo(&repo);
    std::fs::write(
        repo.join("mod_a.rs"),
        "pub fn alpha_fn() -> i32 { 1 }\npub fn beta_fn() -> i32 { 2 }\n",
    )
    .unwrap();
    let run_git = |args: &[&str]| {
        let out = Command::new("git").args(args).current_dir(&repo).output().unwrap();
        assert!(out.status.success());
    };
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "add mod_a"]);
    let ctx = priornoesis_core::git::resolve_store_context(&repo);

    // Seed 3 shards, then retire each into forgotten / archived / superseded (with active replacement)
    let stmt_forg = "Keep alpha_fn input sanitized before lookup";
    let s_forg = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: stmt_forg.to_string(),
            anchors_raw: vec![("mod_a.rs".to_string(), Some("alpha_fn".to_string()))],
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
    let pre_forget_export = export_shards(&storage, &repo, false).unwrap();
    assert!(priornoesis_memory::forget_shard(&storage, &repo, &s_forg.shard.id).unwrap());

    let s_arch = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::CostlyDeadEnd,
            statement: "Never recurse alpha_fn inside retry handler".to_string(),
            anchors_raw: vec![("mod_a.rs".to_string(), Some("alpha_fn".to_string()))],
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
    let s_old_sup = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Legacy beta_fn requires pre-warm step v1".to_string(),
            anchors_raw: vec![("mod_a.rs".to_string(), Some("beta_fn".to_string()))],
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
    let s_new_act = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Updated beta_fn validates caller token on entry".to_string(),
            anchors_raw: vec![("mod_a.rs".to_string(), Some("beta_fn".to_string()))],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![s_old_sup.shard.id.clone()],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute(
                "UPDATE memory_shards SET status = 'archived' WHERE id = ?1",
                params![&s_arch.shard.id],
            )
            .unwrap();
    }
    let s_pref_forg = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Forgotten owner preference must never surface in hooks".to_string(),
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
    assert!(priornoesis_memory::forget_shard(&storage, &repo, &s_pref_forg.shard.id).unwrap());

    // 1. Recall, hook session, hook file, and bounded Locate read-only loader exclude ALL non-active statuses
    let mut primary_files = HashMap::new();
    let mut syms = HashSet::new();
    syms.insert("alpha_fn".to_string());
    syms.insert("beta_fn".to_string());
    primary_files.insert("mod_a.rs".to_string(), syms);
    let recalled = recall_shards(
        &storage,
        &RecallQuery {
            repo_root: repo.clone(),
            primary_files,
            neighbor_files: HashSet::new(),
            community_files: HashSet::new(),
            goal_text: "alpha_fn beta_fn".to_string(),
            include_preferences: true,
            limit: 10,
        },
    )
    .unwrap();
    let rec_ids: HashSet<String> = recalled.iter().map(|r| r.id.clone()).collect();
    assert!(!rec_ids.contains(&s_forg.shard.id));
    assert!(!rec_ids.contains(&s_arch.shard.id));
    assert!(!rec_ids.contains(&s_old_sup.shard.id));
    assert!(!rec_ids.contains(&s_pref_forg.shard.id));
    assert!(rec_ids.contains(&s_new_act.shard.id));

    let sess_hook =
        prepare_hook_session_recall(&storage, &repo, Some("s-03b-1"), Some("codex"), true);
    assert!(
        sess_hook.delivered_shards.is_empty(),
        "forgotten OWNER_PREFERENCE must stay excluded from session hook"
    );
    let file_hook = prepare_hook_file_recall(
        &storage,
        &repo,
        &[repo.join("mod_a.rs")],
        Some("s-03b-1"),
        Some("codex"),
        true,
    );
    let hook_ids: HashSet<String> = file_hook.delivered_shards.into_iter().map(|d| d.id).collect();
    assert!(!hook_ids.contains(&s_forg.shard.id));
    assert!(!hook_ids.contains(&s_arch.shard.id));
    assert!(!hook_ids.contains(&s_old_sup.shard.id));
    assert!(hook_ids.contains(&s_new_act.shard.id));

    {
        let ro_db = match priornoesis_storage::StateDb::open_coordinated_wal_reader(
            &storage.paths.state_db_file,
            LockWaitBudget::DEFAULT_RECALL,
        ) {
            priornoesis_storage::ReadOnlyStateOpen::Opened(db) => db,
            priornoesis_storage::ReadOnlyStateOpen::Absent => panic!("unexpected readonly open: absent"),
            priornoesis_storage::ReadOnlyStateOpen::Unavailable { reason, detail } => {
                panic!("unexpected readonly open: {reason:?} ({detail})")
            }
        };
        let ro = priornoesis_memory::load_recall_candidate_shards_bounded_readonly(
            &ro_db,
            &ctx.store_key,
            &["mod_a.rs".to_string()],
            true,
            &priornoesis_memory::BoundedReadOnlyMemoryBudgets::default(),
        )
        .unwrap();
        let ro_ids: HashSet<String> = ro.shards.iter().map(|r| r.shard.id.clone()).collect();
        assert!(!ro_ids.contains(&s_forg.shard.id));
        assert!(!ro_ids.contains(&s_arch.shard.id));
        assert!(!ro_ids.contains(&s_old_sup.shard.id));
        assert!(!ro_ids.contains(&s_pref_forg.shard.id));
        assert!(ro_ids.contains(&s_new_act.shard.id));
    }

    // 2. list --all, export --all, and status.by_status expose historical statuses
    let active_list = priornoesis_memory::list_shards(&storage, &repo, false).unwrap();
    assert_eq!(active_list.len(), 1);
    let all_list = priornoesis_memory::list_shards(&storage, &repo, true).unwrap();
    assert_eq!(all_list.len(), 5);
    let st = priornoesis_memory::status_summary(&storage, &repo).unwrap();
    assert_eq!(st.by_status.get("active").copied(), Some(1));
    assert_eq!(st.by_status.get("forgotten").copied(), Some(2));
    assert_eq!(st.by_status.get("archived").copied(), Some(1));
    assert_eq!(st.by_status.get("superseded").copied(), Some(1));

    // 3. Re-importing the pre-forget `active` JSONL snapshot goes to skipped_divergent_existing (never resurrects)
    let imp_active = import_shards_detailed_with_resolver(
        &storage,
        &repo,
        &pre_forget_export,
        &priornoesis_memory::LegacyV1Resolver::new(),
    )
    .unwrap();
    assert_eq!(imp_active.imported_new, 0);
    assert_eq!(imp_active.skipped_divergent_existing, 1);
    assert_eq!(imp_active.skipped_duplicates, 0);
    // Identical forgotten snapshot goes to skipped_duplicates
    let forg_export: Vec<MemoryShard> = export_shards(&storage, &repo, true)
        .unwrap()
        .into_iter()
        .filter(|s| s.id == s_forg.shard.id)
        .collect();
    let imp_same = import_shards_detailed_with_resolver(
        &storage,
        &repo,
        &forg_export,
        &priornoesis_memory::LegacyV1Resolver::new(),
    )
    .unwrap();
    assert_eq!(imp_same.imported_new, 0);
    assert_eq!(imp_same.skipped_duplicates, 1);
    assert_eq!(imp_same.skipped_divergent_existing, 0);

    // 4. Remember & Distill never reactivate retired records (new explicit write allocates fresh TENTATIVE ID)
    let rem_new = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: stmt_forg.to_string(),
            anchors_raw: vec![("mod_a.rs".to_string(), Some("alpha_fn".to_string()))],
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
    assert_ne!(rem_new.shard.id, s_forg.shard.id);
    assert_eq!(rem_new.shard.status, ShardStatus::Active);
    assert_eq!(rem_new.shard.trust, TrustTier::Tentative);

    let distill_cap = json!({
        "user_constraints": [],
        "pinned_locations": [],
        "dead_ends": ["mod_a.rs:alpha_fn — Never recurse alpha_fn inside retry handler"]
    });
    struct AcceptFirstDurableBackend;
    impl DecisionBackend for AcceptFirstDurableBackend {
        fn decide(&self, req: &DecisionRequest) -> Result<DecisionResponse, JudgmentError> {
            let mut ans = serde_json::Map::new();
            for k in req.questions.keys() {
                let score = if k.starts_with("durable_") { 0.95 } else { 0.05 };
                ans.insert(k.clone(), json!({"type": "noul", "noul": score}));
            }
            Ok(DecisionResponse::from_value(json!({"answers": ans})))
        }
    }
    let dist_summary = distill_capsule(
        &storage,
        &repo,
        &distill_cap,
        "manual_distill",
        Some(&AcceptFirstDurableBackend),
    )
    .unwrap();
    assert_eq!(dist_summary.saved, 1);
    let after_all: HashMap<String, ShardStatus> = export_shards(&storage, &repo, true)
        .unwrap()
        .into_iter()
        .map(|s| (s.id, s.status))
        .collect();
    assert_eq!(after_all.get(&s_forg.shard.id), Some(&ShardStatus::Forgotten));
    assert_eq!(after_all.get(&s_arch.shard.id), Some(&ShardStatus::Archived));
    assert_eq!(after_all.get(&s_old_sup.shard.id), Some(&ShardStatus::Superseded));
    assert_eq!(after_all.get(&s_pref_forg.shard.id), Some(&ShardStatus::Forgotten));
}

#[test]
fn memory_03b_owner_preference_prune_retention_vs_decay_and_explicit_retirement() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_pref_ret");
    init_git_repo(&repo);
    let ctx = priornoesis_core::git::resolve_store_context(&repo);

    let now = priornoesis_core::now_unix_secs();
    let ts_180d = now - 180.0 * 86_400.0;
    let ts_60d = now - 60.0 * 86_400.0;
    let ts_300d = now - 300.0 * 86_400.0;

    {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute_batch(&format!(
                "INSERT INTO memory_shards
                 (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
                  corroboration_count, version, created_at, updated_at)
                 VALUES
                 ('pref_180d', '{sk}', 'OWNER_PREFERENCE', 'Keep generated artifacts outside tracked files', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{{}}', 1, 1, {ts_180d}, {ts_180d}),
                 ('inv_180d', '{sk}', 'HIDDEN_INVARIANT', 'Aged tentative invariant should archive below 0.12', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{{}}', 1, 1, {ts_180d}, {ts_180d}),
                 ('dead_180d', '{sk}', 'COSTLY_DEAD_END', 'Aged tentative dead-end should archive below 0.12', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{{}}', 1, 1, {ts_180d}, {ts_180d}),
                 ('leg_60d', '{sk}', 'HIDDEN_INVARIANT', 'Legacy EVIDENCE_VERIFIED 60d stays retained by 90d curve', 'repository', 'EVIDENCE_VERIFIED', 'active', 'test:ok', '{{}}', 1, 1, {ts_60d}, {ts_60d}),
                 ('leg_300d', '{sk}', 'HIDDEN_INVARIANT', 'Legacy EVIDENCE_VERIFIED 300d decays below 0.12 and archives', 'repository', 'EVIDENCE_VERIFIED', 'active', 'test:ok', '{{}}', 1, 1, {ts_300d}, {ts_300d});

                 INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, last_state)
                 VALUES
                 ('anc_inv_180', 'inv_180d', 0, 'lib.rs', 'anchor_fn', 'ANCHOR_UNCHANGED'),
                 ('anc_dead_180', 'dead_180d', 0, 'lib.rs', 'anchor_fn', 'ANCHOR_UNCHANGED'),
                 ('anc_leg_60', 'leg_60d', 0, 'lib.rs', 'anchor_fn', 'ANCHOR_UNCHANGED'),
                 ('anc_leg_300', 'leg_300d', 0, 'lib.rs', 'anchor_fn', 'ANCHOR_UNCHANGED');",
                sk = ctx.store_key
            ))
            .unwrap();
    }

    let pruned = prune_shards(&storage, &repo).unwrap();
    assert_eq!(pruned, 3, "inv_180d, dead_180d, and leg_300d should archive");

    let by_id: HashMap<String, MemoryShard> = export_shards(&storage, &repo, true)
        .unwrap()
        .into_iter()
        .map(|s| (s.id.clone(), s))
        .collect();
    let pref = by_id.get("pref_180d").unwrap();
    assert_eq!(pref.status, ShardStatus::Active);
    assert_eq!(pref.trust, TrustTier::Tentative);
    assert!((pref.updated_at - ts_180d).abs() < 1e-3, "prune must not refresh timestamps");
    assert_eq!(by_id.get("leg_60d").unwrap().status, ShardStatus::Active);
    assert_eq!(by_id.get("inv_180d").unwrap().status, ShardStatus::Archived);
    assert_eq!(by_id.get("dead_180d").unwrap().status, ShardStatus::Archived);
    assert_eq!(by_id.get("leg_300d").unwrap().status, ShardStatus::Archived);

    // Consumer retrieval decay still applies conservatively to aged OWNER_PREFERENCE (retention != active eligibility)
    let w_consumer = effective_consumer_decay_weight(pref, now);
    let l4_decay = compute_l4_conservative_decay(pref.created_at, pref.updated_at, now, pref.corroboration_count);
    assert!(w_consumer < 0.01);
    assert!(l4_decay.below_threshold);

    // OWNER_PREFERENCE remains explicitly supersedable and explicitly forgettable
    let sup_rep = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Store generated indexes and sidecars under XDG cache directory".to_string(),
            anchors_raw: vec![],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec!["pref_180d".to_string()],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    assert_eq!(sup_rep.shard.status, ShardStatus::Active);
    let after_sup: HashMap<String, ShardStatus> = export_shards(&storage, &repo, true)
        .unwrap()
        .into_iter()
        .map(|s| (s.id, s.status))
        .collect();
    assert_eq!(after_sup.get("pref_180d"), Some(&ShardStatus::Superseded));

    let forg = priornoesis_memory::forget_shard_detailed(&storage, &repo, &sup_rep.shard.id).unwrap();
    assert_eq!(forg.outcome, priornoesis_memory::ForgetOutcome::Forgotten);
}

#[test]
fn memory_04a_readonly_revision_observation_distinguishes_absent_zero_present_and_malformed() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_rev_obs");
    init_git_repo(&repo);
    let ctx = priornoesis_core::git::resolve_store_context(&repo);

    // 1. Store absent -> StoreAbsent without creating state.sqlite
    assert!(!storage.paths.state_db_file.exists());
    let obs_abs = priornoesis_memory::observe_memory_revision_readonly(
        &storage.paths.state_db_file,
        &ctx.store_key,
        LockWaitBudget::DEFAULT_RECALL,
        250,
    );
    assert_eq!(
        obs_abs,
        priornoesis_memory::MemoryRevisionReadResult::Observed(
            priornoesis_memory::MemoryRevisionObservation::StoreAbsent
        )
    );
    assert!(!storage.paths.state_db_file.exists());

    // 2. Initialized empty DB -> RevisionRowAbsent { namespace_has_shards: false }
    {
        let _sdb = storage
            .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap();
    }
    let obs_empty = priornoesis_memory::observe_memory_revision_readonly(
        &storage.paths.state_db_file,
        &ctx.store_key,
        LockWaitBudget::DEFAULT_RECALL,
        250,
    );
    assert_eq!(
        obs_empty,
        priornoesis_memory::MemoryRevisionReadResult::Observed(
            priornoesis_memory::MemoryRevisionObservation::RevisionRowAbsent {
                namespace_has_shards: false
            }
        )
    );

    // 3. Explicit revision=0 row is distinct from absent revision row
    {
        let sdb = storage
            .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_store_revisions (store_key, revision, updated_at)
                 VALUES (?1, 0, 100.0)",
                params![&ctx.store_key],
            )
            .unwrap();
    }
    let obs_zero = priornoesis_memory::observe_memory_revision_readonly(
        &storage.paths.state_db_file,
        &ctx.store_key,
        LockWaitBudget::DEFAULT_RECALL,
        250,
    );
    assert_eq!(
        obs_zero,
        priornoesis_memory::MemoryRevisionReadResult::Observed(
            priornoesis_memory::MemoryRevisionObservation::Present { revision: 0 }
        )
    );

    // 4. Deleting revision row after inserting a shard yields RevisionRowAbsent { namespace_has_shards: true }
    let up = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Preserve explicit revision zero vs absent row distinction".to_string(),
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
    assert!(!up.shard.id.is_empty());
    assert_eq!(
        priornoesis_memory::observe_memory_revision_readonly(
            &storage.paths.state_db_file,
            &ctx.store_key,
            LockWaitBudget::DEFAULT_RECALL,
            250,
        ),
        priornoesis_memory::MemoryRevisionReadResult::Observed(
            priornoesis_memory::MemoryRevisionObservation::Present { revision: 1 }
        )
    );
    {
        let sdb = storage
            .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap();
        sdb.conn()
            .execute(
                "DELETE FROM memory_store_revisions WHERE store_key = ?1",
                params![&ctx.store_key],
            )
            .unwrap();
    }
    assert_eq!(
        priornoesis_memory::observe_memory_revision_readonly(
            &storage.paths.state_db_file,
            &ctx.store_key,
            LockWaitBudget::DEFAULT_RECALL,
            250,
        ),
        priornoesis_memory::MemoryRevisionReadResult::Observed(
            priornoesis_memory::MemoryRevisionObservation::RevisionRowAbsent {
                namespace_has_shards: true
            }
        )
    );

    // 5. Malformed negative revision row -> Unestablished
    {
        let sdb = storage
            .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_store_revisions (store_key, revision, updated_at)
                 VALUES (?1, -7, 100.0)",
                params![&ctx.store_key],
            )
            .unwrap();
    }
    assert_eq!(
        priornoesis_memory::observe_memory_revision_readonly(
            &storage.paths.state_db_file,
            &ctx.store_key,
            LockWaitBudget::DEFAULT_RECALL,
            250,
        ),
        priornoesis_memory::MemoryRevisionReadResult::Observed(
            priornoesis_memory::MemoryRevisionObservation::Unestablished
        )
    );

    // 6. Orphan non-empty -wal without -shm fails closed (WalRecoveryRequiresWriter) with zero -shm creation
    let wal_path = tmp.path().join("data/state.sqlite-wal");
    let shm_path = tmp.path().join("data/state.sqlite-shm");
    std::fs::write(&wal_path, vec![0xAAu8; 4096]).unwrap();
    let _ = std::fs::remove_file(&shm_path);
    match priornoesis_memory::observe_memory_revision_readonly(
        &storage.paths.state_db_file,
        &ctx.store_key,
        LockWaitBudget::DEFAULT_RECALL,
        250,
    ) {
        priornoesis_memory::MemoryRevisionReadResult::Unavailable { reason, .. } => {
            assert_eq!(
                reason,
                priornoesis_storage::ReadOnlyUnavailableReason::WalRecoveryRequiresWriter
            );
        }
        other => panic!("expected Unavailable WalRecoveryRequiresWriter, got {other:?}"),
    }
    assert!(!shm_path.exists());
}

#[test]
fn memory_04a_concurrent_wal_snapshot_binding_prevents_revision_data_skew() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_wal_snap");
    init_git_repo(&repo);
    let ctx = priornoesis_core::git::resolve_store_context(&repo);

    // Part 1: Deterministic WAL read-snapshot pin against concurrent writer commit
    let s1 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Pinned snapshot shard observed alongside revision 1".to_string(),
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

    // Hold RW handle open briefly so live WAL files remain active while reader inspects snapshot 1
    let sdb_hold = storage
        .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
        .unwrap();
    let ro_db = match priornoesis_storage::StateDb::open_coordinated_wal_reader(
        &storage.paths.state_db_file,
        LockWaitBudget::DEFAULT_RECALL,
    ) {
        priornoesis_storage::ReadOnlyStateOpen::Opened(db) => db,
        _ => panic!("expected coordinated WAL reader to open"),
    };
    // Pin MVCC snapshot at revision=1 via BEGIN DEFERRED + dummy read BEFORE concurrent forget
    ro_db.conn().execute_batch("BEGIN DEFERRED;").unwrap();
    let pinned_probe: i64 = ro_db
        .conn()
        .query_row("SELECT revision FROM memory_store_revisions LIMIT 1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(pinned_probe, 1);
    drop(sdb_hold);

    // Concurrent writer forgets S1 -> commits revision=2 on newer WAL frame
    assert!(priornoesis_memory::forget_shard(&storage, &repo, &s1.shard.id).unwrap());

    // Bounded reader on pinned snapshot must observe S1 active AND revision=1 (NEVER revision=2!)
    let pinned_loaded = priornoesis_memory::load_recall_candidate_shards_bounded_readonly(
        &ro_db,
        &ctx.store_key,
        &["lib.rs".to_string()],
        true,
        &priornoesis_memory::BoundedReadOnlyMemoryBudgets::default(),
    )
    .unwrap();
    assert_eq!(
        pinned_loaded.observed_revision,
        priornoesis_memory::MemoryRevisionObservation::Present { revision: 1 }
    );
    assert_eq!(pinned_loaded.shards.len(), 1);
    assert_eq!(pinned_loaded.shards[0].shard.id, s1.shard.id);
    ro_db.conn().execute_batch("ROLLBACK;").unwrap();

    // Subsequent autocommit read sees both forgotten empty active set AND revision=2
    let fresh_loaded = priornoesis_memory::load_recall_candidate_shards_bounded_readonly(
        &ro_db,
        &ctx.store_key,
        &["lib.rs".to_string()],
        true,
        &priornoesis_memory::BoundedReadOnlyMemoryBudgets::default(),
    )
    .unwrap();
    assert_eq!(
        fresh_loaded.observed_revision,
        priornoesis_memory::MemoryRevisionObservation::Present { revision: 2 }
    );
    assert!(fresh_loaded.shards.is_empty());
    drop(ro_db);

    // Part 2: Concurrent writer + bounded WAL reader stress verifying exact revision <-> active set alignment
    let expected_by_rev: std::sync::Arc<std::sync::Mutex<HashMap<i64, HashSet<String>>>> =
        std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
    {
        let mut m = expected_by_rev.lock().unwrap();
        m.insert(2, HashSet::new());
    }
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let start_barrier = Arc::new(Barrier::new(2));

    let st_w = storage.clone();
    let repo_w = repo.clone();
    let sk_w = ctx.store_key.clone();
    let map_w = Arc::clone(&expected_by_rev);
    let done_w = Arc::clone(&done);
    let bar_w = Arc::clone(&start_barrier);

    let writer = std::thread::spawn(move || {
        bar_w.wait();
        let mut active_ids: Vec<String> = Vec::new();
        for i in 0..18 {
            if i % 3 != 2 || active_ids.is_empty() {
                let res = upsert_memory_shard(
                    &st_w,
                    &UpsertRequest {
                        repo_root: repo_w.clone(),
                        kind: ShardKind::OwnerPreference,
                        statement: format!("Concurrent stress invariant rule #{i:02}"),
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
                active_ids.push(res.shard.id);
            } else {
                let bye = active_ids.remove(0);
                if i % 6 == 2 {
                    assert!(priornoesis_memory::forget_shard(&st_w, &repo_w, &bye).unwrap());
                } else {
                    let p = priornoesis_memory::purge_shards_scoped(
                        &st_w,
                        &repo_w,
                        priornoesis_memory::PurgeScope::SingleId(&bye),
                        false,
                    )
                    .unwrap();
                    assert_eq!(p.deleted_shards, 1);
                }
            }
            let sdb = st_w.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
            let rev: i64 = sdb
                .conn()
                .query_row(
                    "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
                    params![&sk_w],
                    |r| r.get(0),
                )
                .unwrap();
            let set: HashSet<String> = active_ids.iter().cloned().collect();
            map_w.lock().unwrap().insert(rev, set);
        }
        done_w.store(true, std::sync::atomic::Ordering::Release);
    });

    start_barrier.wait();
    let mut consistent_reads = 0usize;
    while !done.load(std::sync::atomic::Ordering::Acquire) || consistent_reads < 10 {
        if let priornoesis_storage::ReadOnlyStateOpen::Opened(reader_db) =
            priornoesis_storage::StateDb::open_coordinated_wal_reader(
                &storage.paths.state_db_file,
                LockWaitBudget::DEFAULT_RECALL,
            )
        {
            if let Ok(loaded) = priornoesis_memory::load_recall_candidate_shards_bounded_readonly(
                &reader_db,
                &ctx.store_key,
                &["lib.rs".to_string()],
                true,
                &priornoesis_memory::BoundedReadOnlyMemoryBudgets::default(),
            ) {
                if let priornoesis_memory::MemoryRevisionObservation::Present { revision } =
                    loaded.observed_revision
                {
                    let got: HashSet<String> =
                        loaded.shards.iter().map(|s| s.shard.id.clone()).collect();
                    if let Some(exp) = expected_by_rev.lock().unwrap().get(&revision) {
                        assert_eq!(
                            &got, exp,
                            "revision={revision} skewed against observed active shards"
                        );
                        consistent_reads += 1;
                    }
                }
            }
        }
        if done.load(std::sync::atomic::Ordering::Acquire) && consistent_reads >= 10 {
            break;
        }
    }
    writer.join().unwrap();
    assert!(consistent_reads >= 10);
}

#[test]
fn memory_04b_delivery_identity_material_sensitivity_decay_stability_and_scope_boundaries() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo_a = tmp.path().join("repo_04b_a");
    let repo_b = tmp.path().join("repo_04b_b");
    init_git_repo(&repo_a);
    init_git_repo(&repo_b);
    std::fs::write(repo_a.join("lib.rs"), "pub fn anchor_fn() { let _x = 1; }\n").unwrap();
    std::fs::write(repo_a.join("other.rs"), "pub fn other_fn() {}\n").unwrap();
    Command::new("git")
        .args(["add", "."])
        .current_dir(&repo_a)
        .output()
        .unwrap();
    Command::new("git")
        .args(["commit", "-m", "add other"])
        .current_dir(&repo_a)
        .output()
        .unwrap();

    // Seed OwnerPreference + HiddenInvariant anchored to lib.rs::anchor_fn
    let pref = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo_a.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Keep anchor_fn error path deterministic across callers".to_string(),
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
    let inv = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo_a.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "anchor_fn requires bounded retry state".to_string(),
            anchors_raw: vec![("lib.rs".to_string(), Some("anchor_fn".to_string()))],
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

    // Enable tracked lifecycle for claude|s04b at epoch=0
    let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
    cdb.conn()
        .execute(
            "INSERT INTO anchor_meters (host_session_key, platform, session_id, compact_epoch, lifecycle_tracked, last_compact_ts, meter_json, updated_at)
             VALUES ('claude|s04b', 'claude', 's04b', 0, 1, 0.0, '{}', 1.0),
                    ('codex|s04b', 'codex', 's04b', 0, 1, 0.0, '{}', 1.0),
                    ('claude|s04b_other', 'claude', 's04b_other', 0, 1, 0.0, '{}', 1.0)",
            [],
        )
        .unwrap();
    drop(cdb);

    // Explicit recall emits canonical dsig-v1: signatures
    let mut prim = HashMap::new();
    prim.insert("lib.rs".to_string(), HashSet::new());
    let recalled_1 = recall_shards(
        &storage,
        &RecallQuery {
            repo_root: repo_a.clone(),
            primary_files: prim.clone(),
            include_preferences: true,
            limit: 8,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(recalled_1.len(), 2);
    for r in &recalled_1 {
        assert!(
            r.state_sig.starts_with(priornoesis_memory::DELIVERY_IDENTITY_VERSION_PREFIX),
            "expected dsig-v1: got {}",
            r.state_sig
        );
    }

    // Insignificant age decay (+5 days) must NOT change dsig-v1: or redeliver in same epoch (P5)
    {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let five_days_ago = priornoesis_core::now_unix_secs() - 5.0 * 86_400.0;
        sdb.conn()
            .execute(
                "UPDATE memory_shards SET created_at = ?1, updated_at = ?1",
                params![five_days_ago],
            )
            .unwrap();
    }
    let recalled_aged = recall_shards(
        &storage,
        &RecallQuery {
            repo_root: repo_a.clone(),
            primary_files: prim.clone(),
            include_preferences: true,
            limit: 8,
            ..Default::default()
        },
    )
    .unwrap();
    let sig_map_1: HashMap<String, String> = recalled_1
        .iter()
        .map(|r| (r.id.clone(), r.state_sig.clone()))
        .collect();
    for r in &recalled_aged {
        assert_eq!(sig_map_1.get(&r.id), Some(&r.state_sig));
    }

    // Mark hook_file receipt for claude|s04b in epoch 0 -> repeat hook_file suppressed,
    // BUT explicit caller-requested recall_shards remains non-suppressed (P8),
    // AND different platform (codex|s04b) / different session (claude|s04b_other) / bumped epoch=1 are NOT suppressed (P6).
    let hf1 = prepare_hook_file_recall(
        &storage,
        &repo_a,
        &[repo_a.join("lib.rs")],
        Some("s04b"),
        Some("claude"),
        false,
    );
    assert_eq!(hf1.delivered_shards.len(), 1);
    assert_eq!(hf1.delivered_shards[0].id, inv.shard.id);
    assert_eq!(hf1.delivered_shards[0].state_sig, sig_map_1[&inv.shard.id]);
    assert_eq!(
        priornoesis_memory::mark_shards_delivered(
            &storage,
            &repo_a,
            &hf1.delivered_shards,
            Some("s04b"),
            Some("claude"),
            "hook_file",
            hf1.compact_epoch,
        ),
        1
    );

    let hf2_sup = prepare_hook_file_recall(
        &storage,
        &repo_a,
        &[repo_a.join("lib.rs")],
        Some("s04b"),
        Some("claude"),
        false,
    );
    assert!(hf2_sup.banner.is_empty());
    assert_eq!(hf2_sup.suppressed_count, 1);

    let recalled_explicit = recall_shards(
        &storage,
        &RecallQuery {
            repo_root: repo_a.clone(),
            primary_files: prim.clone(),
            include_preferences: true,
            limit: 8,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(recalled_explicit.len(), 2);

    let hf_codex = prepare_hook_file_recall(
        &storage,
        &repo_a,
        &[repo_a.join("lib.rs")],
        Some("s04b"),
        Some("codex"),
        false,
    );
    assert_eq!(hf_codex.delivered_shards.len(), 1);
    let hf_other_sess = prepare_hook_file_recall(
        &storage,
        &repo_a,
        &[repo_a.join("lib.rs")],
        Some("s04b_other"),
        Some("claude"),
        false,
    );
    assert_eq!(hf_other_sess.delivered_shards.len(), 1);

    // Material anchor modification (AnchorUnchanged -> CodeModifiedSinceSaved) changes dsig-v1:
    // and re-enables delivery within the SAME epoch=0 (P4)!
    std::fs::write(repo_a.join("lib.rs"), "pub fn anchor_fn() { let _x = 999; }\n").unwrap();
    let hf_mod = prepare_hook_file_recall(
        &storage,
        &repo_a,
        &[repo_a.join("lib.rs")],
        Some("s04b"),
        Some("claude"),
        false,
    );
    assert_eq!(hf_mod.delivered_shards.len(), 1);
    assert_ne!(hf_mod.delivered_shards[0].state_sig, sig_map_1[&inv.shard.id]);
    assert!(hf_mod.banner.contains("CODE_MODIFIED_SINCE_SAVED"));
    let _ = (pref, repo_b);
}

#[test]
fn memory_04b_missing_conflicting_session_and_legacy_receipts_never_suppress() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_04b_guards");
    init_git_repo(&repo);

    let inv = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Guard anchor_fn against legacy or invalid receipt suppression".to_string(),
            anchors_raw: vec![("lib.rs".to_string(), Some("anchor_fn".to_string()))],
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
    let pref = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Never suppress preferences under legacy 16-hex receipt signatures".to_string(),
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

    // Missing / blank / "default" / invalid-platform scope must resolve to None & mark 0 rows (P7)
    assert!(priornoesis_memory::resolve_delivery_scope_identity(None, Some("claude"), &repo).is_none());
    assert!(priornoesis_memory::resolve_delivery_scope_identity(Some(""), Some("claude"), &repo).is_none());
    assert!(priornoesis_memory::resolve_delivery_scope_identity(Some("default"), Some("claude"), &repo).is_none());
    assert!(priornoesis_memory::resolve_delivery_scope_identity(Some("s1"), Some("bogus_host"), &repo).is_none());

    let ctx = priornoesis_core::git::resolve_store_context(&repo);
    let bogus_ref = vec![priornoesis_memory::DeliveredShardRef {
        id: inv.shard.id.clone(),
        store_key: ctx.store_key.clone(),
        state_sig: "dsig-v1:00000000000000000000000000000000".to_string(),
        conflict_partners: vec![],
    }];
    assert_eq!(
        priornoesis_memory::mark_shards_delivered(&storage, &repo, &bogus_ref, Some("default"), Some("claude"), "locate", Some(0)),
        0
    );
    assert_eq!(
        priornoesis_memory::mark_shards_delivered(&storage, &repo, &bogus_ref, Some("s_valid"), Some("claude"), "locate", Some(-1)),
        0
    );

    // Seed lifecycle_tracked=1 at epoch=0 AND pre-seed INCOMPATIBLE legacy 16-hex receipts + corrupt future delivered_at
    let scope_hash = priornoesis_core::DeliveryScope {
        platform: priornoesis_core::Platform::Claude,
        store_key: ctx.store_key.clone(),
        session_id: "s_leg".to_string(),
    }
    .scope_hash();
    {
        let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let now = priornoesis_core::now_unix_secs();
        cdb.conn()
            .execute(
                "INSERT INTO anchor_meters (host_session_key, platform, session_id, compact_epoch, lifecycle_tracked, last_compact_ts, meter_json, updated_at)
                 VALUES ('claude|s_leg', 'claude', 's_leg', 0, 1, 0.0, '{}', 1.0)",
                [],
            )
            .unwrap();
        // Legacy 16-hex SHA-256 signature for inv.shard.id & 16-hex BLAKE3 signature for pref.shard.id
        cdb.conn()
            .execute(
                "INSERT INTO memory_seen_deliveries (delivery_scope_hash, shard_id, compact_epoch, state_sig, channel, delivered_at)
                 VALUES (?1, ?2, 0, 'abcdef0123456789', 'hook_file', ?4),
                        (?1, ?3, 0, '0123456789abcdef', 'locate', ?4)",
                params![&scope_hash, &inv.shard.id, &pref.shard.id, now],
            )
            .unwrap();
    }

    let r_file = prepare_hook_file_recall(
        &storage,
        &repo,
        &[repo.join("lib.rs")],
        Some("s_leg"),
        Some("claude"),
        false,
    );
    assert_eq!(r_file.delivered_shards.len(), 1);
    assert_eq!(r_file.suppressed_count, 0);

    let r_sess = prepare_hook_session_recall(
        &storage,
        &repo,
        Some("s_leg"),
        Some("claude"),
        false,
    );
    assert_eq!(r_sess.delivered_shards.len(), 1);
    assert_eq!(r_sess.suppressed_count, 0);

    // Corrupt future delivered_at (> now + 300s) even with matching dsig-v1: MUST NOT suppress!
    {
        let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let fut = priornoesis_core::now_unix_secs() + 900.0;
        cdb.conn()
            .execute(
                "INSERT OR REPLACE INTO memory_seen_deliveries (delivery_scope_hash, shard_id, compact_epoch, state_sig, channel, delivered_at)
                 VALUES (?1, ?2, 0, ?3, 'locate', ?4)",
                params![&scope_hash, &inv.shard.id, &r_file.delivered_shards[0].state_sig, fut],
            )
            .unwrap();
    }
    let r_fut = prepare_hook_file_recall(
        &storage,
        &repo,
        &[repo.join("lib.rs")],
        Some("s_leg"),
        Some("claude"),
        false,
    );
    assert_eq!(r_fut.delivered_shards.len(), 1);
}

#[test]
fn memory_04b_r1_bound_epoch_and_queued_memory_revalidation_controls() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_04b_r1");
    init_git_repo(&repo);
    let skey = priornoesis_core::git::resolve_store_context(&repo).store_key;
    let resolver = priornoesis_memory::LegacyV1Resolver::new();

    let s_valid = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "R1 valid invariant anchor_fn stays eligible when unchanged".to_string(),
            anchors_raw: vec![("lib.rs".to_string(), Some("anchor_fn".to_string()))],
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
    let s_extra = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::CostlyDeadEnd,
            statement: "R1 secondary deadend on anchor_fn for forget and purge and archive".to_string(),
            anchors_raw: vec![("lib.rs".to_string(), Some("anchor_fn".to_string()))],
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

    // 1. Pre-emission epoch binding & atomic post-flush verification
    assert!(priornoesis_memory::bind_delivery_target_before_emission(&storage, &repo, None, Some("claude"), None).is_none());
    assert!(priornoesis_memory::bind_delivery_target_before_emission(&storage, &repo, Some("default"), Some("claude"), None).is_none());
    assert!(priornoesis_memory::bind_delivery_target_before_emission(&storage, &repo, Some("s_r1"), Some("claude"), Some(-1)).is_none());
    assert!(priornoesis_memory::bind_delivery_target_before_emission(&storage, &repo, Some("s_r1"), Some("claude"), None).is_none(), "untracked lifecycle must fail open");

    {
        let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        cdb.conn()
            .execute(
                "INSERT INTO anchor_meters (host_session_key, platform, session_id, compact_epoch, lifecycle_tracked, last_compact_ts, meter_json, updated_at)
                 VALUES ('claude|s_r1', 'claude', 's_r1', 0, 1, 0.0, '{}', 1.0)",
                [],
            )
            .unwrap();
    }

    let bound_ep0 = priornoesis_memory::bind_delivery_target_before_emission(&storage, &repo, Some("s_r1"), Some("claude"), None).unwrap();
    assert_eq!(bound_ep0.compact_epoch, 0);
    assert!(!bound_ep0.explicit_epoch_override);

    let recalled = prepare_hook_file_recall(&storage, &repo, &[repo.join("lib.rs")], Some("s_r1"), Some("claude"), false);
    assert_eq!(recalled.delivered_shards.len(), 2);
    let valid_ref = vec![recalled
        .delivered_shards
        .iter()
        .find(|d| d.id == s_valid.shard.id)
        .unwrap()
        .clone()];
    let extra_ref = vec![recalled
        .delivered_shards
        .iter()
        .find(|d| d.id == s_extra.shard.id)
        .unwrap()
        .clone()];

    // Revalidation passes cleanly at ep=0 when nothing changed and nothing delivered yet
    {
        let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        assert_eq!(
            priornoesis_memory::revalidate_queued_memory_delivery(
                &storage,
                &cdb,
                &repo,
                &valid_ref,
                false,
                priornoesis_core::Platform::Claude,
                Some("s_r1"),
                Some(0),
                &resolver,
            ),
            priornoesis_memory::QueuedMemoryRevalidation::StillEligible
        );
    }

    // Advance epoch 0 -> 1 BEFORE committing bound_ep0 -> MUST skip commit!
    {
        let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        cdb.conn()
            .execute("UPDATE anchor_meters SET compact_epoch = 1 WHERE host_session_key = 'claude|s_r1'", [])
            .unwrap();
    }
    assert_eq!(
        priornoesis_memory::commit_bound_delivery_receipts(&storage, &repo, &valid_ref, &bound_ep0, "locate"),
        0
    );

    // Explicit epoch override STILL works even when live epoch != override, AND monotonic upsert forbids downgrading epoch=2 back to epoch=1
    let explicit_ep2 = priornoesis_memory::bind_delivery_target_before_emission(&storage, &repo, Some("s_r1"), Some("claude"), Some(2)).unwrap();
    assert!(explicit_ep2.explicit_epoch_override);
    assert_eq!(priornoesis_memory::commit_bound_delivery_receipts(&storage, &repo, &valid_ref, &explicit_ep2, "locate"), 1);
    let bound_ep1 = priornoesis_memory::bind_delivery_target_before_emission(&storage, &repo, Some("s_r1"), Some("claude"), None).unwrap();
    assert_eq!(bound_ep1.compact_epoch, 1);
    let _ = priornoesis_memory::commit_bound_delivery_receipts(&storage, &repo, &valid_ref, &bound_ep1, "hook_file");
    {
        let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let scope_h = priornoesis_core::DeliveryScope {
            platform: priornoesis_core::Platform::Claude,
            store_key: skey.clone(),
            session_id: "s_r1".to_string(),
        }
        .scope_hash();
        let stored_ep: i64 = cdb
            .conn()
            .query_row(
                "SELECT compact_epoch FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1 AND shard_id = ?2",
                params![&scope_h, &s_valid.shard.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stored_ep, 2, "monotonic upsert must not downgrade newer epoch=2 back to epoch=1");
    }

    // Identical receipt already present in live epoch=1 -> OmitAlreadyDelivered
    assert_eq!(
        priornoesis_memory::commit_bound_delivery_receipts(&storage, &repo, &extra_ref, &bound_ep1, "locate"),
        1
    );
    {
        let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        assert_eq!(
            priornoesis_memory::revalidate_queued_memory_delivery(
                &storage,
                &cdb,
                &repo,
                &extra_ref,
                false,
                priornoesis_core::Platform::Claude,
                Some("s_r1"),
                Some(1),
                &resolver,
            ),
            priornoesis_memory::QueuedMemoryRevalidation::OmitAlreadyDelivered
        );
    }

    // Switch to clean untracked/ep=5 scope `s_r2` so we test DB/disk state transitions cleanly
    {
        let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        // Forgotten -> OmitIneligible
        assert!(priornoesis_memory::forget_shard(&storage, &repo, &s_extra.shard.id).unwrap());
        assert_eq!(
            priornoesis_memory::revalidate_queued_memory_delivery(
                &storage, &cdb, &repo, &extra_ref, false, priornoesis_core::Platform::Claude, Some("s_r2"), Some(0), &resolver
            ),
            priornoesis_memory::QueuedMemoryRevalidation::OmitIneligible
        );
        // Archived & Superseded -> OmitIneligible
        {
            let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
            sdb.conn().execute("UPDATE memory_shards SET status = 'archived' WHERE id = ?1", params![&s_extra.shard.id]).unwrap();
        }
        assert_eq!(
            priornoesis_memory::revalidate_queued_memory_delivery(
                &storage, &cdb, &repo, &extra_ref, false, priornoesis_core::Platform::Claude, Some("s_r2"), Some(0), &resolver
            ),
            priornoesis_memory::QueuedMemoryRevalidation::OmitIneligible
        );
        {
            let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
            sdb.conn().execute("UPDATE memory_shards SET status = 'superseded' WHERE id = ?1", params![&s_extra.shard.id]).unwrap();
        }
        assert_eq!(
            priornoesis_memory::revalidate_queued_memory_delivery(
                &storage, &cdb, &repo, &extra_ref, false, priornoesis_core::Platform::Claude, Some("s_r2"), Some(0), &resolver
            ),
            priornoesis_memory::QueuedMemoryRevalidation::OmitIneligible
        );
        // Purged -> OmitIneligible
        priornoesis_memory::purge_shards_scoped(&storage, &repo, priornoesis_memory::PurgeScope::SingleId(&s_extra.shard.id), false).unwrap();
        assert_eq!(
            priornoesis_memory::revalidate_queued_memory_delivery(
                &storage, &cdb, &repo, &extra_ref, false, priornoesis_core::Platform::Claude, Some("s_r2"), Some(0), &resolver
            ),
            priornoesis_memory::QueuedMemoryRevalidation::OmitIneligible
        );

        // Stale decay (>60 days unverified) -> OmitIneligible
        {
            let old_ts = priornoesis_core::now_unix_secs() - 60.0 * 86_400.0;
            let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
            sdb.conn()
                .execute(
                    "UPDATE memory_shards SET created_at = ?1, updated_at = ?1 WHERE id = ?2",
                    params![old_ts, &s_valid.shard.id],
                )
                .unwrap();
        }
        assert_eq!(
            priornoesis_memory::revalidate_queued_memory_delivery(
                &storage, &cdb, &repo, &valid_ref, false, priornoesis_core::Platform::Claude, Some("s_r2"), Some(0), &resolver
            ),
            priornoesis_memory::QueuedMemoryRevalidation::OmitIneligible
        );

        // Restore timestamps & confirm StillEligible before testing statement mutation and orphan-WAL
        {
            let now_ts = priornoesis_core::now_unix_secs();
            let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
            sdb.conn()
                .execute(
                    "UPDATE memory_shards SET created_at = ?1, updated_at = ?1 WHERE id = ?2",
                    params![now_ts, &s_valid.shard.id],
                )
                .unwrap();
        }
        assert_eq!(
            priornoesis_memory::revalidate_queued_memory_delivery(
                &storage, &cdb, &repo, &valid_ref, false, priornoesis_core::Platform::Claude, Some("s_r2"), Some(0), &resolver
            ),
            priornoesis_memory::QueuedMemoryRevalidation::StillEligible
        );

        // Orphan -wal without -shm -> OmitUnavailable without creating -shm!
        let wal_p = tmp.path().join("data/state.sqlite-wal");
        let shm_p = tmp.path().join("data/state.sqlite-shm");
        std::fs::write(&wal_p, vec![0xAAu8; 4096]).unwrap();
        if shm_p.exists() {
            let _ = std::fs::remove_file(&shm_p);
        }
        assert_eq!(
            priornoesis_memory::revalidate_queued_memory_delivery(
                &storage, &cdb, &repo, &valid_ref, false, priornoesis_core::Platform::Claude, Some("s_r2"), Some(0), &resolver
            ),
            priornoesis_memory::QueuedMemoryRevalidation::OmitUnavailable
        );
        assert!(!shm_p.exists(), "read-only revalidation must never create -shm");
    }
}

#[test]
fn memory_04c_p6_p7_proportional_queued_revalidation_and_conservative_budgets() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_04c_p6");
    init_git_repo(&repo);

    // Add 40 unrelated RevisionBound shards anchored to lib.rs + distinct extra files so full-store
    // verification would have done 41+ anchor reads, 41+ resolver calls, and 40+ git checks.
    std::fs::write(repo.join("lib.rs"), "pub fn anchor_fn() -> i32 { 1 }\n").unwrap();
    for i in 0..40 {
        let extra = format!("extra_{i:02}.rs");
        std::fs::write(repo.join(&extra), format!("pub fn extra_fn_{i:02}() -> i32 {{ {i} }}\n")).unwrap();
    }
    let _ = std::process::Command::new("git")
        .args(["-C", &repo.to_string_lossy(), "add", "-A"])
        .output();
    let _ = std::process::Command::new("git")
        .args(["-C", &repo.to_string_lossy(), "commit", "-m", "add extra files"])
        .output();
    let head_sha = String::from_utf8_lossy(
        &std::process::Command::new("git")
            .args(["-C", &repo.to_string_lossy(), "rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();

    let resolver = priornoesis_memory::LegacyV1Resolver::new();
    let q_res = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Preserve positive invariant alpha in anchor_fn across bounded calls".to_string(),
            anchors_raw: vec![("lib.rs".to_string(), Some("anchor_fn".to_string()))],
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
    let recalled_q = priornoesis_memory::prepare_hook_file_recall(
        &storage,
        &repo,
        &[repo.join("lib.rs")],
        Some("s_04c_p6"),
        Some("claude"),
        false,
    );
    let q_ref = vec![recalled_q
        .delivered_shards
        .iter()
        .find(|d| d.id == q_res.shard.id)
        .expect("queued shard present")
        .clone()];

    for i in 0..40 {
        let extra = format!("extra_{i:02}.rs");
        let _ = upsert_memory_shard(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::CostlyDeadEnd,
                statement: format!("Unrelated technical observation {i:02} touching distinct module extra_{i:02}"),
                anchors_raw: vec![
                    ("lib.rs".to_string(), Some("anchor_fn".to_string())),
                    (extra, Some(format!("extra_fn_{i:02}"))),
                ],
                evidence: Some(format!("commit:{head_sha}")),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::RevisionBound),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            None,
        )
        .unwrap();
    }

    let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();

    // P6 positive: unrelated 40 RevisionBound peers are filtered out BEFORE disk/git/resolver work.
    let rep_pos = priornoesis_memory::revalidate_queued_memory_delivery_with_budget(
        &storage,
        &cdb,
        &repo,
        &q_ref,
        false,
        priornoesis_core::Platform::Claude,
        Some("s_04c_p6"),
        Some(0),
        &resolver,
        &priornoesis_memory::QueuedRevalidationBudget::default(),
    );
    assert_eq!(rep_pos.outcome, priornoesis_memory::QueuedMemoryRevalidation::StillEligible);
    assert_eq!(rep_pos.budget_exceeded, None);
    assert_eq!(rep_pos.stats.verified_shards, 1);
    assert_eq!(rep_pos.stats.anchor_files_read, 1);
    assert_eq!(rep_pos.stats.resolver_calls, 1);
    assert_eq!(rep_pos.stats.git_ancestry_checks, 0);
    assert_eq!(rep_pos.stats.child_repo_scans, 0);

    // P7 conservative over-budget failures MUST return OmitUnavailable (NEVER StillEligible).
    let tight_cases = vec![
        (
            "max_queued_refs",
            priornoesis_memory::QueuedRevalidationBudget {
                max_queued_refs: 0,
                ..Default::default()
            },
        ),
        (
            "max_peer_scan_rows",
            priornoesis_memory::QueuedRevalidationBudget {
                max_peer_scan_rows: 10,
                ..Default::default()
            },
        ),
        (
            "max_verified_shards",
            priornoesis_memory::QueuedRevalidationBudget {
                max_verified_shards: 0,
                ..Default::default()
            },
        ),
        (
            "max_anchor_files_read",
            priornoesis_memory::QueuedRevalidationBudget {
                max_anchor_files_read: 0,
                ..Default::default()
            },
        ),
        (
            "max_single_anchor_file_bytes",
            priornoesis_memory::QueuedRevalidationBudget {
                max_single_anchor_file_bytes: 4,
                ..Default::default()
            },
        ),
        (
            "max_aggregate_anchor_bytes",
            priornoesis_memory::QueuedRevalidationBudget {
                max_aggregate_anchor_bytes: 4,
                ..Default::default()
            },
        ),
        (
            "max_resolver_calls",
            priornoesis_memory::QueuedRevalidationBudget {
                max_resolver_calls: 0,
                ..Default::default()
            },
        ),
    ];
    for (label, b) in tight_cases {
        let rep = priornoesis_memory::revalidate_queued_memory_delivery_with_budget(
            &storage,
            &cdb,
            &repo,
            &q_ref,
            false,
            priornoesis_core::Platform::Claude,
            Some("s_04c_p6"),
            Some(0),
            &resolver,
            &b,
        );
        assert_eq!(
            rep.outcome,
            priornoesis_memory::QueuedMemoryRevalidation::OmitUnavailable,
            "{label} over-budget must conservatively return OmitUnavailable"
        );
        assert!(rep.budget_exceeded.is_some(), "{label} must record budget_exceeded");
    }

    // P6 context preservation: adding a polarity-conflicting peer changes queued shard's state_sig -> OmitIneligible.
    let _conflict_peer = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Never allow positive invariant alpha in anchor_fn; always avoid alpha".to_string(),
            anchors_raw: vec![("lib.rs".to_string(), Some("anchor_fn".to_string()))],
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
    let rep_conf = priornoesis_memory::revalidate_queued_memory_delivery_with_budget(
        &storage,
        &cdb,
        &repo,
        &q_ref,
        false,
        priornoesis_core::Platform::Claude,
        Some("s_04c_p6"),
        Some(0),
        &resolver,
        &priornoesis_memory::QueuedRevalidationBudget::default(),
    );
    assert_eq!(rep_conf.outcome, priornoesis_memory::QueuedMemoryRevalidation::OmitIneligible);
    assert!(rep_conf.stats.verified_shards >= 2, "relevant conflicting peer must be included in verification");

    // Verify git_ancestry_checks budget with a queued RevisionBound shard
    let rev_q = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Revision bound queue invariant checking git ancestry budget cleanly".to_string(),
            anchors_raw: vec![("extra_00.rs".to_string(), Some("extra_fn_00".to_string()))],
            evidence: Some(format!("commit:{head_sha}")),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::RevisionBound),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    let rev_rec = priornoesis_memory::prepare_hook_file_recall(
        &storage,
        &repo,
        &[repo.join("extra_00.rs")],
        Some("s_04c_p6"),
        Some("claude"),
        false,
    );
    let rev_ref: Vec<_> = rev_rec
        .delivered_shards
        .into_iter()
        .filter(|d| d.id == rev_q.shard.id)
        .collect();
    assert_eq!(rev_ref.len(), 1);
    let rep_git_tight = priornoesis_memory::revalidate_queued_memory_delivery_with_budget(
        &storage,
        &cdb,
        &repo,
        &rev_ref,
        false,
        priornoesis_core::Platform::Claude,
        Some("s_04c_p6"),
        Some(0),
        &resolver,
        &priornoesis_memory::QueuedRevalidationBudget {
            max_git_ancestry_checks: 0,
            ..Default::default()
        },
    );
    assert_eq!(rep_git_tight.outcome, priornoesis_memory::QueuedMemoryRevalidation::OmitUnavailable);
    assert_eq!(rep_git_tight.budget_exceeded, Some("max_git_ancestry_checks"));
}

#[test]
fn memory_04c_p2_p8_p9_gate1_multirepo_budget_and_atomic_conflict_omission() {
    // 1. P2 Gate 1: absent state.sqlite never creates DB on disk and skips child scan
    let tmp_absent = TempDir::new().unwrap();
    let storage_absent = setup_storage(tmp_absent.path());
    let ws_absent = tmp_absent.path().join("ws");
    std::fs::create_dir_all(&ws_absent).unwrap();
    let r_abs_sess = priornoesis_memory::prepare_hook_session_recall(
        &storage_absent,
        &ws_absent,
        Some("s_abs"),
        Some("claude"),
        true,
    );
    assert!(r_abs_sess.banner.is_empty());
    assert!(!r_abs_sess.work_stats.state_db_opened_ro);
    assert_eq!(r_abs_sess.work_stats.child_repo_scans, 0);
    assert!(!storage_absent.paths.state_db_file.exists(), "Gate 1 must not create state.sqlite");

    // 2. P2 + P8 Multi-repo child aggregation cap: 5 child repos * 4 preferences = 20 active prefs -> capped to 4
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let parent_ws = tmp.path().join("parent_ws");
    std::fs::create_dir_all(&parent_ws).unwrap();
    for r_idx in 0..5 {
        let cr = parent_ws.join(format!("child_{r_idx}"));
        init_git_repo(&cr);
        for p_idx in 0..4 {
            let _ = upsert_memory_shard(
                &storage,
                &UpsertRequest {
                    repo_root: cr.clone(),
                    kind: ShardKind::OwnerPreference,
                    statement: format!("Repo {r_idx} preference rule {p_idx:02} keep changes minimal and tested"),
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
        }
    }
    let multi_res = priornoesis_memory::prepare_hook_session_recall(
        &storage,
        &parent_ws,
        Some("s_multi"),
        Some("claude"),
        false,
    );
    assert!(!multi_res.banner.is_empty(), "B7 multi-repo aggregation must emit positive non-empty banner");
    assert!(!multi_res.delivered_shards.is_empty(), "B7 multi-repo aggregation must emit positive shards");
    assert!(multi_res.delivered_shards.len() <= priornoesis_memory::MAX_SESSION_PREF_SHARDS);
    assert!(multi_res.rendered_utf8_bytes <= priornoesis_memory::MAX_HOOK_SESSION_BANNER_BYTES);
    assert_eq!(multi_res.rendered_utf8_bytes, multi_res.banner.len());
    assert_eq!(multi_res.rendered_chars, multi_res.banner.chars().count());

    // Track session s_budget at epoch 0 to verify P9 receipts for omitted shards
    {
        let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        cdb.conn()
            .execute(
                "INSERT INTO anchor_meters (host_session_key, platform, session_id, compact_epoch, lifecycle_tracked, last_compact_ts, meter_json, updated_at)
                 VALUES ('claude|s_budget', 'claude', 's_budget', 0, 1, 0.0, '{}', 1.0)",
                [],
            )
            .unwrap();
    }

    // 3. P8 + P9 Atomic conflict-group whole-shard byte budget & 0 receipts on omitted shards
    let repo = tmp.path().join("repo_budget");
    init_git_repo(&repo);
    std::fs::write(
        repo.join("mod_b.rs"),
        "pub fn alpha_op() -> i32 { 1 }\npub fn beta_op() -> i32 { 2 }\n",
    )
    .unwrap();
    let resolver = priornoesis_memory::LegacyV1Resolver::new();
    // Create 1 high-scoring non-conflicting shard with multi-byte UTF-8 text (~300 chars, ~450+ UTF-8 bytes)
    let _s_keep = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: format!("Critical UTF-8 rule {} in mod_b alpha_op", "é".repeat(120)),
            anchors_raw: vec![("mod_b.rs".to_string(), Some("alpha_op".to_string()))],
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
    // Create a second unrelated file access check -> Gate 1 short-circuits with 0 shards_evaluated
    let r_unrel = priornoesis_memory::prepare_hook_file_recall(
        &storage,
        &repo,
        &[repo.join("lib.rs")],
        Some("s_budget"),
        Some("claude"),
        true,
    );
    assert!(r_unrel.banner.is_empty());
    assert_eq!(r_unrel.work_stats.shards_evaluated, 0);
    assert_eq!(r_unrel.work_stats.anchor_files_read, 0);

    // Add a conflict pair on beta_op (lower score than alpha_op because queried via alpha_op? No, both queried together, make beta_op slightly older/unanchored-sym or query both):
    // Actually conflict pair gets higher tie-break when conflict=true if score ties, so make s_keep match symbol and conflict pair only match file!
    std::fs::write(
        repo.join("mod_c.rs"),
        "pub fn gamma_op() -> i32 { 3 }\n",
    )
    .unwrap();
    let c1 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Always enable feature flag X in gamma_op path cleanly".to_string(),
            anchors_raw: vec![("mod_c.rs".to_string(), None)],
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
    let c2 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Never enable feature flag X in gamma_op path cleanly".to_string(),
            anchors_raw: vec![("mod_c.rs".to_string(), None)],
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
    // Age c1 and c2 by 5 days so s_keep clearly outranks the conflict pair deterministically.
    {
        let older_ts = priornoesis_core::now_unix_secs() - 5.0 * 86_400.0;
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute(
                "UPDATE memory_shards SET created_at = ?1, updated_at = ?1 WHERE id IN (?2, ?3)",
                params![older_ts, &c1.shard.id, &c2.shard.id],
            )
            .unwrap();
    }

    // First measure size of s_keep alone (~500 bytes), then give budget that fits s_keep + 1 conflict item
    // individually, NOT both conflict items -> conflict pair MUST be omitted atomically (2 omitted, 0 split!).
    let keep_only = priornoesis_memory::prepare_hook_file_recall_with_budget(
        &storage,
        &repo,
        &[repo.join("mod_b.rs")],
        Some("s_budget"),
        Some("claude"),
        false,
        &resolver,
        10_000,
    );
    assert_eq!(keep_only.delivered_shards.len(), 1);
    assert!(keep_only.rendered_utf8_bytes > keep_only.rendered_chars, "multi-byte UTF-8 distinguishes bytes vs chars");
    let tight_budget = keep_only.rendered_utf8_bytes + 180;

    let res_tight = priornoesis_memory::prepare_hook_file_recall_with_budget(
        &storage,
        &repo,
        &[repo.join("mod_b.rs"), repo.join("mod_c.rs")],
        Some("s_budget"),
        Some("claude"),
        true,
        &resolver,
        tight_budget,
    );
    assert!(res_tight.rendered_utf8_bytes <= tight_budget);
    assert_eq!(res_tight.candidate_count, 3);
    assert_eq!(res_tight.selected_count, 3);
    assert_eq!(res_tight.delivered_shards.len(), 1, "only s_keep fits cleanly");
    assert_eq!(res_tight.budget_omitted_count, 2, "entire conflict pair must be omitted atomically");
    assert!(!res_tight.banner.contains(&c1.shard.statement));
    assert!(!res_tight.banner.contains(&c2.shard.statement));
    assert!(res_tight.banner.contains("[trust=TENTATIVE]"));
    assert!(res_tight.banner.contains(&"é".repeat(120)));

    // Verify P9: 0 receipts written for budget-omitted conflict pair; only s_keep has receipt!
    let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let seen_ids: Vec<String> = cdb
        .conn()
        .prepare("SELECT shard_id FROM memory_seen_deliveries")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(seen_ids.len(), 1);
    assert!(!seen_ids.contains(&c1.shard.id));
    assert!(!seen_ids.contains(&c2.shard.id));
}

#[test]
fn memory_04c_r1_correction_a_dedup_aware_saturated_session_and_file_pools() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_cor_a");
    init_git_repo(&repo);
    std::fs::write(repo.join("sat_mod.rs"), "pub fn sat_fn() -> i32 { 1 }\n").unwrap();

    // Seed tracked session `s_cor_a` at epoch 0
    {
        let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        cdb.conn()
            .execute(
                "INSERT INTO anchor_meters (host_session_key, platform, session_id, compact_epoch, lifecycle_tracked, last_compact_ts, meter_json, updated_at)
                 VALUES ('claude|s_cor_a', 'claude', 's_cor_a', 0, 1, 0.0, '{}', 1.0)",
                [],
            )
            .unwrap();
    }

    // 1. Session pool saturated with 4 higher-ranked delivered OWNER_PREFERENCE shards
    let mut top4 = Vec::new();
    for i in 0..4 {
        let r = upsert_memory_shard(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::OwnerPreference,
                statement: format!("Session rule alpha_{i:02} keep diff strictly minimal"),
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
        top4.push(r.shard.id);
    }
    let first_emit = priornoesis_memory::prepare_hook_session_recall(
        &storage,
        &repo,
        Some("s_cor_a"),
        Some("claude"),
        true,
    );
    assert_eq!(first_emit.delivered_shards.len(), 4);
    let rep_idle = priornoesis_memory::prepare_hook_session_recall(
        &storage,
        &repo,
        Some("s_cor_a"),
        Some("claude"),
        true,
    );
    assert!(rep_idle.banner.is_empty());
    assert_eq!(rep_idle.suppressed_count, 4);

    // Add 5th lower-ranked eligible unseen preference (aged 3 days so p1..p4 strictly outrank it)
    let p5 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Session rule beta_05 run targeted regression checks".to_string(),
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
    {
        let older_ts = priornoesis_core::now_unix_secs() - 3.0 * 86_400.0;
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute(
                "UPDATE memory_shards SET created_at = ?1, updated_at = ?1 WHERE id = ?2",
                params![older_ts, &p5.shard.id],
            )
            .unwrap();
    }

    let emit_p5 = priornoesis_memory::prepare_hook_session_recall(
        &storage,
        &repo,
        Some("s_cor_a"),
        Some("claude"),
        true,
    );
    assert_eq!(emit_p5.candidate_count, 5);
    assert_eq!(emit_p5.suppressed_count, 4);
    assert_eq!(emit_p5.delivered_shards.len(), 1);
    assert_eq!(emit_p5.delivered_shards[0].id, p5.shard.id);
    assert!(emit_p5.banner.contains("beta_05"));
    assert!(!emit_p5.banner.contains("alpha_00"));

    // Unchanged repeat suppresses all 5
    let rep_all_5 = priornoesis_memory::prepare_hook_session_recall(
        &storage,
        &repo,
        Some("s_cor_a"),
        Some("claude"),
        true,
    );
    assert!(rep_all_5.banner.is_empty());
    assert_eq!(rep_all_5.suppressed_count, 5);

    // Material change to top4[1] alters dsig-v1 and re-emits only top4[1]
    {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute(
                "UPDATE memory_shards SET statement = 'Session rule alpha_01 UPDATED enforce zero warnings' WHERE id = ?1",
                params![&top4[1]],
            )
            .unwrap();
    }
    let emit_changed = priornoesis_memory::prepare_hook_session_recall(
        &storage,
        &repo,
        Some("s_cor_a"),
        Some("claude"),
        true,
    );
    assert_eq!(emit_changed.delivered_shards.len(), 1);
    assert_eq!(emit_changed.delivered_shards[0].id, top4[1]);
    assert_eq!(emit_changed.suppressed_count, 4);
    assert!(emit_changed.banner.contains("alpha_01 UPDATED"));

    // Explicit recall_shards stays unaffected and returns all 5
    let explicit_all = recall_shards(
        &storage,
        &RecallQuery {
            repo_root: repo.clone(),
            include_preferences: true,
            limit: 10,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(explicit_all.len(), 5);

    // 2. Saturated file recall pool: 3 already delivered + 1 lower-ranked unseen -> 4th emits cleanly
    for i in 0..3 {
        let _ = upsert_memory_shard(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::HiddenInvariant,
                statement: format!("File invariant sat_{i:02} must check overflow in sat_fn"),
                anchors_raw: vec![("sat_mod.rs".to_string(), Some("sat_fn".to_string()))],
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
    }
    let file_first = priornoesis_memory::prepare_hook_file_recall(
        &storage,
        &repo,
        &[repo.join("sat_mod.rs")],
        Some("s_cor_a"),
        Some("claude"),
        true,
    );
    assert_eq!(file_first.delivered_shards.len(), 3);

    let f4 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::CostlyDeadEnd,
            statement: "File dead-end sat_04 avoid blocking I/O inside sat_fn".to_string(),
            anchors_raw: vec![("sat_mod.rs".to_string(), Some("sat_fn".to_string()))],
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
    {
        let older_ts = priornoesis_core::now_unix_secs() - 3.0 * 86_400.0;
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute(
                "UPDATE memory_shards SET created_at = ?1, updated_at = ?1 WHERE id = ?2",
                params![older_ts, &f4.shard.id],
            )
            .unwrap();
    }
    let file_f4 = priornoesis_memory::prepare_hook_file_recall(
        &storage,
        &repo,
        &[repo.join("sat_mod.rs")],
        Some("s_cor_a"),
        Some("claude"),
        true,
    );
    assert_eq!(file_f4.candidate_count, 4);
    assert_eq!(file_f4.suppressed_count, 3);
    assert_eq!(file_f4.delivered_shards.len(), 1);
    assert_eq!(file_f4.delivered_shards[0].id, f4.shard.id);
    assert!(file_f4.banner.contains("sat_04"));
}

#[test]
fn memory_04c_r1_correction_b_whole_unit_shard_and_byte_ceilings() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let resolver = priornoesis_memory::LegacyV1Resolver::new();
    let repo = tmp.path().join("repo_cor_b");
    init_git_repo(&repo);
    std::fs::write(repo.join("b1.rs"), "pub fn b1_op() -> i32 { 1 }\n").unwrap();
    std::fs::write(repo.join("b3.rs"), "pub fn b3_op() -> i32 { 3 }\n").unwrap();
    std::fs::write(repo.join("b6.rs"), "pub fn b6_op() -> i32 { 6 }\n").unwrap();

    // Seed tracked sessions
    {
        let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        for sid in ["s_b1", "s_b3", "s_b5", "s_b6"] {
            cdb.conn()
                .execute(
                    "INSERT INTO anchor_meters (host_session_key, platform, session_id, compact_epoch, lifecycle_tracked, last_compact_ts, meter_json, updated_at)
                     VALUES (?1, 'claude', ?2, 0, 1, 0.0, '{}', 1.0)",
                    params![format!("claude|{sid}"), sid],
                )
                .unwrap();
        }
    }

    // B1 + B2: non-conflicting + fitting conflict unit
    let _b1_a = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Always keep B1 cache keys canonicalized before lookup".to_string(),
            anchors_raw: vec![("b1.rs".to_string(), Some("b1_op".to_string()))],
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
    let b1_res = priornoesis_memory::prepare_hook_file_recall(
        &storage,
        &repo,
        &[repo.join("b1.rs")],
        Some("s_b1"),
        Some("claude"),
        false,
    );
    assert_eq!(b1_res.delivered_shards.len(), 1);

    // B3: 2 higher-ranked non-conflicting shards + 1 2-shard conflict unit under MAX_HOOK_FILE_SHARDS=3
    let keep1 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Invariant B3_KEEP_1 verify lock hierarchy first".to_string(),
            anchors_raw: vec![("b3.rs".to_string(), Some("b3_op".to_string()))],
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
    let keep2 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::CostlyDeadEnd,
            statement: "Dead-end B3_KEEP_2 never spawn threads in b3_op".to_string(),
            anchors_raw: vec![("b3.rs".to_string(), Some("b3_op".to_string()))],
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
    let cp1 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Always enable mode Z in b3_op execution path".to_string(),
            anchors_raw: vec![("b3.rs".to_string(), Some("b3_op".to_string()))],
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
    let cp2 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Never enable mode Z in b3_op execution path".to_string(),
            anchors_raw: vec![("b3.rs".to_string(), Some("b3_op".to_string()))],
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
    {
        let older_ts = priornoesis_core::now_unix_secs() - 4.0 * 86_400.0;
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute(
                "UPDATE memory_shards SET created_at = ?1, updated_at = ?1 WHERE id IN (?2, ?3)",
                params![older_ts, &cp1.shard.id, &cp2.shard.id],
            )
            .unwrap();
    }
    let b3_res = priornoesis_memory::prepare_hook_file_recall_with_budget(
        &storage,
        &repo,
        &[repo.join("b3.rs")],
        Some("s_b3"),
        Some("claude"),
        true,
        &resolver,
        10_000,
    );
    assert_eq!(b3_res.delivered_shards.len(), 2, "B3 must emit only keep1+keep2, never >3");
    assert_eq!(b3_res.budget_omitted_count, 2, "B3 entire conflict pair must be omitted whole when remaining shard slots = 1");
    assert!(b3_res.banner.contains("B3_KEEP_1") && b3_res.banner.contains("B3_KEEP_2"));
    assert!(!b3_res.banner.contains("mode Z"));
    {
        let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let count_cp: i64 = cdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_seen_deliveries WHERE shard_id IN (?1, ?2)",
                params![&cp1.shard.id, &cp2.shard.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count_cp, 0, "B3 omitted conflict pair must have 0 receipts");
        assert!(b3_res.delivered_shards.iter().any(|d| d.id == keep1.shard.id));
        assert!(b3_res.delivered_shards.iter().any(|d| d.id == keep2.shard.id));
    }

    // B5: Relevant conflict partner outside top-4 ranked preferences (#1 conflicts with #6)
    let p_repo = tmp.path().join("repo_b5_prefs");
    init_git_repo(&p_repo);
    let r1 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: p_repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Always format dates in RFC3339 UTC".to_string(),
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
    let mut mid_ids = Vec::new();
    for i in 2..=5 {
        let rm = upsert_memory_shard(
            &storage,
            &UpsertRequest {
                repo_root: p_repo.clone(),
                kind: ShardKind::OwnerPreference,
                statement: format!("Preference mid_{i:02} keep functions concise"),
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
        mid_ids.push(rm.shard.id);
    }
    let r6 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: p_repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Never format dates in RFC3339 UTC".to_string(),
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
    {
        let older_ts = priornoesis_core::now_unix_secs() - 8.0 * 86_400.0;
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute(
                "UPDATE memory_shards SET created_at = ?1, updated_at = ?1 WHERE id = ?2",
                params![older_ts, &r6.shard.id],
            )
            .unwrap();
    }
    let b5_res = priornoesis_memory::prepare_hook_session_recall(
        &storage,
        &p_repo,
        Some("s_b5"),
        Some("claude"),
        false,
    );
    assert!(b5_res.delivered_shards.len() <= priornoesis_memory::MAX_SESSION_PREF_SHARDS);
    let b5_ids: HashSet<String> = b5_res.delivered_shards.iter().map(|d| d.id.clone()).collect();
    assert!(b5_ids.contains(&r1.shard.id) && b5_ids.contains(&r6.shard.id), "B5 atomic partner outside top-K must stay attached to r1");
    assert!(b5_res.banner.contains("[UNRESOLVED_CONFLICT]"));

    // B6: Mixed seen/unseen conflict unit -> emit complete when fitting, omit complete under tight budget
    let pa = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Always acquire reader lock on b6_op before metrics snapshot".to_string(),
            anchors_raw: vec![("b6.rs".to_string(), Some("b6_op".to_string()))],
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
    let first_b6 = priornoesis_memory::prepare_hook_file_recall(
        &storage,
        &repo,
        &[repo.join("b6.rs")],
        Some("s_b6"),
        Some("claude"),
        true,
    );
    assert_eq!(first_b6.delivered_shards.len(), 1);
    assert_eq!(first_b6.delivered_shards[0].id, pa.shard.id);

    // Add newly conflicting pb -> pa was previously seen in epoch 0, pb is unseen -> unit (pa, pb) has unseen pb + state_sig shift on pa
    let pb = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Never acquire reader lock on b6_op before metrics snapshot".to_string(),
            anchors_raw: vec![("b6.rs".to_string(), Some("b6_op".to_string()))],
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

    // First verify tight byte budget omits BOTH pa and pb atomically with 0 receipt for pb
    let b6_tight = priornoesis_memory::prepare_hook_file_recall_with_budget(
        &storage,
        &repo,
        &[repo.join("b6.rs")],
        Some("s_b6"),
        Some("claude"),
        true,
        &resolver,
        120,
    );
    assert!(b6_tight.banner.is_empty());
    assert_eq!(b6_tight.budget_omitted_count, 2);
    {
        let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let pb_cnt: i64 = cdb
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM memory_seen_deliveries WHERE shard_id = ?1",
                params![&pb.shard.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(pb_cnt, 0, "omitted mixed unit must write 0 receipts for unseen partner");
    }

    // Now verify normal budget emits complete conflict unit (pa, pb)
    let b6_full = priornoesis_memory::prepare_hook_file_recall(
        &storage,
        &repo,
        &[repo.join("b6.rs")],
        Some("s_b6"),
        Some("claude"),
        true,
    );
    assert_eq!(b6_full.delivered_shards.len(), 2);
    let b6_ids: HashSet<String> = b6_full.delivered_shards.iter().map(|d| d.id.clone()).collect();
    assert!(b6_ids.contains(&pa.shard.id) && b6_ids.contains(&pb.shard.id));
    assert!(b6_full.banner.contains("[UNRESOLVED_CONFLICT]"));
    assert!(b6_full.banner.contains("Always acquire reader lock") && b6_full.banner.contains("Never acquire reader lock"));

    // Pure mixed seen/unseen even when pa's conflict state_sig is ALREADY recorded and unchanged:
    {
        let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        cdb.conn()
            .execute(
                "DELETE FROM memory_seen_deliveries WHERE shard_id = ?1",
                params![&pb.shard.id],
            )
            .unwrap();
    }
    let b6_mixed = priornoesis_memory::prepare_hook_file_recall(
        &storage,
        &repo,
        &[repo.join("b6.rs")],
        Some("s_b6"),
        Some("claude"),
        true,
    );
    assert_eq!(b6_mixed.delivered_shards.len(), 2, "seen pa must still accompany unseen pb in conflict unit");
    let b6_mixed_ids: HashSet<String> = b6_mixed.delivered_shards.iter().map(|d| d.id.clone()).collect();
    assert!(b6_mixed_ids.contains(&pa.shard.id) && b6_mixed_ids.contains(&pb.shard.id));
    assert!(b6_mixed.banner.contains("[UNRESOLVED_CONFLICT]"));

    // B7: Multi-repo aggregation (5 child repos x 4 prefs = 20 prefs including conflict pairs) -> positive non-empty emission within both ceilings
    let parent_ws = tmp.path().join("b7_parent_ws");
    std::fs::create_dir_all(&parent_ws).unwrap();
    for r_idx in 0..5 {
        let cr = parent_ws.join(format!("child_{r_idx}"));
        init_git_repo(&cr);
        let stmt0 = if r_idx == 0 {
            "Always enforce B7 strict offline builds".to_string()
        } else {
            format!("B7 repo {r_idx} pref 0 keep code clean")
        };
        let stmt1 = if r_idx == 0 {
            "Never enforce B7 strict offline builds".to_string()
        } else {
            format!("B7 repo {r_idx} pref 1 verify unit checks")
        };
        for (p_idx, stmt) in [(0, stmt0), (1, stmt1), (2, format!("B7 repo {r_idx} pref 2 preserve tests")), (3, format!("B7 repo {r_idx} pref 3 keep diff small"))] {
            let _ = upsert_memory_shard(
                &storage,
                &UpsertRequest {
                    repo_root: cr.clone(),
                    kind: ShardKind::OwnerPreference,
                    statement: format!("{stmt} ({p_idx})"),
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
        }
    }
    let b7_res = priornoesis_memory::prepare_hook_session_recall(
        &storage,
        &parent_ws,
        Some("s_b7"),
        Some("claude"),
        false,
    );
    assert!(!b7_res.banner.is_empty(), "B7 multi-repo aggregation must produce positive non-empty banner");
    assert!(!b7_res.delivered_shards.is_empty(), "B7 multi-repo aggregation must emit positive shards");
    assert!(b7_res.delivered_shards.len() <= priornoesis_memory::MAX_SESSION_PREF_SHARDS);
    assert!(b7_res.rendered_utf8_bytes <= priornoesis_memory::MAX_HOOK_SESSION_BANNER_BYTES);
    let b7_ids: HashSet<String> = b7_res.delivered_shards.iter().map(|d| d.id.clone()).collect();
    for d in &b7_res.delivered_shards {
        for pid in &d.conflict_partners {
            assert!(b7_ids.contains(pid), "B7 emitted conflict partner {pid} must stay attached");
        }
    }
}

#[test]
fn memory_04c_r1_correction_c_oversized_contained_anchor_file_safety() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let resolver = priornoesis_memory::LegacyV1Resolver::new();
    let repo = tmp.path().join("repo_cor_c");
    init_git_repo(&repo);

    std::fs::write(repo.join("normal_file.rs"), "pub fn ok_fn() -> i32 { 1 }\n").unwrap();
    std::fs::write(repo.join("big_file.rs"), "pub fn big_fn() -> i32 { 2 }\n").unwrap();

    let s_big = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Oversized contained anchor file must degrade safely without panicking".to_string(),
            anchors_raw: vec![("big_file.rs".to_string(), Some("big_fn".to_string()))],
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
    let s_norm = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Normal file invariant remains cleanly verified and applicable".to_string(),
            anchors_raw: vec![("normal_file.rs".to_string(), Some("ok_fn".to_string()))],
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

    // Grow contained big_file.rs just over 16 MiB (16 MiB + 64 bytes)
    {
        let mut f = std::fs::File::create(repo.join("big_file.rs")).unwrap();
        let mut content = b"pub fn big_fn() -> i32 { 2 }\n// ".to_vec();
        content.resize(16 * 1024 * 1024 + 64, b'x');
        std::io::Write::write_all(&mut f, &content).unwrap();
    }

    // C1: Ordinary explicit recall succeeds WITHOUT panicking -> VerificationUnavailable + UNCERTAIN
    let c1 = priornoesis_memory::recall_shards_with_resolver(
        &storage,
        &RecallQuery {
            repo_root: repo.clone(),
            primary_files: HashMap::from([("big_file.rs".to_string(), HashSet::from(["big_fn".to_string()]))]),
            include_preferences: false,
            limit: 10,
            ..Default::default()
        },
        &resolver,
    )
    .unwrap();
    assert_eq!(c1.len(), 1);
    assert_eq!(c1[0].id, s_big.shard.id);
    assert_eq!(c1[0].verification_state, priornoesis_symbol::AnchorState::VerificationUnavailable);
    assert!(c1[0].verification_tag.contains("[VERIFICATION_UNAVAILABLE]"));
    assert_eq!(c1[0].applicability, "UNCERTAIN");

    // C2: Automatic hook file recall succeeds WITHOUT panicking -> qualified [VERIFICATION_UNAVAILABLE] banner
    let c2 = priornoesis_memory::prepare_hook_file_recall_with_resolver(
        &storage,
        &repo,
        &[repo.join("big_file.rs")],
        Some("s_cor_c"),
        Some("claude"),
        false,
        &resolver,
    );
    assert_eq!(c2.delivered_shards.len(), 1);
    assert!(c2.banner.contains("[VERIFICATION_UNAVAILABLE]"));
    assert!(c2.banner.contains("[applicability=UNCERTAIN]"));

    // C3: Strict queued revalidation with explicit byte limit still fails closed -> OmitUnavailable
    let norm_rec = priornoesis_memory::prepare_hook_file_recall_with_resolver(
        &storage,
        &repo,
        &[repo.join("normal_file.rs")],
        Some("s_cor_c"),
        Some("claude"),
        false,
        &resolver,
    );
    assert_eq!(norm_rec.delivered_shards.len(), 1);
    let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let rep_c3 = priornoesis_memory::revalidate_queued_memory_delivery_with_budget(
        &storage,
        &cdb,
        &repo,
        &norm_rec.delivered_shards,
        false,
        priornoesis_core::Platform::Claude,
        Some("s_cor_c"),
        Some(0),
        &resolver,
        &priornoesis_memory::QueuedRevalidationBudget {
            max_single_anchor_file_bytes: 16,
            ..Default::default()
        },
    );
    assert_eq!(rep_c3.outcome, priornoesis_memory::QueuedMemoryRevalidation::OmitUnavailable);
    assert_eq!(rep_c3.budget_exceeded, Some("max_single_anchor_file_bytes"));

    // C4: Normal <16 MiB verification remains AnchorUnchanged + APPLICABLE
    let c4 = priornoesis_memory::recall_shards_with_resolver(
        &storage,
        &RecallQuery {
            repo_root: repo.clone(),
            primary_files: HashMap::from([("normal_file.rs".to_string(), HashSet::from(["ok_fn".to_string()]))]),
            include_preferences: false,
            limit: 10,
            ..Default::default()
        },
        &resolver,
    )
    .unwrap();
    assert_eq!(c4.len(), 1);
    assert_eq!(c4[0].id, s_norm.shard.id);
    assert_eq!(c4[0].verification_state, priornoesis_symbol::AnchorState::AnchorUnchanged);
    assert_eq!(c4[0].applicability, "APPLICABLE");
}

#[test]
fn memory_04c_r1_correction_d_bounded_peer_completeness() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let resolver = priornoesis_memory::LegacyV1Resolver::new();
    let repo = tmp.path().join("repo_cor_d");
    init_git_repo(&repo);
    std::fs::write(repo.join("d_lib.rs"), "pub fn d_fn() -> i32 { 1 }\n").unwrap();
    std::fs::write(repo.join("d_other.rs"), "pub fn other_op() -> i32 { 2 }\n").unwrap();
    std::fs::write(repo.join("d5_file.rs"), "pub fn d5_fn() -> i32 { 5 }\n").unwrap();

    let ctx = priornoesis_core::git::resolve_store_context(&repo);

    // Seed two queued shards q1, q2 on d_lib.rs
    let q1 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Queued invariant D_Q1 must validate d_fn bounds".to_string(),
            anchors_raw: vec![("d_lib.rs".to_string(), Some("d_fn".to_string()))],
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
    let q2 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::CostlyDeadEnd,
            statement: "Queued dead-end D_Q2 avoid redundant lock in d_fn".to_string(),
            anchors_raw: vec![("d_lib.rs".to_string(), Some("d_fn".to_string()))],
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

    let q_rec = priornoesis_memory::prepare_hook_file_recall(
        &storage,
        &repo,
        &[repo.join("d_lib.rs")],
        Some("s_cor_d"),
        Some("claude"),
        false,
    );
    assert_eq!(q_rec.delivered_shards.len(), 2);

    // Seed 2 distinct active peers anchored to d_lib.rs::d_fn (matching primary_files) with duplicate links
    // exceeding link_cap = max_peer_scan_rows(3) + queued(2) + 1 = 6:
    // Both q1 and q2 get both 'conflicts_with' and 'supersedes_candidate' to a_peer_1 & b_peer_2 (8 duplicate rows!).
    let now = priornoesis_core::now_unix_secs();
    {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        for pid in ["a_peer_1", "b_peer_2"] {
            sdb.conn()
                .execute(
                    "INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json, corroboration_count, version, created_at, updated_at)
                     VALUES (?1, ?2, 'HIDDEN_INVARIANT', ?3, 'repository', 'TENTATIVE', 'active', 'user_explicit', '{}', 1, 1, ?4, ?4)",
                    params![pid, &ctx.store_key, format!("Peer rule {pid} unique statement"), now],
                )
                .unwrap();
            sdb.conn()
                .execute(
                    "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, last_state)
                     VALUES (?1, ?2, 0, 'd_lib.rs', 'd_fn', 'ANCHOR_UNCHANGED')",
                    params![format!("anc_{pid}"), pid],
                )
                .unwrap();
        }
        for qid in [&q1.shard.id, &q2.shard.id] {
            for pid in ["a_peer_1", "b_peer_2"] {
                for ltype in ["conflicts_with", "supersedes_candidate"] {
                    sdb.conn()
                        .execute(
                            "INSERT OR IGNORE INTO memory_links (src_shard_id, dst_shard_id, link_type)
                             VALUES (?1, ?2, ?3)",
                            params![qid, pid, ltype],
                        )
                        .unwrap();
                }
            }
        }
    }

    // Capture DeliveredShardRefs for q1 and q2 whose state_sig reflects a_peer_1 & b_peer_2
    let recalled_ab = priornoesis_memory::recall_shards_with_resolver(
        &storage,
        &RecallQuery {
            repo_root: repo.clone(),
            primary_files: HashMap::from([("d_lib.rs".to_string(), HashSet::from(["d_fn".to_string()]))]),
            include_preferences: false,
            limit: 10,
            ..Default::default()
        },
        &resolver,
    )
    .unwrap();
    let queued_with_ab: Vec<priornoesis_memory::DeliveredShardRef> = recalled_ab
        .into_iter()
        .filter(|s| s.id == q1.shard.id || s.id == q2.shard.id)
        .map(|s| priornoesis_memory::DeliveredShardRef {
            id: s.id,
            store_key: s.store_key,
            state_sig: s.state_sig,
            conflict_partners: s.conflict_partners,
        })
        .collect();
    assert_eq!(queued_with_ab.len(), 2);

    let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    // D1: 8 duplicate link rows (> link_cap=6) with only 2 distinct peers <= max_peer_scan_rows(3) -> StillEligible!
    let rep_d1 = priornoesis_memory::revalidate_queued_memory_delivery_with_budget(
        &storage,
        &cdb,
        &repo,
        &queued_with_ab,
        false,
        priornoesis_core::Platform::Claude,
        Some("s_cor_d"),
        Some(0),
        &resolver,
        &priornoesis_memory::QueuedRevalidationBudget {
            max_peer_scan_rows: 3,
            ..Default::default()
        },
    );
    assert_eq!(rep_d1.outcome, priornoesis_memory::QueuedMemoryRevalidation::StillEligible);
    assert_eq!(rep_d1.budget_exceeded, None);

    // D2: Insert z_peer_3 + 1 link (9 rows > link_cap=6, 3 distinct peers <= max_peer_scan_rows=3);
    // without DISTINCT raw LIMIT 6 cuts off z_peer_3, with DISTINCT z_peer_3 MUST be observed -> OmitIneligible!
    {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json, corroboration_count, version, created_at, updated_at)
                 VALUES ('z_peer_3', ?1, 'HIDDEN_INVARIANT', 'Peer rule z_peer_3 unique statement', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{}', 1, 1, ?2, ?2)",
                params![&ctx.store_key, now],
            )
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, last_state)
                 VALUES ('anc_z_peer_3', 'z_peer_3', 0, 'd_lib.rs', 'd_fn', 'ANCHOR_UNCHANGED')",
                [],
            )
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_links (src_shard_id, dst_shard_id, link_type)
                 VALUES (?1, 'z_peer_3', 'conflicts_with')",
                params![&q1.shard.id],
            )
            .unwrap();
    }
    let rep_d2 = priornoesis_memory::revalidate_queued_memory_delivery_with_budget(
        &storage,
        &cdb,
        &repo,
        &queued_with_ab,
        false,
        priornoesis_core::Platform::Claude,
        Some("s_cor_d"),
        Some(0),
        &resolver,
        &priornoesis_memory::QueuedRevalidationBudget {
            max_peer_scan_rows: 3,
            ..Default::default()
        },
    );
    assert_eq!(rep_d2.outcome, priornoesis_memory::QueuedMemoryRevalidation::OmitIneligible);
    assert_eq!(rep_d2.budget_exceeded, None);

    // D3: Genuine distinct peer overflow (4 > max_peer_scan_rows=3) -> OmitUnavailable(max_peer_scan_rows)
    {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json, corroboration_count, version, created_at, updated_at)
                 VALUES ('z_peer_4', ?1, 'HIDDEN_INVARIANT', 'Peer rule z_peer_4 triggers real overflow', 'repository', 'TENTATIVE', 'active', 'user_explicit', '{}', 1, 1, ?2, ?2)",
                params![&ctx.store_key, now],
            )
            .unwrap();
        sdb.conn()
            .execute(
                "INSERT INTO memory_links (src_shard_id, dst_shard_id, link_type)
                 VALUES (?1, 'z_peer_4', 'conflicts_with')",
                params![&q1.shard.id],
            )
            .unwrap();
    }
    let rep_d3 = priornoesis_memory::revalidate_queued_memory_delivery_with_budget(
        &storage,
        &cdb,
        &repo,
        &queued_with_ab,
        false,
        priornoesis_core::Platform::Claude,
        Some("s_cor_d"),
        Some(0),
        &resolver,
        &priornoesis_memory::QueuedRevalidationBudget {
            max_peer_scan_rows: 3,
            ..Default::default()
        },
    );
    assert_eq!(rep_d3.outcome, priornoesis_memory::QueuedMemoryRevalidation::OmitUnavailable);
    assert_eq!(rep_d3.budget_exceeded, Some("max_peer_scan_rows"));

    // D4 & D5: Isolated d5_file.rs shard with unrelated same-file peers keeps exact minimal work; superseding peer yields OmitIneligible
    let q_d5 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Preserve d5_fn atomicity invariant cleanly".to_string(),
            anchors_raw: vec![("d5_file.rs".to_string(), Some("d5_fn".to_string()))],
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
    let d5_rec = priornoesis_memory::prepare_hook_file_recall(
        &storage,
        &repo,
        &[repo.join("d5_file.rs")],
        Some("s_cor_d5"),
        Some("claude"),
        false,
    );
    assert_eq!(d5_rec.delivered_shards.len(), 1);
    for i in 0..10 {
        std::fs::write(repo.join(format!("d5_extra_{i}.rs")), format!("pub fn ex_{i}() {{}}\n")).unwrap();
    }
    let _ = std::process::Command::new("git").args(["-C", &repo.to_string_lossy(), "add", "-A"]).output();
    let _ = std::process::Command::new("git").args(["-C", &repo.to_string_lossy(), "commit", "-q", "-m", "d5 peers"]).output();
    let head_sha = String::from_utf8_lossy(
        &std::process::Command::new("git").args(["-C", &repo.to_string_lossy(), "rev-parse", "HEAD"]).output().unwrap().stdout,
    ).trim().to_string();
    for i in 0..10 {
        let _ = upsert_memory_shard(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::CostlyDeadEnd,
                statement: format!("Unrelated observation {i} on d5_extra_{i}"),
                anchors_raw: vec![
                    ("d5_file.rs".to_string(), Some("d5_fn".to_string())),
                    (format!("d5_extra_{i}.rs"), Some(format!("ex_{i}"))),
                ],
                evidence: Some(format!("commit:{head_sha}")),
                explicit_supersedes: vec![],
                scope: Some(ShardScope::RevisionBound),
                owner_confirmed: false,
                trust_override: None,
                skip_durability_gate: false,
            },
            None,
        )
        .unwrap();
    }
    let rep_d5 = priornoesis_memory::revalidate_queued_memory_delivery_with_budget(
        &storage,
        &cdb,
        &repo,
        &d5_rec.delivered_shards,
        false,
        priornoesis_core::Platform::Claude,
        Some("s_cor_d5"),
        Some(0),
        &resolver,
        &priornoesis_memory::QueuedRevalidationBudget::default(),
    );
    assert_eq!(rep_d5.outcome, priornoesis_memory::QueuedMemoryRevalidation::StillEligible);
    assert_eq!(rep_d5.stats.verified_shards, 1);
    assert_eq!(rep_d5.stats.anchor_files_read, 1);
    assert_eq!(rep_d5.stats.resolver_calls, 1);
    assert_eq!(rep_d5.stats.git_ancestry_checks, 0);

    // D4: Explicit supersession peer supersedes q_d5 -> OmitIneligible
    let _sup = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Updated d5_fn atomicity invariant supersedes older rule".to_string(),
            anchors_raw: vec![("d5_file.rs".to_string(), Some("d5_fn".to_string()))],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![q_d5.shard.id],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    )
    .unwrap();
    let rep_d4 = priornoesis_memory::revalidate_queued_memory_delivery_with_budget(
        &storage,
        &cdb,
        &repo,
        &d5_rec.delivered_shards,
        false,
        priornoesis_core::Platform::Claude,
        Some("s_cor_d5"),
        Some(0),
        &resolver,
        &priornoesis_memory::QueuedRevalidationBudget::default(),
    );
    assert_eq!(rep_d4.outcome, priornoesis_memory::QueuedMemoryRevalidation::OmitIneligible);
}

#[test]
fn memory_05a_a1_a7_automatic_hook_work_bounds_and_explicit_exemption() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let resolver = priornoesis_memory::LegacyV1Resolver::new();
    let repo = tmp.path().join("repo_a1_a7");
    init_git_repo(&repo);

    std::fs::write(
        repo.join("hot.rs"),
        "pub fn hot_fn() -> i32 { 42 }\npub fn aux_fn() -> i32 { 7 }\n",
    )
    .unwrap();
    std::fs::write(repo.join("big_hook.rs"), "pub fn big_hook_fn() -> i32 { 1 }\n").unwrap();

    // A1: Small legitimate hook recall works cleanly within default work budget
    let s1 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Invariant A1: hot_fn must always preserve ordering".to_string(),
            anchors_raw: vec![("hot.rs".to_string(), Some("hot_fn".to_string()))],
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

    let a1_res = priornoesis_memory::prepare_hook_file_recall(
        &storage,
        &repo,
        &[repo.join("hot.rs")],
        Some("s_a1"),
        Some("claude"),
        false,
    );
    assert_eq!(a1_res.delivered_shards.len(), 1);
    assert_eq!(a1_res.delivered_shards[0].id, s1.shard.id);
    assert_eq!(a1_res.work_stats.shards_loaded, 1);
    assert_eq!(a1_res.work_stats.shards_evaluated, 1);
    assert_eq!(a1_res.work_stats.stores_omitted_budget, 0);
    assert_eq!(a1_res.work_stats.budget_exhausted, None);

    // Seed 99 more active shards on `hot.rs` (total 100 > default max_loaded_shards=64)
    // AND construct an explicit conflict pair `(c_a, c_b)` inside that 100-shard pool (A3 + A5 + A6)
    let c_a = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Always enable feature X inside hot_fn".to_string(),
            anchors_raw: vec![("hot.rs".to_string(), Some("hot_fn".to_string()))],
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
    let c_b = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Never enable feature X inside hot_fn".to_string(),
            anchors_raw: vec![("hot.rs".to_string(), Some("hot_fn".to_string()))],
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
    let _ = (c_a, c_b);

    for i in 0..97 {
        let _ = upsert_memory_shard(
            &storage,
            &UpsertRequest {
                repo_root: repo.clone(),
                kind: ShardKind::CostlyDeadEnd,
                statement: format!("Dead end #{i:03} on hot_fn causes excessive contention"),
                anchors_raw: vec![("hot.rs".to_string(), Some("hot_fn".to_string()))],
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
    }

    // A2: Pool within explicit custom work budget (e.g., max_loaded_shards=120, max_verified_shards=120, max_resolver_calls=120) succeeds
    let generous = priornoesis_memory::HookRecallWorkBudget {
        max_loaded_shards: 120,
        max_verified_shards: 120,
        max_resolver_calls: 120,
        ..Default::default()
    };
    let a2_res = priornoesis_memory::prepare_hook_file_recall_with_work_budget(
        &storage,
        &repo,
        &[repo.join("hot.rs")],
        Some("s_a2"),
        Some("claude"),
        false,
        &resolver,
        priornoesis_memory::MAX_HOOK_FILE_BANNER_BYTES,
        &generous,
    );
    assert!(!a2_res.banner.is_empty());
    assert_eq!(a2_res.work_stats.shards_loaded, 100);
    assert_eq!(a2_res.work_stats.stores_omitted_budget, 0);

    // A3 + A5: Default HookRecallWorkBudget (max_loaded_shards=64) stops loading at SQL cap+1
    // with ZERO disk/resolver verification work and omits the incomplete store fail-closed (never emitting partial conflicts)
    let a3_res = priornoesis_memory::prepare_hook_file_recall(
        &storage,
        &repo,
        &[repo.join("hot.rs")],
        Some("s_a3"),
        Some("claude"),
        false,
    );
    assert!(a3_res.banner.is_empty(), "A3/A5 truncated store must omit fail-closed");
    assert!(a3_res.delivered_shards.is_empty());
    assert!(a3_res.work_stats.shards_loaded <= 64);
    assert_eq!(a3_res.work_stats.shards_evaluated, 0);
    assert_eq!(a3_res.work_stats.anchor_files_read, 0);
    assert_eq!(a3_res.work_stats.resolver_calls, 0);
    assert_eq!(a3_res.work_stats.stores_omitted_budget, 1);
    assert_eq!(
        a3_res.work_stats.budget_exhausted.as_deref(),
        Some("max_loaded_shards")
    );

    // A6: Explicit recall_shards MUST remain unaffected by HookRecallWorkBudget on the exact 100-shard repo
    let explicit_res = recall_shards(
        &storage,
        &RecallQuery {
            repo_root: repo.clone(),
            primary_files: HashMap::from([("hot.rs".to_string(), HashSet::from(["hot_fn".to_string()]))]),
            include_preferences: false,
            limit: 100,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        explicit_res.len() >= 98,
        "A6 explicit recall must return full explicit query results ({})",
        explicit_res.len()
    );

    // A7: Normal vs tight queued revalidation work budget on single-file recall
    let s_big = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Big hook invariant remains valid within tight byte limit check".to_string(),
            anchors_raw: vec![("big_hook.rs".to_string(), Some("big_hook_fn".to_string()))],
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
    let rec_big = priornoesis_memory::prepare_hook_file_recall(
        &storage,
        &repo,
        &[repo.join("big_hook.rs")],
        Some("s_a7"),
        Some("claude"),
        false,
    );
    assert_eq!(rec_big.delivered_shards.len(), 1);
    assert_eq!(rec_big.delivered_shards[0].id, s_big.shard.id);
    let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let norm_reval = priornoesis_memory::revalidate_queued_memory_delivery_with_budget(
        &storage,
        &cdb,
        &repo,
        &rec_big.delivered_shards,
        false,
        priornoesis_core::Platform::Claude,
        Some("s_a7"),
        Some(0),
        &resolver,
        &priornoesis_memory::QueuedRevalidationBudget::default(),
    );
    assert_eq!(norm_reval.outcome, priornoesis_memory::QueuedMemoryRevalidation::StillEligible);
    let tight_reval = priornoesis_memory::revalidate_queued_memory_delivery_with_budget(
        &storage,
        &cdb,
        &repo,
        &rec_big.delivered_shards,
        false,
        priornoesis_core::Platform::Claude,
        Some("s_a7"),
        Some(0),
        &resolver,
        &priornoesis_memory::QueuedRevalidationBudget {
            max_single_anchor_file_bytes: 8,
            ..Default::default()
        },
    );
    assert_eq!(tight_reval.outcome, priornoesis_memory::QueuedMemoryRevalidation::OmitUnavailable);
    assert_eq!(tight_reval.budget_exceeded, Some("max_single_anchor_file_bytes"));

    // A4: Multi-store aggregate budget prevents N*budget multiplication across 4 child repos
    let ws = tmp.path().join("multi_store_ws");
    std::fs::create_dir_all(&ws).unwrap();
    for r_idx in 0..4 {
        let cr = ws.join(format!("child_{r_idx}"));
        init_git_repo(&cr);
        for p_idx in 0..20 {
            let _ = upsert_memory_shard(
                &storage,
                &UpsertRequest {
                    repo_root: cr.clone(),
                    kind: ShardKind::OwnerPreference,
                    statement: format!("Child {r_idx} pref #{p_idx:02}: always enforce aggregate budget"),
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
        }
    }
    let a4_res = priornoesis_memory::prepare_hook_session_recall(
        &storage,
        &ws,
        Some("s_a4"),
        Some("claude"),
        false,
    );
    assert!(
        a4_res.work_stats.shards_loaded <= 64,
        "A4 aggregate shards_loaded across 4 stores ({}) must never exceed 64",
        a4_res.work_stats.shards_loaded
    );
    assert!(
        a4_res.work_stats.stores_omitted_budget >= 1,
        "A4 excess store hitting aggregate limit must be omitted fail-closed"
    );
    assert_eq!(
        a4_res.work_stats.budget_exhausted.as_deref(),
        Some("max_loaded_shards")
    );
    // Earlier complete stores (< aggregate cap) still emit cleanly within output budgets!
    assert!(!a4_res.banner.is_empty());

    // Verify resolver / anchor byte / anchor file limits also bound work cleanly when tightened
    let tight_hook = priornoesis_memory::HookRecallWorkBudget {
        max_anchor_files_read: 0,
        ..Default::default()
    };
    let res_tight_files = priornoesis_memory::prepare_hook_file_recall_with_work_budget(
        &storage,
        &repo,
        &[repo.join("big_hook.rs")],
        Some("s_a3_files"),
        Some("claude"),
        false,
        &resolver,
        priornoesis_memory::MAX_HOOK_FILE_BANNER_BYTES,
        &tight_hook,
    );
    assert!(res_tight_files.banner.is_empty());
    assert_eq!(res_tight_files.work_stats.anchor_files_read, 0);
    assert_eq!(res_tight_files.work_stats.stores_omitted_budget, 1);
    assert_eq!(
        res_tight_files.work_stats.budget_exhausted.as_deref(),
        Some("max_anchor_files_read")
    );
}

#[test]
fn memory_05a_d1_d4_truthful_delivery_receipt_accounting_and_rollback() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_d");
    init_git_repo(&repo);
    std::fs::write(repo.join("d.rs"), "pub fn d_one() -> i32 { 1 }\n").unwrap();

    let s1 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "D1 receipt batch item one invariant".to_string(),
            anchors_raw: vec![("d.rs".to_string(), Some("d_one".to_string()))],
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
    let s2 = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::CostlyDeadEnd,
            statement: "D1 receipt batch item two dead end".to_string(),
            anchors_raw: vec![("d.rs".to_string(), Some("d_one".to_string()))],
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

    let rec = priornoesis_memory::prepare_hook_file_recall(
        &storage,
        &repo,
        &[repo.join("d.rs")],
        Some("s_d"),
        Some("claude"),
        false,
    );
    assert_eq!(rec.delivered_shards.len(), 2);
    let refs = rec.delivered_shards.clone();
    let skey = priornoesis_core::git::resolve_store_context(&repo).store_key;
    let scope_h = priornoesis_core::DeliveryScope {
        platform: priornoesis_core::Platform::Claude,
        store_key: skey.clone(),
        session_id: "s_d".to_string(),
    }
    .scope_hash();

    // Initialize tracked session `claude|s_d` at compact_epoch = 2
    {
        let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let meter_json = serde_json::to_string(&serde_json::json!({
            "compact_epoch": 2,
            "lifecycle_tracked": true
        }))
        .unwrap();
        cdb.conn()
            .execute(
                "INSERT INTO anchor_meters (host_session_key, platform, session_id, compact_epoch, lifecycle_tracked, last_compact_ts, meter_json, updated_at)
                 VALUES ('claude|s_d', 'claude', 's_d', 2, 1, 0.0, ?1, 1.0)",
                params![meter_json],
            )
            .unwrap();
    }

    // D1: Valid bound 2-shard batch commits 2 affected rows
    let target_ep2 = priornoesis_memory::bind_delivery_target_before_emission(
        &storage,
        &repo,
        Some("s_d"),
        Some("claude"),
        None,
    )
    .unwrap();
    assert_eq!(target_ep2.compact_epoch, 2);
    let rep_d1 = priornoesis_memory::commit_bound_delivery_receipts_detailed(
        &storage,
        &repo,
        &refs,
        &target_ep2,
        "hook_file",
    );
    assert!(rep_d1.committed);
    assert!(!rep_d1.skipped_epoch_mismatch);
    assert_eq!(rep_d1.attempted, 2);
    assert_eq!(rep_d1.sql_ok, 2);
    assert_eq!(rep_d1.rows_affected, 2);
    assert_eq!(rep_d1.committed_rows, 2);

    // D2: Older-epoch monotonic no-op (attempt commit at epoch=1 when stored rows are epoch=2)
    // MUST report 0 affected rows for both commit_bound_delivery_receipts* AND mark_shards_delivered!
    let target_ep1_override = priornoesis_memory::bind_delivery_target_before_emission(
        &storage,
        &repo,
        Some("s_d"),
        Some("claude"),
        Some(1),
    )
    .unwrap();
    let rep_d2 = priornoesis_memory::commit_bound_delivery_receipts_detailed(
        &storage,
        &repo,
        &refs,
        &target_ep1_override,
        "hook_file",
    );
    assert!(rep_d2.committed);
    assert_eq!(rep_d2.attempted, 2);
    assert_eq!(rep_d2.sql_ok, 2);
    assert_eq!(rep_d2.rows_affected, 0, "monotonic no-op affects 0 SQLite rows");
    assert_eq!(rep_d2.committed_rows, 0);
    assert_eq!(
        priornoesis_memory::commit_bound_delivery_receipts(&storage, &repo, &refs, &target_ep1_override, "hook_file"),
        0
    );
    assert_eq!(
        priornoesis_memory::mark_shards_delivered(&storage, &repo, &refs, Some("s_d"), Some("claude"), "hook_file", Some(1)),
        0
    );
    {
        let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let ep_s1: i64 = cdb
            .conn()
            .query_row(
                "SELECT compact_epoch FROM memory_seen_deliveries WHERE delivery_scope_hash = ?1 AND shard_id = ?2",
                params![&scope_h, &s1.shard.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ep_s1, 2, "newer epoch=2 row must stay preserved");
    }

    // D4: Epoch-race mismatch between bind and commit -> skipped_epoch_mismatch=true, committed_rows=0
    {
        let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        cdb.conn()
            .execute("UPDATE anchor_meters SET compact_epoch = 3 WHERE host_session_key = 'claude|s_d'", [])
            .unwrap();
    }
    let rep_d4 = priornoesis_memory::commit_bound_delivery_receipts_detailed(
        &storage,
        &repo,
        &refs,
        &target_ep2,
        "hook_file",
    );
    assert!(!rep_d4.committed);
    assert!(rep_d4.skipped_epoch_mismatch);
    assert_eq!(rep_d4.committed_rows, 0);

    // D3: Failed second SQL statement rolls back ENTIRE transaction -> committed=false, committed_rows=0, 0 rows persisted!
    let trigger_sql = format!(
        "CREATE TRIGGER fail_second_shard BEFORE INSERT ON memory_seen_deliveries
         WHEN NEW.shard_id = '{}'
         BEGIN
             SELECT RAISE(ABORT, 'simulated_sql_failure');
         END;",
        s2.shard.id.replace('\'', "''")
    );
    {
        let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        cdb.conn().execute("DELETE FROM memory_seen_deliveries", []).unwrap();
        cdb.conn().execute_batch(&trigger_sql).unwrap();
    }
    let target_ep3 = priornoesis_memory::bind_delivery_target_before_emission(
        &storage,
        &repo,
        Some("s_d"),
        Some("claude"),
        None,
    )
    .unwrap();
    // Order refs so non-failing shard is guaranteed first and failing shard is second
    let mut ordered_refs = refs.clone();
    ordered_refs.sort_by_key(|r| r.id == s2.shard.id);
    assert_eq!(ordered_refs[1].id, s2.shard.id);

    let rep_d3 = priornoesis_memory::commit_bound_delivery_receipts_detailed(
        &storage,
        &repo,
        &ordered_refs,
        &target_ep3,
        "hook_file",
    );
    assert!(!rep_d3.committed);
    assert_eq!(rep_d3.attempted, 2);
    assert_eq!(rep_d3.sql_ok, 1);
    assert_eq!(rep_d3.committed_rows, 0);
    assert_eq!(
        priornoesis_memory::mark_shards_delivered(&storage, &repo, &ordered_refs, Some("s_d"), Some("claude"), "hook_file", Some(3)),
        0
    );
    {
        let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
        let total_rows: i64 = cdb
            .conn()
            .query_row("SELECT COUNT(*) FROM memory_seen_deliveries", [], |r| r.get(0))
            .unwrap();
        assert_eq!(total_rows, 0, "D3 transaction rollback must leave 0 rows persisted");
        cdb.conn().execute_batch("DROP TRIGGER fail_second_shard;").unwrap();
    }

    // After trigger removal, mark_shards_delivered commits cleanly with exact affected row count (2)
    assert_eq!(
        priornoesis_memory::mark_shards_delivered(&storage, &repo, &ordered_refs, Some("s_d"), Some("claude"), "hook_file", None),
        2
    );
}

#[test]
fn memory_05a_r1_a2a_a2d_bounded_discovery_and_input_preparation() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let resolver = priornoesis_symbol::LegacyV1Resolver {
        allow_python_bridge: false,
    };

    // A2a: Workspace container with heavy directory noise + child repos respects discovery dir/entry bounds
    let noisy_ws = tmp.path().join("noisy_ws");
    std::fs::create_dir_all(&noisy_ws).unwrap();
    for i in 0..250 {
        std::fs::write(noisy_ws.join(format!("junk_{i:03}.txt")), "x").unwrap();
    }
    let child_a = noisy_ws.join("child_a");
    let child_b = noisy_ws.join("child_b");
    init_git_repo(&child_a);
    init_git_repo(&child_b);
    std::fs::write(child_a.join("a.rs"), vec![b'a'; 800]).unwrap();
    std::fs::write(child_b.join("b.rs"), vec![b'b'; 800]).unwrap();

    let s_a = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: child_a.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Child A invariant holds cleanly under cross-store aggregate read cap".to_string(),
            anchors_raw: vec![("a.rs".to_string(), None)],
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
    let _s_b = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: child_b.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Child B invariant hits cross-store aggregate read cap without reset".to_string(),
            anchors_raw: vec![("b.rs".to_string(), None)],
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
    let _pref_a = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: child_a.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Prefer concise verification output across workspace".to_string(),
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

    let bounded_disc = priornoesis_memory::HookRecallWorkBudget {
        max_discovery_dirs: 2,
        max_discovery_entries: 24,
        ..Default::default()
    };
    let sess_res = priornoesis_memory::prepare_hook_session_recall_with_work_budget(
        &storage,
        &noisy_ws,
        Some("s_a2a"),
        Some("claude"),
        false,
        &resolver,
        priornoesis_memory::MAX_HOOK_SESSION_BANNER_BYTES,
        &bounded_disc,
    );
    assert!(
        sess_res.work_stats.discovery_dirs_visited <= 2,
        "discovery_dirs_visited={}",
        sess_res.work_stats.discovery_dirs_visited
    );
    assert!(
        sess_res.work_stats.discovery_entries_scanned <= 24,
        "discovery_entries_scanned={}",
        sess_res.work_stats.discovery_entries_scanned
    );
    assert!(sess_res.work_stats.discovery_truncated);

    // A2b: Excessive caller `file_paths` truncated BEFORE normalizing all entries
    let mut many_paths = Vec::with_capacity(200);
    for i in 0..200 {
        many_paths.push(child_a.join(format!("mod_{i:03}.rs")));
    }
    let bounded_inputs = priornoesis_memory::HookRecallWorkBudget {
        max_input_file_paths: 8,
        max_discovery_dirs: 3,
        max_discovery_entries: 32,
        ..Default::default()
    };
    let file_trunc_res = priornoesis_memory::prepare_hook_file_recall_with_work_budget(
        &storage,
        &noisy_ws,
        &many_paths,
        Some("s_a2b"),
        Some("claude"),
        false,
        &resolver,
        priornoesis_memory::MAX_HOOK_FILE_BANNER_BYTES,
        &bounded_inputs,
    );
    assert_eq!(file_trunc_res.work_stats.input_paths_processed, 8);
    assert!(file_trunc_res.work_stats.input_paths_truncated);
    assert!(file_trunc_res.work_stats.discovery_dirs_visited <= 3);
    assert!(file_trunc_res.work_stats.discovery_entries_scanned <= 32);

    // A2c: Cross-store aggregate read-work does NOT reset when Store 2 exhausts budget (800 + 800 > 1000)
    let cross_store_budget = priornoesis_memory::HookRecallWorkBudget {
        max_single_anchor_file_bytes: 1000,
        max_aggregate_anchor_bytes: 1000,
        ..Default::default()
    };
    let cross_res = priornoesis_memory::prepare_hook_file_recall_with_work_budget(
        &storage,
        &noisy_ws,
        &[child_a.join("a.rs"), child_b.join("b.rs")],
        Some("s_a2c"),
        Some("claude"),
        false,
        &resolver,
        priornoesis_memory::MAX_HOOK_FILE_BANNER_BYTES,
        &cross_store_budget,
    );
    assert_eq!(cross_res.delivered_shards.len(), 1);
    assert_eq!(cross_res.delivered_shards[0].id, s_a.shard.id);
    assert_eq!(cross_res.work_stats.anchor_bytes_read, 800);
    assert_eq!(cross_res.work_stats.anchor_bytes_retained, 800);
    assert_eq!(cross_res.work_stats.aggregate_anchor_bytes, 800);
    assert!(cross_res.work_stats.stores_omitted_budget >= 1);
    assert_eq!(
        cross_res.work_stats.budget_exhausted.as_deref(),
        Some("max_aggregate_anchor_bytes")
    );

    // A2d: 1.2 MiB anchor file degrades automatically under 1 MiB hook cap, but succeeds under explicit recall_shards (16 MiB cap)
    let big_repo = tmp.path().join("big_repo");
    init_git_repo(&big_repo);
    let big_src = format!("pub fn big_ok() {{}}\n{}\n", "// pad\n".repeat(175_000));
    assert!(big_src.len() > 1_048_576);
    std::fs::write(big_repo.join("big.rs"), &big_src).unwrap();
    let _s_big = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: big_repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Large 1.2 MiB file degrades cleanly on hook but verifies on explicit recall".to_string(),
            anchors_raw: vec![("big.rs".to_string(), Some("big_ok".to_string()))],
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
    let hook_big = prepare_hook_file_recall(
        &storage,
        &big_repo,
        &[big_repo.join("big.rs")],
        Some("s_a2d"),
        Some("claude"),
        false,
    );
    assert!(!hook_big.banner.is_empty());
    assert!(
        hook_big.banner.contains("[VERIFICATION_UNAVAILABLE]"),
        "expected [VERIFICATION_UNAVAILABLE] in banner, got: {}",
        hook_big.banner
    );
    assert_eq!(hook_big.work_stats.anchor_bytes_read, 0);

    let explicit_big = recall_shards(
        &storage,
        &RecallQuery {
            repo_root: big_repo,
            primary_files: HashMap::from([("big.rs".to_string(), HashSet::from(["big_ok".to_string()]))]),
            include_preferences: false,
            limit: 10,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(explicit_big.len(), 1);
    assert_eq!(explicit_big[0].verification_state, AnchorState::AnchorUnchanged);
}

#[test]
fn memory_05a_r2_a5_b1_b6_namespace_lifecycle_and_incomplete_discovery() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let resolver = priornoesis_symbol::LegacyV1Resolver {
        allow_python_bridge: false,
    };

    // A5: Authoritative namespace & lifecycle ops on a >4096-entry multi-child container
    let big_ws = tmp.path().join("big_authoritative_ws");
    let c_alpha = big_ws.join("000_alpha");
    let c_omega = big_ws.join("zzz_omega");
    init_git_repo(&c_alpha);
    init_git_repo(&c_omega);
    for i in 0..4_200 {
        std::fs::write(big_ws.join(format!("pad_{i:04}.txt")), "p").unwrap();
    }
    let canon_big_ws = std::fs::canonicalize(&big_ws).unwrap();
    let expected_ws_key = format!("dir::{}", canon_big_ws.display());
    assert_eq!(
        priornoesis_core::git::resolve_store_context(&big_ws).store_key,
        expected_ws_key
    );

    let ws_pref = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: big_ws.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Authoritative workspace preference stays under dir namespace".to_string(),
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
    assert_eq!(ws_pref.shard.store_key, expected_ws_key);

    let ws_explicit = recall_shards(
        &storage,
        &RecallQuery {
            repo_root: big_ws.clone(),
            include_preferences: true,
            limit: 10,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ws_explicit.len(), 1);
    assert_eq!(ws_explicit[0].store_key, expected_ws_key);

    let exported = export_shards(&storage, &big_ws, true).unwrap();
    assert_eq!(exported.len(), 1);
    let forget_rep = priornoesis_memory::forget_shard_detailed(&storage, &big_ws, &ws_pref.shard.id).unwrap();
    assert_eq!(forget_rep.outcome, priornoesis_memory::ForgetOutcome::Forgotten);
    let _ = prune_shards(&storage, &big_ws).unwrap();
    let imp_parsed = parse_import_jsonl(&format!("{}\n", serde_json::to_string(&exported[0]).unwrap())).unwrap();
    let _imp_rep = import_shards(&storage, &big_ws, &imp_parsed).unwrap();
    let purge_rep = priornoesis_memory::purge_shards_scoped(
        &storage,
        &big_ws,
        priornoesis_memory::PurgeScope::SingleId(&ws_pref.shard.id),
        false,
    )
    .unwrap();
    assert_eq!(purge_rep.deleted_shards, 1);

    // B1: Small complete workspace discovers child repos cleanly and emits legitimate automatic Memory
    let small_ws = tmp.path().join("small_ws");
    let small_child = small_ws.join("svc");
    init_git_repo(&small_child);
    std::fs::write(small_child.join("s.rs"), "pub fn small_fn() {}\n").unwrap();
    let _sp = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: small_ws.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Small complete container emits preference reliably".to_string(),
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
    let s_b1 = prepare_hook_session_recall(
        &storage,
        &small_ws,
        Some("s_b1"),
        Some("claude"),
        false,
    );
    assert!(!s_b1.work_stats.discovery_truncated);
    assert_eq!(s_b1.work_stats.stores_omitted_budget, 0);
    assert!(s_b1.banner.contains("Small complete container emits preference reliably"));

    // B2 & B3: Large truncated container omits container-level namespace conservatively,
    // while preserving independently established child repo usability.
    let trunc_ws = tmp.path().join("trunc_ws");
    let child_indep = trunc_ws.join("000_indep_repo");
    let child_hidden = trunc_ws.join("zzz_hidden_repo");
    init_git_repo(&child_indep);
    init_git_repo(&child_hidden);
    for i in 0..80 {
        std::fs::write(trunc_ws.join(format!("noise_{i:03}.txt")), "n").unwrap();
    }
    std::fs::write(child_indep.join("indep.rs"), "pub fn indep() {}\n").unwrap();
    std::fs::write(trunc_ws.join("top_unowned.rs"), "pub fn top() {}\n").unwrap();

    // Save container-keyed preference under `dir::<trunc_ws>` and child-anchored invariant under `child_indep`
    let ws_only_pref = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: trunc_ws.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Container-level preference MUST NOT emit under incomplete discovery".to_string(),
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
    let indep_inv = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: child_indep.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "Independently established repo invariant stays usable".to_string(),
            anchors_raw: vec![("indep.rs".to_string(), Some("indep".to_string()))],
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

    let tight_disc = priornoesis_memory::HookRecallWorkBudget {
        max_discovery_dirs: 4,
        max_discovery_entries: 16,
        ..Default::default()
    };
    let s_b2 = priornoesis_memory::prepare_hook_session_recall_with_work_budget(
        &storage,
        &trunc_ws,
        Some("s_b2"),
        Some("claude"),
        false,
        &resolver,
        priornoesis_memory::MAX_HOOK_SESSION_BANNER_BYTES,
        &tight_disc,
    );
    assert!(s_b2.work_stats.discovery_truncated);
    assert!(s_b2.work_stats.stores_omitted_budget >= 1);
    assert_eq!(
        s_b2.work_stats.budget_exhausted.as_deref(),
        Some("max_discovery_bounds")
    );
    assert!(
        !s_b2.banner.contains("Container-level preference MUST NOT emit under incomplete discovery"),
        "truncated container discovery must never emit container-keyed memory"
    );

    // File recall with mixed top-level container file + independently established child repo file
    let f_b3 = priornoesis_memory::prepare_hook_file_recall_with_work_budget(
        &storage,
        &trunc_ws,
        &[trunc_ws.join("top_unowned.rs"), child_indep.join("indep.rs")],
        Some("s_b3"),
        Some("claude"),
        false,
        &resolver,
        priornoesis_memory::MAX_HOOK_FILE_BANNER_BYTES,
        &tight_disc,
    );
    assert!(f_b3.work_stats.discovery_truncated);
    assert_eq!(f_b3.delivered_shards.len(), 1);
    assert_eq!(f_b3.delivered_shards[0].id, indep_inv.shard.id);
    assert!(f_b3.work_stats.stores_omitted_budget >= 1);

    // B6: Queued revalidation over truncated container discovery with empty store_key fails closed to OmitUnavailable
    let cdb = storage.open_cache_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let dref_incomplete = priornoesis_memory::DeliveredShardRef {
        id: indep_inv.shard.id.clone(),
        store_key: String::new(),
        state_sig: "dsig-v1:00000000000000000000000000000000".to_string(),
        conflict_partners: vec![],
    };
    let reval_b6 = priornoesis_memory::revalidate_queued_memory_delivery_with_budget(
        &storage,
        &cdb,
        &trunc_ws,
        &[dref_incomplete],
        false,
        priornoesis_core::Platform::Claude,
        Some("s_b6"),
        Some(0),
        &resolver,
        &priornoesis_memory::QueuedRevalidationBudget {
            max_discovery_dirs: 4,
            max_discovery_entries: 16,
            ..Default::default()
        },
    );
    assert_eq!(reval_b6.outcome, priornoesis_memory::QueuedMemoryRevalidation::OmitUnavailable);
    assert_eq!(reval_b6.budget_exceeded, Some("max_discovery_bounds"));
    assert!(reval_b6.stats.discovery_truncated);
    assert!(reval_b6.stats.discovery_entries_scanned <= 16);

    // Explicit container-keyed DeliveredShardRef over truncated container discovery must also fail closed to OmitUnavailable
    let dref_container_b6 = priornoesis_memory::DeliveredShardRef {
        id: ws_only_pref.shard.id.clone(),
        store_key: ws_only_pref.shard.store_key.clone(),
        state_sig: "dsig-v1:00000000000000000000000000000000".to_string(),
        conflict_partners: vec![],
    };
    let reval_b6_container = priornoesis_memory::revalidate_queued_memory_delivery_with_budget(
        &storage,
        &cdb,
        &trunc_ws,
        &[dref_container_b6],
        false,
        priornoesis_core::Platform::Claude,
        Some("s_b6_container"),
        Some(0),
        &resolver,
        &priornoesis_memory::QueuedRevalidationBudget {
            max_discovery_dirs: 4,
            max_discovery_entries: 16,
            ..Default::default()
        },
    );
    assert_eq!(
        reval_b6_container.outcome,
        priornoesis_memory::QueuedMemoryRevalidation::OmitUnavailable
    );
    assert_eq!(reval_b6_container.budget_exceeded, Some("max_discovery_bounds"));
    assert!(reval_b6_container.stats.discovery_truncated);
    assert!(reval_b6_container.stats.discovery_entries_scanned <= 16);
}

#[test]
fn memory_05b_a1_a7_state_fingerprint_aba_restore_and_isolation() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo_target");
    let foreign_repo = tmp.path().join("repo_foreign");
    init_git_repo(&repo);
    init_git_repo(&foreign_repo);
    std::fs::write(repo.join("mod_a.rs"), "pub fn alpha_fn() {}\n").unwrap();
    std::fs::write(foreign_repo.join("mod_b.rs"), "pub fn beta_fn() {}\n").unwrap();

    let ctx_target = priornoesis_core::git::resolve_store_context(&repo);

    // Gen 1 storage root
    let storage1 = setup_storage(&tmp.path().join("root1"));
    let s1 = upsert_memory_shard(
        &storage1,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "mod_a.rs:alpha_fn — Generation 1 invariant alpha".to_string(),
            anchors_raw: vec![("mod_a.rs".to_string(), Some("alpha_fn".to_string()))],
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
    assert_eq!(s1.action, "created");

    let obs_g1_a = match priornoesis_memory::observe_memory_freshness_readonly(
        &storage1.paths.state_db_file,
        &ctx_target.store_key,
        LockWaitBudget::DEFAULT_RECALL,
        500,
    ) {
        priornoesis_memory::MemoryFreshnessReadResult::Observed(o) => o,
        other => panic!("unexpected obs_g1_a: {other:?}"),
    };
    assert_eq!(
        obs_g1_a.revision,
        priornoesis_memory::MemoryRevisionObservation::Present { revision: 1 }
    );
    let fp_g1 = obs_g1_a
        .state_fingerprint
        .clone()
        .expect("g1 state fingerprint");
    assert!(fp_g1.starts_with(priornoesis_memory::MEMORY_STATE_FINGERPRINT_PREFIX));

    // A1: Unchanged snapshot retains identical revision & fingerprint
    let obs_g1_b = match priornoesis_memory::observe_memory_freshness_readonly(
        &storage1.paths.state_db_file,
        &ctx_target.store_key,
        LockWaitBudget::DEFAULT_RECALL,
        500,
    ) {
        priornoesis_memory::MemoryFreshnessReadResult::Observed(o) => o,
        other => panic!("unexpected obs_g1_b: {other:?}"),
    };
    assert_eq!(obs_g1_b, obs_g1_a);

    // Save online_backup of Gen 1 before further mutation (A4)
    let bak_g1 = tmp.path().join("backups/gen1.sqlite");
    {
        let sdb1 = storage1
            .open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE)
            .unwrap();
        sdb1.online_backup(&bak_g1).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bak_g1, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // A6: Mutating foreign repo namespace leaves target fingerprint intact
    upsert_memory_shard(
        &storage1,
        &UpsertRequest {
            repo_root: foreign_repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "mod_b.rs:beta_fn — Foreign repo invariant beta".to_string(),
            anchors_raw: vec![("mod_b.rs".to_string(), Some("beta_fn".to_string()))],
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
    let obs_after_foreign = match priornoesis_memory::observe_memory_freshness_readonly(
        &storage1.paths.state_db_file,
        &ctx_target.store_key,
        LockWaitBudget::DEFAULT_RECALL,
        500,
    ) {
        priornoesis_memory::MemoryFreshnessReadResult::Observed(o) => o,
        other => panic!("unexpected obs_after_foreign: {other:?}"),
    };
    assert_eq!(obs_after_foreign, obs_g1_a);

    // A2: Ordinary mutation in target increments revision and alters fingerprint
    upsert_memory_shard(
        &storage1,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::CostlyDeadEnd,
            statement: "mod_a.rs:alpha_fn — Ordinary revision 2 dead end".to_string(),
            anchors_raw: vec![("mod_a.rs".to_string(), Some("alpha_fn".to_string()))],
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
    let obs_rev2 = match priornoesis_memory::observe_memory_freshness_readonly(
        &storage1.paths.state_db_file,
        &ctx_target.store_key,
        LockWaitBudget::DEFAULT_RECALL,
        500,
    ) {
        priornoesis_memory::MemoryFreshnessReadResult::Observed(o) => o,
        other => panic!("unexpected obs_rev2: {other:?}"),
    };
    assert_eq!(
        obs_rev2.revision,
        priornoesis_memory::MemoryRevisionObservation::Present { revision: 2 }
    );
    assert_ne!(obs_rev2.state_fingerprint.as_deref(), Some(fp_g1.as_str()));

    // A4: Restoring Gen 1 online_backup snapshot flips fingerprint back away from rev2
    let obs_restored = match priornoesis_memory::observe_memory_freshness_readonly(
        &bak_g1,
        &ctx_target.store_key,
        LockWaitBudget::DEFAULT_RECALL,
        500,
    ) {
        priornoesis_memory::MemoryFreshnessReadResult::Observed(o) => o,
        other => panic!("unexpected obs_restored: {other:?}"),
    };
    assert_eq!(obs_restored, obs_g1_a);

    // A3: Fresh database generation at the SAME integer revision = 1 with different invariant
    let storage2 = setup_storage(&tmp.path().join("root2"));
    upsert_memory_shard(
        &storage2,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "mod_a.rs:alpha_fn — Generation 2 incompatible invariant".to_string(),
            anchors_raw: vec![("mod_a.rs".to_string(), Some("alpha_fn".to_string()))],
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
    let obs_g2 = match priornoesis_memory::observe_memory_freshness_readonly(
        &storage2.paths.state_db_file,
        &ctx_target.store_key,
        LockWaitBudget::DEFAULT_RECALL,
        500,
    ) {
        priornoesis_memory::MemoryFreshnessReadResult::Observed(o) => o,
        other => panic!("unexpected obs_g2: {other:?}"),
    };
    assert_eq!(
        obs_g2.revision,
        priornoesis_memory::MemoryRevisionObservation::Present { revision: 1 }
    );
    assert_ne!(
        obs_g2.state_fingerprint.as_deref(),
        Some(fp_g1.as_str()),
        "Revision 1 equality across DB generations must NOT produce equal state_fingerprint"
    );
}

#[test]
fn memory_05b_c1_c7_exact_distill_replay_after_forgetting() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_c_replay");
    let sha = init_git_repo(&repo);
    std::fs::write(repo.join("mod_c.rs"), "pub fn gamma_fn() {}\npub fn delta_fn() {}\n").unwrap();
    Command::new("git")
        .args(["add", "."])
        .current_dir(&repo)
        .output()
        .unwrap();
    Command::new("git")
        .args(["commit", "-m", "add mod_c"])
        .current_dir(&repo)
        .output()
        .unwrap();
    let head_sha = String::from_utf8_lossy(
        &Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&repo)
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();

    struct ApproveAllDurableBackend;
    impl DecisionBackend for ApproveAllDurableBackend {
        fn decide(&self, req: &DecisionRequest) -> Result<DecisionResponse, JudgmentError> {
            let mut ans = serde_json::Map::new();
            for k in req.questions.keys() {
                let score = if k.starts_with("durable_") { 0.95 } else { 0.05 };
                ans.insert(k.clone(), json!({"type": "noul", "noul": score}));
            }
            Ok(DecisionResponse::from_value(json!({"answers": ans})))
        }
    }

    let resolver = priornoesis_memory::LegacyV1Resolver::new();
    let ctx = priornoesis_core::git::resolve_store_context(&repo);

    // C7: Unavailable semantic judgment (None or backend error) returns withheld with 0 writes
    let cap_a = json!({
        "user_constraints": [],
        "pinned_locations": [],
        "dead_ends": ["mod_c.rs:gamma_fn — Never bypass timeout guard in gamma_fn"]
    });
    let wrap_a = priornoesis_memory::DistillWrapperProvenance {
        checkpoint_id: Some("chk_01".to_string()),
        save_nonce: Some("nonce_01".to_string()),
    };
    let w_none = priornoesis_memory::distill_capsule_with_provenance_and_resolver(
        &storage,
        &repo,
        &cap_a,
        &head_sha,
        None,
        &resolver,
        Some(&wrap_a),
    )
    .unwrap();
    assert_eq!(w_none.saved, 0);
    assert!(w_none.withheld >= 1);
    let w_err = priornoesis_memory::distill_capsule_with_provenance_and_resolver(
        &storage,
        &repo,
        &cap_a,
        &head_sha,
        Some(&FailOnCallBackend),
        &resolver,
        Some(&wrap_a),
    )
    .unwrap();
    assert_eq!(w_err.saved, 0);
    assert!(w_err.withheld >= 1);

    // C1: Valid first distillation admits TENTATIVE shard with exact replay provenance
    let c1 = priornoesis_memory::distill_capsule_with_provenance_and_resolver(
        &storage,
        &repo,
        &cap_a,
        &head_sha,
        Some(&ApproveAllDurableBackend),
        &resolver,
        Some(&wrap_a),
    )
    .unwrap();
    assert_eq!(c1.saved, 1);
    assert_eq!(c1.skipped_forgotten_replay, 0);
    assert_eq!(c1.items.len(), 1);
    let orig_id = c1.items[0].id.clone();
    assert_eq!(c1.items[0].trust, TrustTier::Tentative);

    let exported_active = export_shards(&storage, &repo, true).unwrap();
    let orig_shard = exported_active.iter().find(|s| s.id == orig_id).unwrap().clone();
    assert!(orig_shard.evidence_meta.get("distill_source_capsule_blake3").is_some());
    assert!(orig_shard.evidence_meta.get("distill_replay_key").is_some());

    // Record revision after C1
    let rev_c1 = priornoesis_memory::observe_memory_revision_readonly(
        &storage.paths.state_db_file,
        &ctx.store_key,
        LockWaitBudget::DEFAULT_RECALL,
        500,
    );

    // C2: Ordinary exact duplicate while active remains duplicate_idempotent (no revision bump)
    let c2 = priornoesis_memory::distill_capsule_with_provenance_and_resolver(
        &storage,
        &repo,
        &cap_a,
        &head_sha,
        Some(&ApproveAllDurableBackend),
        &resolver,
        Some(&wrap_a),
    )
    .unwrap();
    assert_eq!(c2.saved, 0);
    assert_eq!(c2.duplicate_idempotent, 1);
    assert_eq!(c2.items[0].id, orig_id);
    let rev_c2 = priornoesis_memory::observe_memory_revision_readonly(
        &storage.paths.state_db_file,
        &ctx.store_key,
        LockWaitBudget::DEFAULT_RECALL,
        500,
    );
    assert_eq!(rev_c2, rev_c1);

    // Forget the shard
    let f_rep = priornoesis_memory::forget_shard_detailed(&storage, &repo, &orig_id).unwrap();
    assert_eq!(f_rep.outcome, priornoesis_memory::ForgetOutcome::Forgotten);
    let rev_forgotten = priornoesis_memory::observe_memory_revision_readonly(
        &storage.paths.state_db_file,
        &ctx.store_key,
        LockWaitBudget::DEFAULT_RECALL,
        500,
    );
    let forg_before = export_shards(&storage, &repo, true)
        .unwrap()
        .into_iter()
        .find(|s| s.id == orig_id)
        .unwrap();
    assert_eq!(forg_before.status, ShardStatus::Forgotten);

    // C3: Exact historical replay (same keys, reordered keys in JSON) skips without write or revision bump
    let cap_a_reordered = json!({
        "dead_ends": ["mod_c.rs:gamma_fn — Never bypass timeout guard in gamma_fn"],
        "pinned_locations": [],
        "user_constraints": []
    });
    let c3 = priornoesis_memory::distill_capsule_with_provenance_and_resolver(
        &storage,
        &repo,
        &cap_a_reordered,
        &head_sha,
        Some(&ApproveAllDurableBackend),
        &resolver,
        Some(&wrap_a),
    )
    .unwrap();
    assert_eq!(c3.saved, 0);
    assert_eq!(c3.duplicate_idempotent, 0);
    assert_eq!(c3.skipped_forgotten_replay, 1);
    assert_eq!(c3.status, "skipped_forgotten_replay");
    assert_eq!(c3.items.len(), 1);
    assert_eq!(c3.items[0].id, orig_id);
    assert_eq!(c3.items[0].action, "skipped_forgotten_replay");
    assert_eq!(
        priornoesis_memory::observe_memory_revision_readonly(
            &storage.paths.state_db_file,
            &ctx.store_key,
            LockWaitBudget::DEFAULT_RECALL,
            500,
        ),
        rev_forgotten
    );
    let forg_after = export_shards(&storage, &repo, true)
        .unwrap()
        .into_iter()
        .find(|s| s.id == orig_id)
        .unwrap();
    assert_eq!(forg_after.status, ShardStatus::Forgotten);
    assert_eq!(forg_after.updated_at, forg_before.updated_at);
    assert_eq!(forg_after.trust, forg_before.trust);
    assert_eq!(export_shards(&storage, &repo, true).unwrap().len(), 1);

    // C6: Re-importing previously exported `active` snapshot of forgotten shard must NOT reactivate it
    let mut active_snap = orig_shard.clone();
    active_snap.status = ShardStatus::Active;
    let export_line = serde_json::to_string(&active_snap).unwrap();
    let parsed_imp = parse_import_jsonl(&export_line).unwrap();
    let imp_res = import_shards_detailed_with_resolver(&storage, &repo, &parsed_imp, &resolver).unwrap();
    assert_eq!(imp_res.imported_new, 0);
    assert_eq!(imp_res.skipped_divergent_existing, 1);
    assert_eq!(imp_res.divergent_existing_ids, vec![orig_id.clone()]);
    assert_eq!(
        export_shards(&storage, &repo, true)
            .unwrap()
            .into_iter()
            .find(|s| s.id == orig_id)
            .unwrap()
            .status,
        ShardStatus::Forgotten
    );

    // C5a: Different wrapper checkpoint/save_nonce (new checkpoint event) remains admissible
    let wrap_new = priornoesis_memory::DistillWrapperProvenance {
        checkpoint_id: Some("chk_02".to_string()),
        save_nonce: Some("nonce_02".to_string()),
    };
    let c5_new_wrap = priornoesis_memory::distill_capsule_with_provenance_and_resolver(
        &storage,
        &repo,
        &cap_a,
        &head_sha,
        Some(&ApproveAllDurableBackend),
        &resolver,
        Some(&wrap_new),
    )
    .unwrap();
    assert_eq!(c5_new_wrap.saved, 1);
    assert_eq!(c5_new_wrap.skipped_forgotten_replay, 0);
    let new_wrap_id = c5_new_wrap.items[0].id.clone();
    assert_ne!(new_wrap_id, orig_id);

    // Forget `new_wrap_id`, then verify new technical evidence on same cap_a admits a new active shard (C5c)
    priornoesis_memory::forget_shard(&storage, &repo, &new_wrap_id).unwrap();
    let c5_new_ev = priornoesis_memory::distill_capsule_with_provenance_and_resolver(
        &storage,
        &repo,
        &cap_a,
        "manual_distill_new_ev",
        Some(&ApproveAllDurableBackend),
        &resolver,
        Some(&wrap_a),
    )
    .unwrap();
    assert_eq!(c5_new_ev.saved, 1);

    // Forget c5_new_ev and verify materially distinct knowledge + mixed capsule (C5b)
    priornoesis_memory::forget_shard(&storage, &repo, &c5_new_ev.items[0].id).unwrap();
    let cap_mixed = json!({
        "dead_ends": [
            "mod_c.rs:gamma_fn — Never bypass timeout guard in gamma_fn",
            "mod_c.rs:delta_fn — Materially new dead end in delta_fn"
        ]
    });
    let c5_distinct = priornoesis_memory::distill_capsule_with_provenance_and_resolver(
        &storage,
        &repo,
        &cap_mixed,
        &head_sha,
        Some(&ApproveAllDurableBackend),
        &resolver,
        Some(&wrap_a),
    )
    .unwrap();
    assert_eq!(c5_distinct.saved, 2);

    // Forget the gamma item from c5_distinct and purge the delta item, then replay exact `cap_mixed`:
    // gamma skips as `skipped_forgotten_replay == 1` while delta re-admits as `saved == 1`, `status == "jev_filtered"`.
    let gamma_mixed_id = c5_distinct.items[0].id.clone();
    let delta_mixed_id = c5_distinct.items[1].id.clone();
    priornoesis_memory::forget_shard(&storage, &repo, &gamma_mixed_id).unwrap();
    priornoesis_memory::purge_shards_scoped(
        &storage,
        &repo,
        priornoesis_memory::PurgeScope::SingleId(&delta_mixed_id),
        false,
    )
    .unwrap();
    let c5_partial_mixed = priornoesis_memory::distill_capsule_with_provenance_and_resolver(
        &storage,
        &repo,
        &cap_mixed,
        &head_sha,
        Some(&ApproveAllDurableBackend),
        &resolver,
        Some(&wrap_a),
    )
    .unwrap();
    assert_eq!(c5_partial_mixed.saved, 1);
    assert_eq!(c5_partial_mixed.skipped_forgotten_replay, 1);
    assert_eq!(c5_partial_mixed.status, "jev_filtered");

    // Clean up active gamma/delta from cap_mixed, then verify explicit `remember` (C4) still admits equivalent statement under a new ID
    priornoesis_memory::forget_shard(&storage, &repo, &c5_partial_mixed.items[1].id).unwrap();
    let _ = sha;
    let c4_rem = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::CostlyDeadEnd,
            statement: "mod_c.rs:gamma_fn — Never bypass timeout guard in gamma_fn".to_string(),
            anchors_raw: vec![("mod_c.rs".to_string(), Some("gamma_fn".to_string()))],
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
    assert_eq!(c4_rem.action, "created");
    assert_ne!(c4_rem.shard.id, orig_id);
    assert_eq!(c4_rem.shard.status, ShardStatus::Active);
    // Original forgotten shard remains forgotten!
    assert_eq!(
        export_shards(&storage, &repo, true)
            .unwrap()
            .into_iter()
            .find(|s| s.id == orig_id)
            .unwrap()
            .status,
        ShardStatus::Forgotten
    );
}

#[test]
fn memory_05b_r1_a1_a7_hook_work_isolation_and_locate_snapshot_coherence() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_05b_r1_a");
    init_git_repo(&repo);
    std::fs::write(repo.join("mod_iso.rs"), "pub fn target_iso_fn() {}\npub fn other_fn() {}\n").unwrap();
    Command::new("git").args(["add", "."]).current_dir(&repo).output().unwrap();
    Command::new("git").args(["commit", "-m", "add mod_iso"]).current_dir(&repo).output().unwrap();

    let ctx = priornoesis_core::git::resolve_store_context(&repo);
    let target_sh = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "mod_iso.rs:target_iso_fn — Isolate hook work from snapshot digest".to_string(),
            anchors_raw: vec![("mod_iso.rs".to_string(), Some("target_iso_fn".to_string()))],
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
    let pref_sh = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::OwnerPreference,
            statement: "Always keep hook recall strictly bounded in work".to_string(),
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

    // Seed 400 unrelated shards (20 active + 380 forgotten, including one >64KiB forgotten metadata shard)
    // so the namespace is large while active shards stay within default HookRecallWorkBudget (`max_loaded_shards=64`).
    {
        let mut sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let tx = sdb.conn_mut().transaction().unwrap();
        let big_meta = format!("{{\"pad\":\"{}\"}}", "z".repeat(70_000));
        let mut ins_s = tx.prepare(
            "INSERT INTO memory_shards (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json, corroboration_count, version, created_at, updated_at)
             VALUES (?1, ?2, 'HIDDEN_INVARIANT', ?3, 'repository', 'TENTATIVE', ?4, 'manual', ?5, 1, 1, 100.0, 100.0)",
        ).unwrap();
        let mut ins_a = tx.prepare(
            "INSERT INTO memory_anchors (anchor_id, shard_id, anchor_idx, file_path, symbol_name, last_state)
             VALUES (?1, ?2, 0, 'mod_iso.rs', 'other_fn', 'ANCHOR_UNCHANGED')",
        ).unwrap();
        for i in 0..400 {
            let sid = format!("sh_unrel_{i:04}");
            let meta = if i == 0 { &big_meta } else { "{}" };
            let status = if (1..=20).contains(&i) { "active" } else { "forgotten" };
            ins_s.execute(params![&sid, &ctx.store_key, format!("Unrelated shard #{i} for other_fn"), status, meta]).unwrap();
            ins_a.execute(params![format!("anc_unrel_{i:04}"), &sid]).unwrap();
        }
        drop(ins_s);
        drop(ins_a);
        tx.commit().unwrap();
    }

    let resolver = priornoesis_memory::LegacyV1Resolver::new();
    let budget = priornoesis_memory::HookRecallWorkBudget::default();

    // A1, A2, A3: Session + file hook recall emit knowledge cleanly while invoking ZERO snapshot fingerprint passes!
    priornoesis_memory::reset_thread_fingerprint_work_stats();
    let before = priornoesis_memory::read_thread_fingerprint_work_stats();
    let sess = priornoesis_memory::prepare_hook_session_recall_with_work_budget(
        &storage,
        &repo,
        Some("sess_05b_r1"),
        Some("codex"),
        false,
        &resolver,
        4096,
        &budget,
    );
    let file_res = priornoesis_memory::prepare_hook_file_recall_with_work_budget(
        &storage,
        &repo,
        &[repo.join("mod_iso.rs")],
        Some("sess_05b_r1"),
        Some("codex"),
        false,
        &resolver,
        4096,
        &budget,
    );
    let after = priornoesis_memory::read_thread_fingerprint_work_stats();
    assert_eq!(after.fingerprint_passes_started - before.fingerprint_passes_started, 0);
    assert_eq!(after.precheck_rows_inspected - before.precheck_rows_inspected, 0);
    assert_eq!(after.payload_rows_fetched - before.payload_rows_fetched, 0);
    assert!(sess.delivered_shards.iter().any(|s| s.id == pref_sh.shard.id));
    assert!(file_res.delivered_shards.iter().any(|s| s.id == target_sh.shard.id));
    assert!(file_res.work_stats.shards_evaluated <= budget.max_verified_shards);

    // A4: observe_memory_revision_readonly also executes 0 fingerprint passes
    let bef_a4 = priornoesis_memory::read_thread_fingerprint_work_stats();
    let rev_obs = priornoesis_memory::observe_memory_revision_readonly(
        &storage.paths.state_db_file,
        &ctx.store_key,
        LockWaitBudget::DEFAULT_RECALL,
        500,
    );
    let aft_a4 = priornoesis_memory::read_thread_fingerprint_work_stats();
    assert_eq!(
        rev_obs,
        priornoesis_memory::MemoryRevisionReadResult::Observed(priornoesis_memory::MemoryRevisionObservation::Present { revision: 2 })
    );
    assert_eq!(aft_a4.fingerprint_passes_started - bef_a4.fingerprint_passes_started, 0);

    // Remove the 70KB row so Locate fingerprint is clean & deterministic for A5/A7 concurrent snapshot test
    {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn().execute("DELETE FROM memory_anchors WHERE shard_id = 'sh_unrel_0000'", []).unwrap();
        sdb.conn().execute("DELETE FROM memory_shards WHERE id = 'sh_unrel_0000'", []).unwrap();
    }

    // A5 & A7: Locate opt-in fingerprint binds candidate data + revision + fingerprint inside one MVCC snapshot
    // even if a concurrent writer commits mid-transaction!
    let db_snap = match priornoesis_storage::StateDb::open_coordinated_wal_reader(
        &storage.paths.state_db_file,
        LockWaitBudget::DEFAULT_RECALL,
    ) {
        priornoesis_storage::ReadOnlyStateOpen::Opened(d) => d,
        _ => panic!("expected Opened"),
    };
    db_snap.conn().execute_batch("BEGIN DEFERRED;").unwrap();
    // Anchor SQLite read snapshot via a read inside the deferred tx BEFORE concurrent writer commits
    let pre_rev: i64 = db_snap
        .conn()
        .query_row(
            "SELECT revision FROM memory_store_revisions WHERE store_key = ?1",
            params![&ctx.store_key],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pre_rev, 2);

    // Commit a new shard from a concurrent writer while `db_snap` holds its pre-commit MVCC snapshot
    let conc_write = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::CostlyDeadEnd,
            statement: "mod_iso.rs:target_iso_fn — Concurrent rev 3 write after snap".to_string(),
            anchors_raw: vec![("mod_iso.rs".to_string(), Some("target_iso_fn".to_string()))],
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
    assert_eq!(conc_write.action, "created");

    let loaded_pinned = priornoesis_memory::load_recall_candidate_shards_bounded_readonly_with_fingerprint(
        &db_snap,
        &ctx.store_key,
        &["mod_iso.rs".to_string()],
        true,
        &priornoesis_memory::BoundedReadOnlyMemoryBudgets::default(),
    )
    .unwrap();
    db_snap.conn().execute_batch("ROLLBACK;").unwrap();
    assert_eq!(
        loaded_pinned.observed_revision,
        priornoesis_memory::MemoryRevisionObservation::Present { revision: 2 }
    );
    assert!(loaded_pinned
        .shards
        .iter()
        .all(|s| s.shard.id != conc_write.shard.id));
    let pinned_fp = loaded_pinned.observed_state_fingerprint.clone().unwrap();

    // Fresh reader sees post-commit revision = 3, concurrent shard present, and distinct fingerprint!
    let db_fresh = match priornoesis_storage::StateDb::open_coordinated_wal_reader(
        &storage.paths.state_db_file,
        LockWaitBudget::DEFAULT_RECALL,
    ) {
        priornoesis_storage::ReadOnlyStateOpen::Opened(d) => d,
        _ => panic!("expected Opened"),
    };
    let loaded_fresh = priornoesis_memory::load_recall_candidate_shards_bounded_readonly_with_fingerprint(
        &db_fresh,
        &ctx.store_key,
        &["mod_iso.rs".to_string()],
        true,
        &priornoesis_memory::BoundedReadOnlyMemoryBudgets::default(),
    )
    .unwrap();
    assert_eq!(
        loaded_fresh.observed_revision,
        priornoesis_memory::MemoryRevisionObservation::Present { revision: 3 }
    );
    assert!(loaded_fresh
        .shards
        .iter()
        .any(|s| s.shard.id == conc_write.shard.id));
    assert_ne!(loaded_fresh.observed_state_fingerprint.as_deref(), Some(pinned_fp.as_str()));
}

#[test]
fn memory_05b_r1_c1_c10_bounded_replay_provenance_and_import_isolation() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo_05b_r1_c");
    init_git_repo(&repo);
    std::fs::write(repo.join("mod_c10.rs"), "pub fn c10_fn() {}\n").unwrap();
    Command::new("git").args(["add", "."]).current_dir(&repo).output().unwrap();
    Command::new("git").args(["commit", "-m", "add mod_c10"]).current_dir(&repo).output().unwrap();

    struct ApproveAllDurableBackend;
    impl DecisionBackend for ApproveAllDurableBackend {
        fn decide(&self, req: &DecisionRequest) -> Result<DecisionResponse, JudgmentError> {
            let mut ans = serde_json::Map::new();
            for k in req.questions.keys() {
                let score = if k.starts_with("durable_") { 0.95 } else { 0.05 };
                ans.insert(k.clone(), json!({"type": "noul", "noul": score}));
            }
            Ok(DecisionResponse::from_value(json!({"answers": ans})))
        }
    }

    let ctx = priornoesis_core::git::resolve_store_context(&repo);
    let resolver = priornoesis_memory::LegacyV1Resolver::new();
    let cap = json!({
        "dead_ends": ["mod_c10.rs:c10_fn — Keep replay provenance bounded to 16"]
    });

    // C10: Unavailable backend withholds admission
    let w = priornoesis_memory::distill_capsule_with_provenance_and_resolver(
        &storage, &repo, &cap, "manual_ev_0", None, &resolver, None,
    ).unwrap();
    assert_eq!(w.saved, 0);
    assert!(w.withheld >= 1);

    // C1: Valid first distill admits shard #1
    let d1 = priornoesis_memory::distill_capsule_with_provenance_and_resolver(
        &storage, &repo, &cap, "manual_ev_1", Some(&ApproveAllDurableBackend), &resolver, None,
    ).unwrap();
    assert_eq!(d1.saved, 1);
    let sh_id = d1.items[0].id.clone();

    // C2: Exact repeat while active is idempotent without bumping revision
    let d2 = priornoesis_memory::distill_capsule_with_provenance_and_resolver(
        &storage, &repo, &cap, "manual_ev_1", Some(&ApproveAllDurableBackend), &resolver, None,
    ).unwrap();
    assert_eq!(d2.duplicate_idempotent, 1);
    assert_eq!(d2.saved, 0);

    // C3 & C4: Attach 17 more distinct wrapper nonces (total 18 distinct replay events on the same active shard).
    // Keys 1..=16 are retained; key #17 triggers `distill_replay_keys_truncated = true`; key #18 is a truthful no-op after truncation.
    for i in 2..=18 {
        let wp = priornoesis_memory::DistillWrapperProvenance {
            checkpoint_id: Some(format!("chk_{i:02}")),
            save_nonce: Some(format!("nonce_{i:02}")),
        };
        let rep = priornoesis_memory::distill_capsule_with_provenance_and_resolver(
            &storage, &repo, &cap, "manual_ev_1", Some(&ApproveAllDurableBackend), &resolver, Some(&wp),
        ).unwrap();
        assert_eq!(rep.duplicate_idempotent, 1);
    }

    let sh_loaded = export_shards(&storage, &repo, true)
        .unwrap()
        .into_iter()
        .find(|s| s.id == sh_id)
        .unwrap();
    assert_eq!(
        sh_loaded.evidence_meta.get("distill_replay_provenance").and_then(|v| v.as_str()),
        Some("local_v1")
    );
    assert_eq!(
        sh_loaded.evidence_meta.get("distill_replay_keys").and_then(|v| v.as_array()).map(|a| a.len()),
        Some(MAX_EVIDENCE_OBSERVATIONS)
    );
    assert_eq!(
        sh_loaded.evidence_meta.get("distill_replay_keys_truncated").and_then(|v| v.as_bool()),
        Some(true)
    );

    // Forget shard `sh_id`
    priornoesis_memory::forget_shard(&storage, &repo, &sh_id).unwrap();

    // C1: Replaying retained key #1 (no wrapper) and key #16 (chk_16/nonce_16) stays suppressed!
    let r_k1 = priornoesis_memory::distill_capsule_with_provenance_and_resolver(
        &storage, &repo, &cap, "manual_ev_1", Some(&ApproveAllDurableBackend), &resolver, None,
    ).unwrap();
    assert_eq!(r_k1.status, "skipped_forgotten_replay");
    assert_eq!(r_k1.skipped_forgotten_replay, 1);
    assert_eq!(r_k1.saved, 0);

    let wp16 = priornoesis_memory::DistillWrapperProvenance {
        checkpoint_id: Some("chk_16".to_string()),
        save_nonce: Some("nonce_16".to_string()),
    };
    let r_k16 = priornoesis_memory::distill_capsule_with_provenance_and_resolver(
        &storage, &repo, &cap, "manual_ev_1", Some(&ApproveAllDurableBackend), &resolver, Some(&wp16),
    ).unwrap();
    assert_eq!(r_k16.status, "skipped_forgotten_replay");

    // C5: Unretained overflow key #17 exceeds bounded capacity -> cannot match the forgotten record's retained set,
    // admits a new TENTATIVE shard AND sets `forgotten_replay_history_truncated = true`!
    let wp17 = priornoesis_memory::DistillWrapperProvenance {
        checkpoint_id: Some("chk_17".to_string()),
        save_nonce: Some("nonce_17".to_string()),
    };
    let r_k17 = priornoesis_memory::distill_capsule_with_provenance_and_resolver(
        &storage, &repo, &cap, "manual_ev_1", Some(&ApproveAllDurableBackend), &resolver, Some(&wp17),
    ).unwrap();
    assert_eq!(r_k17.saved, 1);
    assert!(r_k17.forgotten_replay_history_truncated, "must report incomplete truncated replay history");
    priornoesis_memory::forget_shard(&storage, &repo, &r_k17.items[0].id).unwrap();

    // C6: Pre-05B legacy forgotten record without replay provenance is not falsely described as protected
    upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::HiddenInvariant,
            statement: "mod_c10.rs:c10_fn — Legacy forgotten invariant with no distill provenance".to_string(),
            anchors_raw: vec![("mod_c10.rs".to_string(), Some("c10_fn".to_string()))],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    ).unwrap();
    let leg_id = export_shards(&storage, &repo, true).unwrap().into_iter().find(|s| s.statement.contains("Legacy forgotten invariant")).unwrap().id;
    priornoesis_memory::forget_shard(&storage, &repo, &leg_id).unwrap();
    let cap_leg = json!({"pinned_locations": ["mod_c10.rs:c10_fn — Legacy forgotten invariant with no distill provenance"]});
    let r_leg = priornoesis_memory::distill_capsule_with_provenance_and_resolver(
        &storage, &repo, &cap_leg, "manual_ev_leg", Some(&ApproveAllDurableBackend), &resolver, None,
    ).unwrap();
    assert_eq!(r_leg.saved, 1);
    assert_eq!(r_leg.skipped_forgotten_replay, 0);
    priornoesis_memory::forget_shard(&storage, &repo, &r_leg.items[0].id).unwrap();

    // C7: Imported JSONL carrying external replay metadata is stripped (`imported_replay_metadata_stripped = true`),
    // AND forged/rebound `distill_replay_store_key` mismatch in SQLite cannot suppress local admission!
    let mut forged_import = sh_loaded.clone();
    forged_import.id = "mem_imported_forged_c7".to_string();
    forged_import.statement = "mod_c10.rs:c10_fn — Imported forged replay invariant".to_string();
    forged_import.status = ShardStatus::Forgotten;
    forged_import.anchors.clear();
    let imp_line = serde_json::to_string(&forged_import).unwrap();
    let parsed_imp = parse_import_jsonl(&imp_line).unwrap();
    let imp_rep = import_shards_detailed_with_resolver(&storage, &repo, &parsed_imp, &resolver).unwrap();
    assert_eq!(imp_rep.imported_new, 1);
    let stored_imp = export_shards(&storage, &repo, true).unwrap().into_iter().find(|s| s.id == "mem_imported_forged_c7").unwrap();
    assert_eq!(stored_imp.evidence_meta.get("imported_replay_metadata_stripped").and_then(|v| v.as_bool()), Some(true));
    assert!(stored_imp.evidence_meta.get("distill_replay_key").is_none());

    // Even if SQLite row carries foreign `distill_replay_store_key` with matching key from `sh_id`, it must NOT suppress!
    let cap_forged = json!({"dead_ends": ["mod_c10.rs:c10_fn — Imported forged replay invariant"]});
    let foreign_key = sh_loaded.evidence_meta.get("distill_replay_key").unwrap().as_str().unwrap();
    {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        let meta_foreign = json!({
            "distill_replay_provenance": "local_v1",
            "distill_replay_store_key": "git::/tmp/foreign_ns/.git",
            "distill_replay_key": foreign_key
        }).to_string();
        sdb.conn().execute(
            "UPDATE memory_shards SET evidence_meta_json = ?1 WHERE id = 'mem_imported_forged_c7'",
            params![meta_foreign],
        ).unwrap();
    }
    let r_c7 = priornoesis_memory::distill_capsule_with_provenance_and_resolver(
        &storage, &repo, &cap_forged, "manual_ev_1", Some(&ApproveAllDurableBackend), &resolver, None,
    ).unwrap();
    assert_eq!(r_c7.saved, 1);

    // Matching provenance & store_key, but malformed hex `distill_replay_key` + non-string `distill_replay_keys`
    // must be ignored fail-safe and must not suppress local distillation or error.
    let mut mal_import = sh_loaded.clone();
    mal_import.id = "mem_malformed_replay_c7".to_string();
    mal_import.statement = "mod_c10.rs:c10_fn — Malformed replay metadata check".to_string();
    mal_import.status = ShardStatus::Forgotten;
    mal_import.anchors.clear();
    let imp_mal = import_shards_detailed_with_resolver(&storage, &repo, &[mal_import], &resolver).unwrap();
    assert_eq!(imp_mal.imported_new, 1);
    let mal_meta = json!({
        "distill_replay_provenance": "local_v1",
        "distill_replay_store_key": ctx.store_key,
        "distill_replay_key": "not_64_hex_chars",
        "distill_replay_keys": [123, "ZZZZ_not_hex"]
    }).to_string();
    {
        let sdb = storage.open_state_db(LockWaitBudget::DEFAULT_EXPLICIT_WRITE).unwrap();
        sdb.conn().execute(
            "UPDATE memory_shards SET evidence_meta_json = ?1 WHERE id = 'mem_malformed_replay_c7'",
            params![mal_meta],
        ).unwrap();
    }
    let cap_mal = json!({"dead_ends": ["mod_c10.rs:c10_fn — Malformed replay metadata check"]});
    let r_c7_mal = priornoesis_memory::distill_capsule_with_provenance_and_resolver(
        &storage, &repo, &cap_mal, "manual_ev_1", Some(&ApproveAllDurableBackend), &resolver, None,
    ).unwrap();
    assert_eq!(r_c7_mal.saved, 1);

    // C8: Explicit remember & materially distinct distill remain admissible
    let c8_rem = upsert_memory_shard(
        &storage,
        &UpsertRequest {
            repo_root: repo.clone(),
            kind: ShardKind::CostlyDeadEnd,
            statement: "mod_c10.rs:c10_fn — Keep replay provenance bounded to 16".to_string(),
            anchors_raw: vec![("mod_c10.rs".to_string(), Some("c10_fn".to_string()))],
            evidence: Some("user_explicit".to_string()),
            explicit_supersedes: vec![],
            scope: Some(ShardScope::Repository),
            owner_confirmed: false,
            trust_override: None,
            skip_durability_gate: false,
        },
        None,
    ).unwrap();
    assert_eq!(c8_rem.action, "created");

    // C9: Purging forgotten shard `sh_id` leaves zero hidden tombstones -> exact cap re-distill succeeds cleanly
    let purged = priornoesis_memory::purge_shards_scoped(
        &storage, &repo, priornoesis_memory::PurgeScope::SingleId(&sh_id), false,
    ).unwrap();
    assert_eq!(purged.deleted_shards, 1);
    // Also forget active c8_rem so exact cap isn't active duplicate, and purge r_k17/active shards?
    // Check `sh_id` is gone and no hidden tombstone suppresses re-distill once `sh_id` + `c8_rem` are gone!
    priornoesis_memory::purge_shards_scoped(
        &storage, &repo, priornoesis_memory::PurgeScope::SingleId(&c8_rem.shard.id), false,
    ).unwrap();
    priornoesis_memory::purge_shards_scoped(
        &storage, &repo, priornoesis_memory::PurgeScope::SingleId(&r_k17.items[0].id), false,
    ).unwrap();
    let after_purge = priornoesis_memory::distill_capsule_with_provenance_and_resolver(
        &storage, &repo, &cap, "manual_ev_1", Some(&ApproveAllDurableBackend), &resolver, None,
    ).unwrap();
    assert_eq!(after_purge.saved, 1, "Physical purge must not leave hidden tombstones");
}








