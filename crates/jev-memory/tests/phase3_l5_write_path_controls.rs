use jev_judgment::{DecisionBackend, DecisionRequest, DecisionResponse, JudgmentError};
use jev_memory::{
    classify_l4_authority, compute_l4_conservative_decay, distill_capsule,
    effective_consumer_decay_weight, effective_consumer_trust, effective_prune_decay_weight,
    export_shards, has_legacy_protected_authority, has_verified_l5_authority, import_shards,
    import_shards_detailed_with_resolver, parse_import_jsonl, prepare_hook_file_recall,
    prepare_hook_session_recall, prune_shards, recall_shards, upsert_memory_shard, AnchorState,
    MemoryAnchor, MemoryShard, RecallQuery, ShardKind, ShardScope, ShardStatus,
    TechnicalEvidenceStrength, TrustTier, UpsertRequest, MAX_EVIDENCE_OBSERVATIONS,
};
use jev_storage::{LockWaitBudget, StorageManager, StoragePaths};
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

    // 3. Offline/blocked distill stays Tentative and never escalates trust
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
    assert_ne!(dist.status, "jev_verified");
    assert_eq!(dist.saved, 1);
    for it in dist.items {
        assert_eq!(it.trust, TrustTier::Tentative);
    }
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
        jev_core::framed_blake3_hex(&[(b"A", b"a|b"), (b"B", b"c")]),
        jev_core::framed_blake3_hex(&[(b"A", b"a"), (b"B", b"b|c")])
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

    let ctx = jev_core::git::resolve_store_context(&repo);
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
    let ctx = jev_core::git::resolve_store_context(&repo);

    // Legacy row 60 days old (would stay alive at 90d OWNER_CONFIRMED half-life, but decays
    // below 0.12 under strict 14d Tentative consumer decay!)
    let old_ts = jev_core::now_unix_secs() - (60.0 * 86_400.0);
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
    let shards = jev_memory::store::load_store_shards(sdb_chk.conn(), &ctx.store_key).unwrap();
    let loaded = shards.iter().find(|s| s.id == "mem_old_leg").unwrap();
    assert!(!has_verified_l5_authority(loaded));
    let w = effective_consumer_decay_weight(loaded, jev_core::now_unix_secs());
    assert!(w < 0.12, "unproven legacy OWNER_CONFIRMED must decay on 14d Tentative curve (w={w})");
    drop(sdb_chk);

    // Hook session banner must NEVER emit "Active Owner Preferences" for unproven OWNER_CONFIRMED
    let hook = jev_memory::prepare_hook_session_recall(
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

    // maintenance::prune_shards uses effective_prune_decay_weight and archives expired unproven row
    let pruned = prune_shards(&storage, &repo).unwrap();
    assert_eq!(pruned, 1);
}

#[test]
fn memory_02a_unreplayed_evidence_verified_consumer_downgrade_and_positive_controls() {
    let tmp = TempDir::new().unwrap();
    let storage = setup_storage(tmp.path());
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);
    let ctx = jev_core::git::resolve_store_context(&repo);

    let now = jev_core::now_unix_secs();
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
    let shards = jev_memory::store::load_store_shards(sdb_chk.conn(), &ctx.store_key).unwrap();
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
    let ctx = jev_core::git::resolve_store_context(&repo);

    let now = jev_core::now_unix_secs();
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

    // 2. 60d legacy EVIDENCE_VERIFIED with empty evidence_raw (not protected; pruned on 14d curve)
    sdb.conn()
        .execute(
            "INSERT INTO memory_shards
             (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
              corroboration_count, version, created_at, updated_at)
             VALUES ('mem_leg_ev_empty', ?1, 'OWNER_PREFERENCE',
                     'Legacy EVIDENCE_VERIFIED row missing evidence_raw text',
                     'repository', 'EVIDENCE_VERIFIED', 'active', '',
                     '{}', 1, 1, ?2, ?2)",
            params![&ctx.store_key, old_ts],
        )
        .unwrap();

    // 3. 60d unproven OWNER_CONFIRMED (negative control: still pruned on 14d curve)
    sdb.conn()
        .execute(
            "INSERT INTO memory_shards
             (id, store_key, kind, statement, scope, trust, status, evidence_raw, evidence_meta_json,
              corroboration_count, version, created_at, updated_at)
             VALUES ('mem_leg_own_unproven', ?1, 'OWNER_PREFERENCE',
                     'Legacy unproven OWNER_CONFIRMED negative control for prune',
                     'repository', 'OWNER_CONFIRMED', 'active', 'owner_confirmed',
                     '{\"owner_provenance\":true}', 1, 1, ?2, ?2)",
            params![&ctx.store_key, old_ts],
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
    let shards_mid = jev_memory::store::load_store_shards(sdb_mid.conn(), &ctx.store_key).unwrap();
    let leg_prot = shards_mid.iter().find(|s| s.id == "mem_leg_ev_prot").unwrap();
    assert!(has_legacy_protected_authority(leg_prot));
    assert!(!has_verified_l5_authority(leg_prot));
    assert!(effective_prune_decay_weight(leg_prot, now) > 0.6);
    assert_eq!(leg_prot.status, jev_memory::ShardStatus::Active);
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
    recalled: Vec<jev_memory::RecalledShard>,
    sup_shard: jev_memory::MemoryShard,
    tgt_shard: jev_memory::MemoryShard,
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

    let ctx = jev_core::git::resolve_store_context(&repo);
    let ts = jev_core::now_unix_secs() - 60.0;
    let lib_bytes = std::fs::read(repo.join("lib.rs")).unwrap();
    let lib_fp = jev_symbol::LegacyV1Resolver::new()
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
        let loaded = jev_memory::store::load_store_shards(sdb.conn(), &ctx.store_key).unwrap();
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
    let resolver = jev_symbol::LegacyV1Resolver::new();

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

    let dst_ctx = jev_core::git::resolve_store_context(&dst_repo);
    let sdb = dst_storage.open_state_db(LockWaitBudget::DEFAULT_RECALL).unwrap();
    let loaded = jev_memory::store::load_store_shards(sdb.conn(), &dst_ctx.store_key).unwrap();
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
    let ctx = jev_core::git::resolve_store_context(&repo);
    let resolver = jev_symbol::LegacyV1Resolver::new();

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
            matches!(err, jev_memory::MemoryError::InvalidInput(_)),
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
    let ctx_a = jev_core::git::resolve_store_context(&repo_a);
    let ctx_b = jev_core::git::resolve_store_context(&repo_b);
    let resolver = jev_symbol::LegacyV1Resolver::new();
    let old_ts = jev_core::now_unix_secs() - (60.0 * 86_400.0);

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
    let shards_a = jev_memory::store::load_store_shards(sdb_end.conn(), &ctx_a.store_key).unwrap();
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


