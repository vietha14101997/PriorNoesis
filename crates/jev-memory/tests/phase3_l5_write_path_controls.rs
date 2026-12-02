use jev_judgment::{DecisionBackend, DecisionRequest, DecisionResponse, JudgmentError};
use jev_memory::{
    distill_capsule, effective_consumer_decay_weight, has_verified_l5_authority, prune_shards,
    recall_shards, upsert_memory_shard, RecallQuery, ShardKind, ShardScope, TrustTier, UpsertRequest,
    MAX_EVIDENCE_OBSERVATIONS,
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

    // maintenance::prune_shards uses effective_consumer_decay_weight and archives expired unproven row
    let pruned = prune_shards(&storage, &repo).unwrap();
    assert_eq!(pruned, 1);
}
